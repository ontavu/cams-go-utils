// Copyright (c) 2022-2024 The authors (see the AUTHORS file)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package utils

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ontavu/cams-go-utils/tlstest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// seen is what a test server learnt about the calls that reached it.
type seen struct {
	mu    sync.Mutex
	calls int
	cn    string   // the verified client certificate's common name
	dns   []string // and its DNS names
	auth  []string // the authorization metadata
}

func (s *seen) record(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		s.auth = md.Get("authorization")
	}
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.VerifiedChains) > 0 {
			leaf := info.State.VerifiedChains[0][0]
			s.cn, s.dns = leaf.Subject.CommonName, leaf.DNSNames
		}
	}
}

func (s *seen) snapshot() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return seen{calls: s.calls, cn: s.cn, dns: s.dns, auth: s.auth}
}

// serve serves the health service with creds on an in-memory listener, and
// returns the dial option that reaches it, whatever the target says, and what
// the server will see of the calls.
func serve(t *testing.T, creds credentials.TransportCredentials) (grpc.DialOption, *seen) {
	t.Helper()
	var s seen
	srv := grpc.NewServer(grpc.Creds(creds), grpc.UnaryInterceptor(
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			s.record(ctx)
			return handler(ctx, req)
		}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	lis := bufconn.Listen(1 << 16)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	}), &s
}

// serveTLS serves with cert, and requires a client certificate from clients
// when it is given their authority.
func serveTLS(t *testing.T, cert tls.Certificate, clients *x509.CertPool) (grpc.DialOption, *seen) {
	t.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	if clients != nil {
		cfg.ClientCAs, cfg.ClientAuth = clients, tls.RequireAndVerifyClientCert
	}
	return serve(t, credentials.NewTLS(cfg))
}

// check makes one call over cnx.
func check(t *testing.T, cnx *grpc.ClientConn, opts ...grpc.CallOption) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := healthpb.NewHealthClient(cnx).Check(ctx, &healthpb.HealthCheckRequest{}, opts...)
	return err
}

// dialTLS builds cfg's credentials and dials target over them, and closes the
// connection when the test ends.
func dialTLS(t *testing.T, cfg ClientConfig, target string, opts ...grpc.DialOption) *grpc.ClientConn {
	t.Helper()
	creds, err := cfg.Credentials()
	if err != nil {
		t.Fatalf("Credentials: %v", err)
	}
	cnx, err := DialTLS(context.Background(), target, creds, opts...)
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	t.Cleanup(func() {
		if err := cnx.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return cnx
}

// pki is one test's two authorities, the way the proxy in front of the hub has
// them: one signs the servers, the other the clients.
type pki struct {
	dir              string
	servers, clients *tlstest.CA
	serverCA         string // the path of the servers' authority
}

func newPKI(t *testing.T) pki {
	t.Helper()
	p := pki{
		dir:     t.TempDir(),
		servers: tlstest.NewCA(t, "servers"),
		clients: tlstest.NewCA(t, "clients"),
	}
	p.serverCA = p.servers.WriteCA(t, p.dir)
	return p
}

// client writes a client certificate for cn and dnsNames, signed by ca, and
// returns its paths.
func (p pki) client(t *testing.T, ca *tlstest.CA, cn string, dnsNames ...string) (crt, key string) {
	t.Helper()
	return tlstest.WriteKeyPair(t, p.dir, cn, ca.Client(t, cn, dnsNames...))
}

// The target is an IP address, as a sandbox agent dialling 127.0.0.1:6000 has
// it, so the server's certificate is checked against its IP address names.
const target = "127.0.0.1:6000"

func TestDialTLS_PresentsTheClientCertificate(t *testing.T) {
	p := newPKI(t)
	reach, s := serveTLS(t, p.servers.Server(t, "127.0.0.1"), p.clients.Pool())
	crt, key := p.client(t, p.clients, "device-1", "sandbox")

	cnx := dialTLS(t, ClientConfig{PathCA: p.serverCA, PathCrt: crt, PathKey: key}, target, reach)
	if err := check(t, cnx); err != nil {
		t.Fatalf("the call failed: %v", err)
	}

	got := s.snapshot()
	if got.cn != "device-1" || !slices.Equal(got.dns, []string{"sandbox"}) {
		t.Fatalf("the server saw CN %q and DNS names %v, want device-1 and [sandbox]", got.cn, got.dns)
	}
}

// Each of these fails the handshake, so no call reaches the handler.
func TestDialTLS_RefusesWhatTheHandshakeRefuses(t *testing.T) {
	p := newPKI(t)
	rogue := tlstest.NewCA(t, "rogue")
	rogueCA := filepath.Join(t.TempDir(), "rogue.pem")
	if err := os.WriteFile(rogueCA, rogue.PEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	crt, key := p.client(t, p.clients, "device-1", "sandbox")
	rogueCrt, rogueKey := p.client(t, rogue, "intruder", "sandbox")

	for _, tc := range []struct {
		name string
		cfg  ClientConfig
	}{
		{"no client certificate", ClientConfig{PathCA: p.serverCA}},
		{"a client certificate of another authority",
			ClientConfig{PathCA: p.serverCA, PathCrt: rogueCrt, PathKey: rogueKey}},
		{"a server the given authority did not sign",
			ClientConfig{PathCA: rogueCA, PathCrt: crt, PathKey: key}},
		// The system's pool, and never "anything": the test authority is in no
		// system's pool.
		{"no authority given", ClientConfig{PathCrt: crt, PathKey: key}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reach, s := serveTLS(t, p.servers.Server(t, "127.0.0.1"), p.clients.Pool())
			err := check(t, dialTLS(t, tc.cfg, target, reach))
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("the call returned %v, want codes.Unavailable", err)
			}
			if n := s.snapshot().calls; n != 0 {
				t.Fatalf("%d call(s) reached the server", n)
			}
		})
	}
}

// A server whose certificate does not carry the host dialled is reached by
// naming the host it does carry.
func TestDialTLS_ServerNameOverride(t *testing.T) {
	p := newPKI(t)
	reach, _ := serveTLS(t, p.servers.Server(t, "proxy"), nil)

	named := ClientConfig{PathCA: p.serverCA, ServerName: "proxy"}
	if err := check(t, dialTLS(t, named, target, reach)); err != nil {
		t.Fatalf("with ServerName: %v", err)
	}
	unnamed := ClientConfig{PathCA: p.serverCA}
	if err := check(t, dialTLS(t, unnamed, target, reach)); status.Code(err) != codes.Unavailable {
		t.Fatalf("without ServerName: %v, want codes.Unavailable", err)
	}
}

func TestDialTLS_RefusesCredentialsThatAreNotTLS(t *testing.T) {
	for _, tc := range []struct {
		name  string
		creds credentials.TransportCredentials
	}{
		{"cleartext", insecure.NewCredentials()},
		{"none", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cnx, err := DialTLS(context.Background(), target, tc.creds)
			if !errors.Is(err, ErrNotTLS) || cnx != nil {
				t.Fatalf("DialTLS() = %v, %v, want no connection and ErrNotTLS", cnx, err)
			}
		})
	}
}

// Every refusal is told apart with errors.Is, by the constant returned or by the
// error of the file that could not be read -- and none of them repeats what the
// file held.
func TestClientConfig_RefusesWhatItCannotUse(t *testing.T) {
	p := newPKI(t)
	crt, key := p.client(t, p.clients, "device-1", "sandbox")
	_, otherKey := p.client(t, p.clients, "device-2", "sandbox")
	missing := filepath.Join(p.dir, "missing.pem")
	notPEM := filepath.Join(p.dir, "not.pem")
	const marker = "SECRET-MARKER-0123456789"
	if err := os.WriteFile(notPEM, []byte("not a certificate "+marker), 0o600); err != nil {
		t.Fatal(err)
	}
	garbled := filepath.Join(p.dir, "garbled.key")
	if err := os.WriteFile(garbled, []byte("-----BEGIN PRIVATE KEY-----\n"+marker+
		"\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		cfg  ClientConfig
		want error
	}{
		{"a key with no certificate", ClientConfig{PathKey: key}, ErrNoCertificatePath},
		{"a certificate with no key", ClientConfig{PathCrt: crt}, ErrNoKeyPath},
		{"an authority file that is not there", ClientConfig{PathCA: missing}, fs.ErrNotExist},
		{"an authority file with no certificate", ClientConfig{PathCA: notPEM}, ErrNoCertificate},
		{"a certificate file that is not there", ClientConfig{PathCrt: missing, PathKey: key}, fs.ErrNotExist},
		{"a key file that is not there", ClientConfig{PathCrt: crt, PathKey: missing}, fs.ErrNotExist},
		{"the key of another certificate", ClientConfig{PathCrt: crt, PathKey: otherKey}, ErrBadKeyPair},
		{"a key that does not parse", ClientConfig{PathCrt: crt, PathKey: garbled}, ErrBadKeyPair},
		{"a key file that is not PEM", ClientConfig{PathCrt: crt, PathKey: notPEM}, ErrBadKeyPair},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creds, err := tc.cfg.Credentials()
			if !errors.Is(err, tc.want) {
				t.Fatalf("Credentials() = %v, want an error that is %v", err, tc.want)
			}
			if creds != nil {
				t.Fatal("credentials came back with the error")
			}
			if strings.Contains(err.Error(), marker) {
				t.Fatalf("the error repeats what the file held: %v", err)
			}
		})
	}
}
