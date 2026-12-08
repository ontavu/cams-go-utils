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
	"fmt"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// What ClientConfig.Credentials and DialTLS refuse. A file that cannot be read
// is reported as the error os.ReadFile gave, wrapped, so errors.Is(err,
// fs.ErrNotExist) holds for a missing one.
const (
	ErrNoCertificatePath ConstError = "a TLS/x509 key with no certificate path"
	ErrNoKeyPath         ConstError = "a TLS/x509 certificate with no key path"
	ErrNoCertificate     ConstError = "no certificate in the TLS/x509 CA file"
	ErrBadKeyPair        ConstError = "a TLS/x509 certificate and key that do not make a pair"
	ErrNotTLS            ConstError = "transport credentials that are not TLS"
)

// ClientConfig is how a client checks the identity of the server it dials and,
// when it is given a certificate, proves its own.
//
// The zero value is TLS against the system's pool of certificate authorities,
// with no client certificate: what dialling a public endpoint needs. Cleartext
// is never a zero value; it is DialInsecure, by name.
type ClientConfig struct {
	// PathCA is a PEM bundle of the authorities the server's certificate must
	// chain to. Empty means the system's pool, and never "anything".
	PathCA string

	// PathCrt and PathKey are the client's certificate chain and its key, in
	// PEM: both or neither. They are paths, so that the key itself never
	// travels through a flag, a configuration file or an environment.
	PathCrt string
	PathKey string

	// ServerName is the name the server's certificate must carry, when it is
	// not the host of the endpoint dialled. Empty means that host.
	ServerName string
}

// Credentials reads the files once and returns the transport credentials of a
// TLS 1.3 client.
//
// Once, because a dial can be repeated every second while a link is down, and
// a key that cannot be read should stop a process when it starts rather than
// fail each of its attempts. Rotating a certificate therefore takes a restart.
//
// No error carries the content of a file: a key that does not parse is
// reported as ErrBadKeyPair and the standard library's reason, which names no
// byte of it.
func (cli *ClientConfig) Credentials() (credentials.TransportCredentials, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: cli.ServerName,
	}

	if cli.PathCA != "" {
		bundle, err := os.ReadFile(cli.PathCA)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(bundle) {
			return nil, ErrNoCertificate
		}
		cfg.RootCAs = pool
	}

	switch {
	case cli.PathCrt == "" && cli.PathKey == "":
		// No client certificate: the server authenticates the caller some
		// other way, or not at all.
	case cli.PathCrt == "":
		return nil, ErrNoCertificatePath
	case cli.PathKey == "":
		return nil, ErrNoKeyPath
	default:
		crt, err := os.ReadFile(cli.PathCrt)
		if err != nil {
			return nil, fmt.Errorf("certificate file: %w", err)
		}
		key, err := os.ReadFile(cli.PathKey)
		if err != nil {
			return nil, fmt.Errorf("key file: %w", err)
		}
		pair, err := tls.X509KeyPair(crt, key)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBadKeyPair, err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}

	return credentials.NewTLS(cfg), nil
}

// DialTLS dials endpoint over the TLS credentials ClientConfig.Credentials
// built, with opts applied after its own options. As with DialInsecure, the
// keepalive is the caller's.
//
// It refuses credentials that are not TLS, so that a call written as a TLS dial
// cannot be made to speak cleartext by what it is handed.
func DialTLS(ctx context.Context, endpoint string, creds credentials.TransportCredentials,
	opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	if creds == nil || creds.Info().SecurityProtocol != "tls" {
		return nil, ErrNotTLS
	}
	return grpc.DialContext(ctx, endpoint, append([]grpc.DialOption{
		grpc.WithTransportCredentials(creds),
	}, opts...)...)
}
