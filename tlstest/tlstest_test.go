// Copyright (c) 2022-2024 The authors (see the AUTHORS file)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package tlstest

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"testing"
)

// What the fixtures issue verifies against their authority, for the use it was
// issued for and no other, and nothing verifies against another authority.
func TestCertificatesVerifyForTheirUse(t *testing.T) {
	ca := NewCA(t, "test")
	other := NewCA(t, "other")

	server := ca.Server(t, "127.0.0.1", "proxy").Leaf
	for _, name := range []string{"127.0.0.1", "proxy"} {
		if _, err := server.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: name}); err != nil {
			t.Errorf("the server certificate does not verify for %s: %v", name, err)
		}
	}
	if _, err := server.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "elsewhere"}); err == nil {
		t.Error("the server certificate verifies for a name it was not issued for")
	}

	client := ca.Client(t, "device-1", "sandbox").Leaf
	clientUse := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if _, err := client.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: clientUse}); err != nil {
		t.Errorf("the client certificate does not verify: %v", err)
	}
	if _, err := client.Verify(x509.VerifyOptions{Roots: ca.Pool()}); err == nil {
		t.Error("the client certificate verifies as a server's")
	}
	if _, err := client.Verify(x509.VerifyOptions{Roots: other.Pool(), KeyUsages: clientUse}); err == nil {
		t.Error("the client certificate verifies against another authority")
	}
	if client.Subject.CommonName != "device-1" || len(client.DNSNames) != 1 || client.DNSNames[0] != "sandbox" {
		t.Errorf("the client certificate is %q with DNS names %v", client.Subject.CommonName, client.DNSNames)
	}
}

// What is written reads back as the same pair, and the key is its owner's only.
func TestWrittenFilesReadBack(t *testing.T) {
	ca := NewCA(t, "test")
	dir := t.TempDir()
	crt, key := WriteKeyPair(t, dir, "client", ca.Client(t, "device-1", "sandbox"))
	if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
		t.Fatalf("the written pair does not load: %v", err)
	}
	info, err := os.Stat(key)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("the key is written %o, want 600", mode)
	}

	pemCA, err := os.ReadFile(ca.WriteCA(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM(pemCA) {
		t.Fatal("the written authority holds no certificate")
	}
}
