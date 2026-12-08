// Copyright (c) 2022-2024 The authors (see the AUTHORS file)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// A token shaped like a JWT, which is what an OIDC provider issues.
const sampleToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ2aWV3ZXIifQ.c2lnbmF0dXJl"

func bearer(t *testing.T) *BearerToken {
	t.Helper()
	tok, err := NewBearerToken(sampleToken + "\n")
	if err != nil {
		t.Fatalf("NewBearerToken: %v", err)
	}
	return tok
}

func TestBearerToken_TravelsOverTLS(t *testing.T) {
	p := newPKI(t)
	reach, s := serveTLS(t, p.servers.Server(t, "127.0.0.1"), nil)

	cnx := dialTLS(t, ClientConfig{PathCA: p.serverCA}, target, reach,
		grpc.WithPerRPCCredentials(bearer(t)))
	if err := check(t, cnx); err != nil {
		t.Fatalf("the call failed: %v", err)
	}
	if got := s.snapshot().auth; !slices.Equal(got, []string{"Bearer " + sampleToken}) {
		t.Fatalf("the server saw authorization %q", got)
	}
}

// gRPC refuses to dial cleartext with a credential that requires transport
// security, which is what RequireTransportSecurity is for.
func TestBearerToken_RefusedAtDialOverCleartext(t *testing.T) {
	cnx, err := DialInsecure(context.Background(), "bufnet", grpc.WithPerRPCCredentials(bearer(t)))
	if err == nil || cnx != nil {
		t.Fatalf("DialInsecure() = %v, %v, want no connection and an error", cnx, err)
	}
}

// Handed to one call instead of the connection, it is refused before the call
// leaves, and the server sees nothing.
func TestBearerToken_RefusedPerCallOverCleartext(t *testing.T) {
	reach, s := serve(t, insecure.NewCredentials())
	cnx, err := DialInsecure(context.Background(), "bufnet", reach)
	if err != nil {
		t.Fatalf("DialInsecure: %v", err)
	}
	t.Cleanup(func() {
		if err := cnx.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	err = check(t, cnx, grpc.PerRPCCredentials(bearer(t)))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("the call returned %v, want codes.Unauthenticated", err)
	}
	if got := s.snapshot(); got.calls != 0 || len(got.auth) != 0 {
		t.Fatalf("the server saw %d call(s), authorization %q", got.calls, got.auth)
	}
}

// Asked directly, with no connection at all, it gives nothing.
func TestBearerToken_GivesNothingWithoutTransportSecurity(t *testing.T) {
	md, err := bearer(t).GetRequestMetadata(context.Background())
	if !errors.Is(err, ErrCleartext) || md != nil {
		t.Fatalf("GetRequestMetadata() = %v, %v, want nothing and ErrCleartext", md, err)
	}
	if strings.Contains(err.Error(), sampleToken) {
		t.Fatalf("the error carries the token: %v", err)
	}
}

func TestNewBearerToken(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		want     error
	}{
		{"a JWT", sampleToken, nil},
		{"a final newline, as a file has it", sampleToken + "\n", nil},
		{"every character RFC 6750 allows, then padding", "aZ09-._~+/==", nil},
		{"empty", "", ErrNoToken},
		{"blank", " \t\n", ErrNoToken},
		{"a space inside", "abc def", ErrBadToken},
		{"a NUL", "abc\x00def", ErrBadToken},
		{"not ASCII", "tökén", ErrBadToken},
		{"padding alone", "==", ErrBadToken},
		{"padding inside", "ab=cd", ErrBadToken},
		{"a header injection", "abc\r\nx-user: admin", ErrBadToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := NewBearerToken(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("NewBearerToken(%q) = %v, want %v", tc.in, err, tc.want)
			}
			if (tok == nil) != (tc.want != nil) {
				t.Fatalf("NewBearerToken(%q) returned token %v with error %v", tc.in, tok != nil, err)
			}
			if err != nil && strings.Contains(err.Error(), strings.TrimSpace(tc.in)) && strings.TrimSpace(tc.in) != "" {
				t.Fatalf("the error repeats the input: %v", err)
			}
		})
	}
}

// Nothing that prints a value -- fmt with any verb, encoding/json, the logger --
// prints the token.
func TestBearerToken_NeverPrinted(t *testing.T) {
	tok := bearer(t)

	var printed []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		printed = append(printed, fmt.Sprintf(verb, tok), fmt.Sprintf(verb, *tok))
	}
	printed = append(printed, fmt.Sprint(tok), fmt.Sprintln(*tok))
	for _, v := range []any{tok, *tok} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		printed = append(printed, string(b))
	}
	var log bytes.Buffer
	logger := zerolog.New(&log)
	logger.Info().Interface("token", tok).Stringer("stringer", tok).
		Interface("value", *tok).Msg("credentials")
	printed = append(printed, log.String())

	for _, out := range printed {
		if strings.Contains(out, sampleToken) || strings.Contains(out, sampleToken[:12]) {
			t.Fatalf("the token was printed: %s", out)
		}
	}
}
