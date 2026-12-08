// Copyright (c) 2022-2024 The authors (see the AUTHORS file)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package utils

import (
	"context"
	"fmt"
	"io"
	"strings"

	"google.golang.org/grpc/credentials"
)

// What NewBearerToken and BearerToken refuse. None of them carries the token.
const (
	ErrNoToken   ConstError = "no bearer token"
	ErrBadToken  ConstError = "a bearer token with a character RFC 6750 does not allow"
	ErrCleartext ConstError = "a bearer token on a connection without transport security"
)

// redacted is what a BearerToken prints, whatever it is printed with.
const redacted = "bearer token (redacted)"

// BearerToken is the credential of a caller that proves who it is with a token
// rather than a certificate: an OAuth 2.0 access token, sent on every call as
// "authorization: Bearer <token>".
//
// It refuses to travel without transport security, twice over: gRPC refuses to
// dial with it over DialInsecure, and each call checks the connection it is
// about to be sent on. A bearer token on a cleartext hop is a credential
// published.
//
// It never prints: every verb of the fmt package gives the same redacted text,
// and encoding/json sees no field.
type BearerToken struct {
	value string
}

var _ credentials.PerRPCCredentials = (*BearerToken)(nil)

// NewBearerToken takes the token as read from a file or an environment, so the
// whitespace around it -- a final newline, above all -- is dropped. What is left
// must be an RFC 6750 b64token: letters, digits, "-._~+/", then any "=".
func NewBearerToken(token string) (*BearerToken, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, ErrNoToken
	}
	if !isB64Token(token) {
		return nil, ErrBadToken
	}
	return &BearerToken{value: token}, nil
}

// isB64Token is RFC 6750, section 2.1:
//
//	b64token = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
func isB64Token(s string) bool {
	body := strings.TrimRight(s, "=")
	if body == "" {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case c == '-', c == '.', c == '_', c == '~', c == '+', c == '/':
		default:
			return false
		}
	}
	return true
}

// GetRequestMetadata attaches the token to a call, once the connection the
// call goes out on is known to be private.
func (t *BearerToken) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	ri, _ := credentials.RequestInfoFromContext(ctx)
	if err := credentials.CheckSecurityLevel(ri.AuthInfo, credentials.PrivacyAndIntegrity); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCleartext, err)
	}
	return map[string]string{"authorization": "Bearer " + t.value}, nil
}

// RequireTransportSecurity is what makes gRPC refuse to dial with this
// credential over DialInsecure.
func (*BearerToken) RequireTransportSecurity() bool { return true }

// String, GoString and Format are value methods, so that a BearerToken printed
// by value is redacted just as one printed through its pointer.
func (BearerToken) String() string   { return redacted }
func (BearerToken) GoString() string { return redacted }

// Format covers the verbs String and GoString do not, %d among them, which
// would otherwise print the struct's field.
func (BearerToken) Format(f fmt.State, _ rune) {
	// A writer that fails cannot be told anything more.
	_, _ = io.WriteString(f, redacted)
}
