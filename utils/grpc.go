// Copyright (c) 2022-2024 The authors (see the AUTHORS file)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package utils

import (
	"context"

	grpc_middleware "github.com/grpc-ecosystem/go-grpc-middleware"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// ConstError is the type of the errors this package declares, so that each one
// is a constant: a caller tests it with errors.Is, and no other package can
// reassign it, which a sentinel made with errors.New -- a variable -- allows.
type ConstError string

func (e ConstError) Error() string { return string(e) }

type ServerConfig struct {
	ListenAddr string

	// SessionKey is the metadata key whose first value the access log records
	// as "session", so that the logs of both ends of a call can be joined. The
	// key belongs to whoever defines the protocol, not to this package; empty
	// records nothing.
	SessionKey string
}

// ServeInsecure returns a server that logs every call, with opts applied after
// its own options. The keepalive, which both ends of a call have to agree on, is
// one of the things the caller passes.
//
// It speaks cleartext, and that is its name rather than a default: it is for a
// process behind a proxy that terminates TLS, on a network that only the proxy
// shares with the outside. There is no TLS server here, because nothing serves
// TLS itself.
func (srv *ServerConfig) ServeInsecure(opts ...grpc.ServerOption) (*grpc.Server, error) {
	return grpc.NewServer(append(srv.serverOptions(), opts...)...), nil
}

func (srv *ServerConfig) serverOptions(head ...grpc.ServerOption) []grpc.ServerOption {
	return append(head,
		grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(
			NewUnaryServerInterceptorZerolog(srv.SessionKey))),
		grpc.StreamInterceptor(grpc_middleware.ChainStreamServer(
			NewStreamServerInterceptorZerolog(srv.SessionKey))))
}

// DialInsecure dials endpoint without transport security, with opts applied
// after its own options. As with ServeInsecure, the keepalive is the caller's.
//
// Cleartext is only ever asked for by this name: DialTLS is the other dial, and
// a bearer token refuses to travel over this one.
func DialInsecure(ctx context.Context, endpoint string, opts ...grpc.DialOption) (*grpc.ClientConn, error) {
	return grpc.DialContext(ctx, endpoint, append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	}, opts...)...)
}
