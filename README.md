# cams-go-utils: Golang Helpers for OnTaVu Cams


```go
import "github.com/ontavu/cams-go-utils/utils"
```

Two packages. `utils`:

| What | Where |
|---|---|
| `Logger` and `LoggerContext`: a zerolog logger on stderr, which uses colour only when stderr is a terminal | `utils/logging.go` |
| `ServerConfig.ServeInsecure` and `DialInsecure`: a gRPC server whose every call leaves one access line, and the cleartext dial | `utils/grpc.go` |
| `ClientConfig` and `DialTLS`: the TLS dial, with a client certificate when there is one | `utils/tls.go` |
| `BearerToken`: a token sent on every call, which refuses a connection without TLS and never prints | `utils/token.go` |

And `tlstest`, for tests only: an authority made for one test, and the server and client
certificates it issues.

## The gRPC helpers do not know the protocol

The keepalive two peers agree on, and the metadata key that ties their logs together, are
part of a contract, and that contract lives elsewhere: for Cams, in `cams-api/wire`. These
helpers therefore take them from the caller:

```go
cfg := utils.ServerConfig{ListenAddr: addr, SessionKey: wire.KeySession}
srv, err := cfg.ServeInsecure(wire.ServerOptions()...)

cnx, err := utils.DialInsecure(ctx, endpoint, wire.DialOptions()...)
```

The TLS dial reads its files once, and the token travels on top of it:

```go
tlsCfg := utils.ClientConfig{PathCA: ca, PathCrt: crt, PathKey: key}
creds, err := tlsCfg.Credentials()

token, err := utils.NewBearerToken(os.Getenv("TOKEN"))
cnx, err := utils.DialTLS(ctx, endpoint, creds,
    append(wire.DialOptions(), grpc.WithPerRPCCredentials(token))...)
```

A caller that passes nothing gets gRPC's defaults, so it has **no keepalive**, and its
access lines have no `session` field.

**There is no TLS server.** In Cams, TLS ends at the proxy in front of the hub, and the
processes behind it serve cleartext on a network only the proxy shares with the outside.
The client side is what crosses that proxy, so the client side is what speaks TLS.

## Licence

[MPL-2.0](LICENSE). The authors are listed in [AUTHORS](AUTHORS).
