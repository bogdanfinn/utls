# utls (tls-client fork)

Fork of `github.com/refraction-networking/utls` (git remote `upstream`) for `github.com/bogdanfinn/tls-client`.
Module `github.com/bogdanfinn/utls`, default branch `master`, tags `vX.Y.Z-barnius`.

Lowest module of the dependency chain: `fhttp`, `quic-go-utls`, `websocket` and `tls-client` all import it. A
change here only reaches `tls-client` after a release here and version bumps upwards.

## Rules

- Keep the diff against upstream minimal and in upstream style, so upstream changes can still be merged. Prefer
  adding to the `u_*.go` files over changing the `crypto/tls`-derived files.
- Every change can alter the ClientHello of every profile in `tls-client`; check the result against a fingerprint
  echo service.
- Commands: `go build ./... && go vet ./...`, tests per package with `go test -run <Test>`.
