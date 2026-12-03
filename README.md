# authenticode

Signs Windows programs on a home PC with the at-terminal certificate, the one every release
carries, so a local build is signed as a release is
([AHT-229](https://openproject.home.romaine.life/wp/AHT-229)). Like the release suite's signing
([pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)'
`suites/release/sign-windows.ps1`), the signature is SHA-256 with no timestamp.

- `Install(pfx, password, thumbprint)`: puts the certificate in the user's own store
  (`CurrentUser\My`) with its private key marked non-exportable. home-sync does this on every
  home PC.
- `Installed(thumbprint)` and `Remove(thumbprint)`: whether it is there, and taking it out.
- `Sign(file)`: signs an exe or dll with it. sign-build runs this on a local build.
- `Thumbprint(der)`: a certificate's SHA-1 thumbprint, as Windows shows it.

Windows only. It was at-home-tools' `internal/authenticode` until shared packages got
repositories of their own ([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)).

## Using it

```text
require forgejo.romaine.life/romaine-life/authenticode v0.1.1
```

```go
import "forgejo.romaine.life/romaine-life/authenticode"

if ok, err := authenticode.Installed(thumb); err == nil && !ok {
    err = authenticode.Install(pfx, password, thumb)
}
```

**Rust** (`authenticode`, by git tag): a Go module and a Rust crate (`rust/`) with the same
behavior, taken as [logline](https://forgejo.romaine.life/romaine-life/logline) is. The Go goes
when its last Go importer has converted
([ATT-52](https://openproject.home.romaine.life/wp/ATT-52)). Like the Go, the crate is empty
off Windows.

```toml
authenticode = { git = "https://forgejo.romaine.life/romaine-life/authenticode", tag = "v0.1.2" }
```

```rust
if authenticode::installed(&thumb) == Ok(false) {
    authenticode::install(&pfx, &password, &thumb)?;
}
authenticode::sign(&exe)?;
```

| Go | Rust |
| --- | --- |
| `Subject` | `SUBJECT` |
| `Install(pfx, password, thumbprint)` | `install(&pfx, &password, &thumbprint)` |
| `Installed(thumbprint)`, `Remove(thumbprint)` | `installed(&thumbprint)`, `remove(&thumbprint)` |
| `Sign(file)` | `sign(path)` |
| `Thumbprint(der)` | `thumbprint(&der)` |

Errors read as the Go's, Windows' messages included. A certificate is read as Go's
`x509.ParseCertificate` reads it to choose the signing one: a negative serial number, an RSA
key that isn't positive, or an elliptic curve Go doesn't know makes it unreadable, as in Go;
Go's check that a curve key's point lies on its curve is not made. Measured against the Go
with one throwaway certificate: the 511 certificates in this PC's user and machine stores read
the same (5 unreadable to both), the 30 installs, checks, signings and removals give the same
answers, and the programs each signs are byte-identical.

## Testing

`go test ./...` and `cargo test` on Windows. The install-and-sign test makes a throwaway certificate, installs
it in the user's store the way home-sync installs the at-terminal one, signs a program with it
and removes the certificate and its key after. It skips in CI, whose runner can't hold a user
key, and in an elevated process.

## Shipping

A library: the `release-module` topic in pipeline-templates' `fleet.json` tags each merge that
changes the code, and every fleet repository whose `go.mod` requires it gets a take-up. Forgejo
pushes it to its public GitHub copy, which `proxy.golang.org` serves to builds outside CI.
