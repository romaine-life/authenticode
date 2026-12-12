# authenticode

Signs Windows programs on a home PC with the at-terminal certificate, the one every release
carries, so a local build is signed as a release is
([AHT-229](https://openproject.home.romaine.life/wp/AHT-229)). Like the release suite's signing
([pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)'
`suites/release/sign-windows.ps1`), the signature is SHA-256 with no timestamp.

- `install(&pfx, &password, &thumbprint)`: puts the certificate in the user's own store
  (`CurrentUser\My`) with its private key marked non-exportable. home-sync does this on every
  home PC.
- `installed(&thumbprint)` and `remove(&thumbprint)`: whether it is there with a private key
  that opens, and taking it out. A certificate whose key container is gone isn't installed, so
  home-sync installs it again ([SES-976](https://openproject.home.romaine.life/wp/SES-976)).
- `sign(path)`: signs an exe or dll with it. [sign-build](https://forgejo.romaine.life/romaine-life/sign-build)
  runs this on a local build.
- `thumbprint(&der)`: a certificate's SHA-1 thumbprint, as Windows shows it.
- `SUBJECT`: the certificate's common name, `at-terminal`.

Windows only: elsewhere the crate is empty. It was at-home-tools' `internal/authenticode` until
shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)). It was a Go package with this
Rust crate beside it until sign-build, its last Go importer, became Rust
([ORD-123](https://openproject.home.romaine.life/wp/ORD-123)); its Go releases (up to v0.1.2)
keep their tags.

## Using it

```toml
authenticode = { git = "https://forgejo.romaine.life/romaine-life/authenticode", tag = "v0.1.2" }
```

```rust
if authenticode::installed(&thumb) == Ok(false) {
    authenticode::install(&pfx, &password, &thumb)?;
}
authenticode::sign(&exe)?;
```

Errors read as the Go package's did, Windows' messages included. A certificate is read as Go's
`x509.ParseCertificate` reads it to choose the signing one: a negative serial number, an RSA
key that isn't positive, or an elliptic curve Go doesn't know makes it unreadable; Go's check
that a curve key's point lies on its curve is not made.

## Testing

`cargo test` on Windows. The install-and-sign test makes a throwaway certificate, installs it in
the user's store the way home-sync installs the at-terminal one, signs a program with it and
removes the certificate and its key after. It skips in CI, whose runner can't hold a user key,
and in an elevated process.

## Shipping

A library: the `release-module` topic in pipeline-templates' `fleet.json` tags each merge that
changes the code, and programs take it by that git tag.
