# authenticode: the Go and Rust comparison (ATT-85)

The harness that compared the Rust crate with the Go package before
[authenticode pull request 4](https://forgejo.romaine.life/romaine-life/authenticode/pulls/4).
It lives on this branch only and isn't merged. Paths in it name the machine it ran on (nelsonpc).

- `setup.ps1 -dir <folder>` makes one throwaway code-signing certificate and writes its PFX
  (password `pw`), `.cer`, thumbprint and subject. It then deletes the certificate and its key
  from the store.
- `goh/` is the Go side: a copy of the Go package, plus `export_windows.go`, which exposes
  `signWith` and lists each store's certificates as Go's x509 parser reads them.
  `goh.exe <setup folder> <work folder>` prints one line per store certificate and per
  operation (installs, checks, signings, removals).
- `compare.rs` is the Rust side. It is an ignored test that goes inside the crate as
  `rust/src/imp/compare.rs` (with `#[cfg(test)] mod compare;` in `imp.rs`), run with
  `CMP_SETUP`, `CMP_WORK` and `CMP_OUT` set and `cargo test -- --ignored compare`.
- `why/` printed why Go refuses the certificates it can't parse.

Result: the 511 store certificates and 30 operations gave the same output, and the signed
programs were byte-identical.
