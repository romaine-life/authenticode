//! Signs Windows programs on a home PC with the at-terminal certificate, the one every
//! release carries, so a local build is signed as a release is (AHT-229), as the Go package
//! does. home-sync installs the certificate, with its private key marked non-exportable, in
//! the user's own store (CurrentUser\My); sign-build signs with it. Like the release suite's
//! signing (pipeline-templates suites/release/sign-windows.ps1), the signature is SHA-256
//! with no timestamp.
//!
//! Windows only, as the Go package is: elsewhere the crate is empty.

#[cfg(windows)]
mod imp;
#[cfg(windows)]
pub use imp::*;

#[cfg(all(windows, test))]
mod tests;
