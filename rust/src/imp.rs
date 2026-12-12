use std::ffi::{OsStr, c_void};
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::time::SystemTime;

use sha1::{Digest, Sha1};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Security::Cryptography::{
    CALG_SHA_256, CERT_CONTEXT, CERT_KEY_PROV_INFO_PROP_ID, CERT_KEY_SPEC, CERT_NCRYPT_KEY_SPEC,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_CURRENT_USER, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG,
    CRYPT_INTEGER_BLOB, CRYPT_USER_KEYSET, CertAddCertificateContextToStore, CertCloseStore,
    CertDeleteCertificateFromStore, CertDuplicateCertificateContext, CertEnumCertificatesInStore,
    CertFreeCertificateContext, CertGetCertificateContextProperty, CertOpenStore,
    CryptAcquireCertificatePrivateKey, CryptReleaseContext, HCERTSTORE,
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, NCryptFreeObject, PFXImportCertStore, SIGNER_CERT,
    SIGNER_CERT_0, SIGNER_CERT_POLICY_CHAIN, SIGNER_CERT_STORE, SIGNER_CERT_STORE_INFO,
    SIGNER_CONTEXT, SIGNER_FILE_INFO, SIGNER_NO_ATTR, SIGNER_SIGNATURE_INFO, SIGNER_SUBJECT_FILE,
    SIGNER_SUBJECT_INFO, SIGNER_SUBJECT_INFO_0, SignerFreeSignerContext, SignerSignEx2,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_ARGUMENT_ARRAY, FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS,
    FormatMessageW,
};

/// The common name of the certificate releases are signed with.
pub const SUBJECT: &str = "at-terminal";

/// What failed, in the Go package's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub(crate) String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A Windows error code as Go's `syscall.Errno` words it: the system's English message,
/// or the default language's, or "winapi error #N".
pub(crate) fn errno_text(code: u32) -> String {
    let mut buf = [0u16; 300];
    let flags =
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ARGUMENT_ARRAY | FORMAT_MESSAGE_IGNORE_INSERTS;
    let english = 0x0409; // LANG_ENGLISH, SUBLANG_ENGLISH_US
    let mut n = 0;
    for lang in [english, 0] {
        // SAFETY: the buffer and its length in characters are passed together.
        n = unsafe {
            FormatMessageW(
                flags,
                null(),
                code,
                lang,
                buf.as_mut_ptr(),
                buf.len() as u32,
                null(),
            )
        } as usize;
        if n > 0 {
            break;
        }
    }
    if n == 0 {
        return format!("winapi error #{code}");
    }
    while n > 0 && (buf[n - 1] == u16::from(b'\n') || buf[n - 1] == u16::from(b'\r')) {
        n -= 1;
    }
    String::from_utf16_lossy(&buf[..n])
}

fn last_error() -> String {
    // SAFETY: reads the calling thread's last error.
    errno_text(unsafe { GetLastError() })
}

/// Go's `windows.UTF16PtrFromString`: a string with a NUL in it is refused.
fn wide(s: &OsStr) -> Result<Vec<u16>, Error> {
    let mut w: Vec<u16> = s.encode_wide().collect();
    if w.contains(&0) {
        return Err(Error("invalid argument".to_string()));
    }
    w.push(0);
    Ok(w)
}

/// A certificate's SHA-1 thumbprint as Windows shows it, upper-case hex.
pub fn thumbprint(der: &[u8]) -> String {
    Sha1::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// Whether two thumbprints name the same certificate. Go compares them with
/// `strings.EqualFold`; a thumbprint is hex, whose letters fold only as ASCII does.
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// A store, closed when dropped.
struct Store(HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this crate and is closed once.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// A certificate this crate holds a reference to, freed when dropped.
struct Cert(*const CERT_CONTEXT);

impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY: the context is one this crate duplicated, freed once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// The certificate's encoded bytes.
///
/// # Safety
/// `c` must be a live certificate context.
unsafe fn der<'a>(c: *const CERT_CONTEXT) -> &'a [u8] {
    // SAFETY: a live context's encoding is cbCertEncoded bytes at pbCertEncoded.
    unsafe { std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize) }
}

fn has_private_key(c: *const CERT_CONTEXT) -> bool {
    let mut n = 0u32;
    // SAFETY: a size query on a live context.
    let r = unsafe {
        CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, null_mut(), &mut n)
    };
    r != 0 && n > 0
}

/// Whether the certificate's private key opens, silently: a certificate can still name a
/// key container that is gone (upstairspc's profile deletion, SES-976), and signing with it
/// then fails with 0x80092006. The key is opened and freed here, not cached on the context.
fn key_opens(c: *const CERT_CONTEXT) -> bool {
    let mut key: HCRYPTPROV_OR_NCRYPT_KEY_HANDLE = 0;
    let mut spec: CERT_KEY_SPEC = 0;
    let mut free = 0;
    // SAFETY: a live context; the out-parameters are this frame's.
    let ok = unsafe {
        CryptAcquireCertificatePrivateKey(
            c,
            CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG,
            null(),
            &mut key,
            &mut spec,
            &mut free,
        )
    };
    if ok == 0 || key == 0 {
        return false;
    }
    if free != 0 {
        // SAFETY: a handle this call opened and the caller is to free, of the kind spec says.
        unsafe {
            if spec == CERT_NCRYPT_KEY_SPEC {
                NCryptFreeObject(key);
            } else {
                CryptReleaseContext(key, 0);
            }
        }
    }
    true
}

fn open_my(flags: u32) -> Result<Store, Error> {
    let name: Vec<u16> = "My\0".encode_utf16().collect();
    // SAFETY: the provider takes the store's name as a NUL-ended wide string.
    let s = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM as usize as *const u8,
            0,
            0,
            CERT_SYSTEM_STORE_CURRENT_USER | flags,
            name.as_ptr() as *const c_void,
        )
    };
    if s.is_null() {
        return Err(Error(format!("opening CurrentUser\\My: {}", last_error())));
    }
    Ok(Store(s))
}

/// Calls `f` on every certificate in the store until it returns true, and returns that
/// certificate.
fn each(store: &Store, mut f: impl FnMut(*const CERT_CONTEXT) -> bool) -> Option<Cert> {
    let mut c: *const CERT_CONTEXT = null();
    loop {
        // SAFETY: the enumeration frees the context it is handed and returns the next.
        c = unsafe { CertEnumCertificatesInStore(store.0, c) };
        if c.is_null() {
            return None;
        }
        if f(c) {
            // SAFETY: c is live; the duplicate outlives the enumeration, which is freed.
            let dup = unsafe { CertDuplicateCertificateContext(c) };
            unsafe { CertFreeCertificateContext(c) };
            return Some(Cert(dup));
        }
    }
}

/// Whether the user's store holds the certificate with this thumbprint and a private key
/// that opens. A certificate whose key is gone isn't installed, so home-sync installs it
/// again.
pub fn installed(thumb: &str) -> Result<bool, Error> {
    let store = open_my(CERT_STORE_READONLY_FLAG)?;
    // SAFETY: each hands f live contexts.
    let found = each(&store, |c| {
        same(&thumbprint(unsafe { der(c) }), thumb) && has_private_key(c) && key_opens(c)
    });
    Ok(found.is_some())
}

/// Puts the PFX's certificate with this thumbprint, and its private key, in the user's
/// store. The key is kept in the user's key store, not exportable. A PFX holding no
/// certificate with the thumbprint is refused.
pub fn install(pfx: &[u8], password: &str, thumb: &str) -> Result<(), Error> {
    if pfx.is_empty() {
        return Err(Error("the PFX is empty".to_string()));
    }
    let pw = wide(OsStr::new(password))?;
    let blob = CRYPT_INTEGER_BLOB {
        cbData: pfx.len() as u32,
        pbData: pfx.as_ptr() as *mut u8,
    };
    // SAFETY: the blob points at the PFX's bytes, which outlive the call.
    let temp = unsafe { PFXImportCertStore(&blob, pw.as_ptr(), CRYPT_USER_KEYSET) };
    if temp.is_null() {
        return Err(Error(format!("reading the PFX: {}", last_error())));
    }
    let temp = Store(temp);
    // SAFETY: each hands f live contexts.
    let Some(c) = each(&temp, |c| same(&thumbprint(unsafe { der(c) }), thumb)) else {
        return Err(Error(format!("the PFX holds no certificate {thumb}")));
    };
    if !has_private_key(c.0) {
        return Err(Error(format!(
            "the PFX holds certificate {thumb} without its private key"
        )));
    }
    let store = open_my(0)?;
    // SAFETY: a live context added to an open store.
    let ok = unsafe {
        CertAddCertificateContextToStore(store.0, c.0, CERT_STORE_ADD_REPLACE_EXISTING, null_mut())
    };
    if ok == 0 {
        return Err(Error(format!(
            "adding it to CurrentUser\\My: {}",
            last_error()
        )));
    }
    Ok(())
}

/// Deletes the certificate with this thumbprint from the user's store, if it is there. Its
/// key container stays; tests use it to clean up.
pub fn remove(thumb: &str) -> Result<(), Error> {
    let store = open_my(0)?;
    loop {
        // SAFETY: each hands f live contexts.
        let Some(c) = each(&store, |c| same(&thumbprint(unsafe { der(c) }), thumb)) else {
            return Ok(());
        };
        // Deleting frees the context, whether or not it succeeds.
        let c = std::mem::ManuallyDrop::new(c);
        // SAFETY: a live context from this store.
        if unsafe { CertDeleteCertificateFromStore(c.0) } == 0 {
            return Err(Error(last_error()));
        }
    }
}

/// A Go string from an X.509 name's value, as Go's x509 parser reads one
/// (`parseASN1String`): the six string types it knows, each checked as Go checks it; any
/// other fails the certificate.
pub(crate) fn asn1_string(tag: u8, value: &[u8]) -> Option<Vec<u8>> {
    let printable = |b: u8| {
        b.is_ascii_alphanumeric()
            || (b'\''..=b')').contains(&b)
            || (b'+'..=b'/').contains(&b)
            || b" :=?*&".contains(&b)
    };
    match tag {
        20 => Some(value.to_vec()), // T61String
        19 => value.iter().all(|&b| printable(b)).then(|| value.to_vec()),
        12 => std::str::from_utf8(value).ok().map(|_| value.to_vec()),
        30 => {
            // BMPString: UTF-16 big-endian, a trailing NUL dropped.
            if !value.len().is_multiple_of(2) {
                return None;
            }
            let mut v = value;
            if v.len() >= 2 && v[v.len() - 1] == 0 && v[v.len() - 2] == 0 {
                v = &v[..v.len() - 2];
            }
            let units: Vec<u16> = v
                .chunks(2)
                .map(|p| u16::from(p[0]) << 8 | u16::from(p[1]))
                .collect();
            Some(String::from_utf16_lossy(&units).into_bytes())
        }
        22 => value.is_ascii().then(|| value.to_vec()), // IA5String
        18 => value
            .iter()
            .all(|&b| b.is_ascii_digit() || b == b' ')
            .then(|| value.to_vec()), // NumericString
        _ => None,
    }
}

/// What signing reads of a certificate, as Go's `x509.ParseCertificate` gives it: the
/// subject's common name (its last, as Go keeps), and when it is valid. `None` when Go
/// couldn't parse it.
pub(crate) struct Parsed {
    pub(crate) common_name: Vec<u8>,
    pub(crate) not_before: SystemTime,
    pub(crate) not_after: SystemTime,
}

pub(crate) fn parse(der_bytes: &[u8]) -> Option<Parsed> {
    use x509_cert::der::{Decode, Tagged};
    let cert = x509_cert::Certificate::from_der(der_bytes).ok()?;
    let tbs = &cert.tbs_certificate;
    // Go refuses a negative serial number, and a public key it can't use (key_ok).
    if tbs
        .serial_number
        .as_bytes()
        .first()
        .is_some_and(|b| b & 0x80 != 0)
    {
        return None;
    }
    if !key_ok(&tbs.subject_public_key_info) {
        return None;
    }
    const CN: x509_cert::der::asn1::ObjectIdentifier =
        x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
    let mut common_name = Vec::new();
    for (i, name) in [&tbs.issuer, &tbs.subject].into_iter().enumerate() {
        for rdn in name.0.iter() {
            for atv in rdn.0.iter() {
                let s = asn1_string(atv.value.tag().octet(), atv.value.value())?;
                if i == 1 && atv.oid == CN {
                    common_name = s;
                }
            }
        }
    }
    Some(Parsed {
        common_name,
        not_before: SystemTime::UNIX_EPOCH + tbs.validity.not_before.to_unix_duration(),
        not_after: SystemTime::UNIX_EPOCH + tbs.validity.not_after.to_unix_duration(),
    })
}

/// One DER element of `tag` read off the front of `b`, as Go's cryptobyte reads one (a
/// length in its shortest form): its contents and what follows.
fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&t, rest) = b.split_first()?;
    let (&l, rest) = rest.split_first()?;
    if t != tag {
        return None;
    }
    let (len, rest) = if l < 0x80 {
        (usize::from(l), rest)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 || rest.len() < n || rest[0] == 0 {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, &x| a << 8 | usize::from(x));
        if len < 0x80 {
            return None;
        }
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| rest.split_at(len))
}

/// An INTEGER's contents as Go's cryptobyte accepts them: present and minimally encoded.
fn minimal_int(c: &[u8]) -> bool {
    match c {
        [] => false,
        [0, b, ..] if b & 0x80 == 0 => false,
        [0xff, b, ..] if b & 0x80 != 0 => false,
        _ => true,
    }
}

/// Whether Go's parser takes the public key: an RSA key with NULL parameters, a modulus
/// and exponent that are positive integers (the exponent within an int64); an elliptic
/// curve key on one of the four NIST curves Go knows, as an uncompressed point of their
/// size; an Ed25519 or X25519 key of 32 bytes with no parameters. Go also checks the
/// point lies on its curve, which this does not. Any other algorithm Go keeps unparsed,
/// without failing.
fn key_ok(spki: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> bool {
    use x509_cert::der::Encode;
    let oid = spki.algorithm.oid.to_string();
    let params = spki.algorithm.parameters.as_ref();
    let key = spki.subject_public_key.raw_bytes();
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            if params.and_then(|p| p.to_der().ok()).as_deref() != Some(&[5, 0][..]) {
                return false;
            }
            let Some((seq, _)) = tlv(key, 0x30) else {
                return false;
            };
            let Some((n, rest)) = tlv(seq, 0x02) else {
                return false;
            };
            let Some((e, _)) = tlv(rest, 0x02) else {
                return false;
            };
            let positive = |c: &[u8]| c[0] & 0x80 == 0 && c.iter().any(|&b| b != 0);
            minimal_int(n) && minimal_int(e) && e.len() <= 8 && positive(n) && positive(e)
        }
        "1.2.840.10045.2.1" => {
            let size = match params
                .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
            {
                Some(c) if c.to_string() == "1.3.132.0.33" => 28,
                Some(c) if c.to_string() == "1.2.840.10045.3.1.7" => 32,
                Some(c) if c.to_string() == "1.3.132.0.34" => 48,
                Some(c) if c.to_string() == "1.3.132.0.35" => 66,
                _ => return false,
            };
            key.len() == 1 + 2 * size && key[0] == 4
        }
        "1.3.101.112" | "1.3.101.110" => params.is_none() && key.len() == 32,
        _ => true,
    }
}

/// The certificate local builds are signed with: the user's CN=at-terminal certificate
/// with a private key, valid now, the latest to expire.
fn signing_certificate(subject: &str) -> Result<Cert, Error> {
    let store = open_my(CERT_STORE_READONLY_FLAG)?;
    let now = SystemTime::now();
    let mut best: Option<(Cert, SystemTime)> = None;
    each(&store, |c| {
        // SAFETY: each hands f live contexts.
        let Some(x) = parse(unsafe { der(c) }) else {
            return false;
        };
        if x.common_name != subject.as_bytes()
            || now < x.not_before
            || now > x.not_after
            || !has_private_key(c)
        {
            return false;
        }
        if best.as_ref().is_none_or(|(_, end)| x.not_after > *end) {
            // SAFETY: c is live; the duplicate is this crate's to free.
            best = Some((
                Cert(unsafe { CertDuplicateCertificateContext(c) }),
                x.not_after,
            ));
        }
        false
    });
    best.map(|(c, _)| c).ok_or_else(|| {
        Error(format!(
            "CurrentUser\\My has no CN={subject} certificate with its private key; home-sync installs it (atTerminal.signingSecretPath in machine/state.json)"
        ))
    })
}

/// Signs the program with the at-terminal certificate, replacing any signature it carries.
pub fn sign(file: impl AsRef<Path>) -> Result<(), Error> {
    sign_with(file.as_ref(), SUBJECT)
}

pub(crate) fn sign_with(file: &Path, subject: &str) -> Result<(), Error> {
    let cert = signing_certificate(subject)?;
    let name = wide(file.as_os_str())?;
    let mut fi = SIGNER_FILE_INFO {
        cbSize: size_of::<SIGNER_FILE_INFO>() as u32,
        pwszFileName: name.as_ptr(),
        hFile: null_mut(),
    };
    let mut index = 0u32;
    let si = SIGNER_SUBJECT_INFO {
        cbSize: size_of::<SIGNER_SUBJECT_INFO>() as u32,
        pdwIndex: &mut index,
        dwSubjectChoice: SIGNER_SUBJECT_FILE,
        Anonymous: SIGNER_SUBJECT_INFO_0 {
            pSignerFileInfo: &mut fi,
        },
    };
    let mut csi = SIGNER_CERT_STORE_INFO {
        cbSize: size_of::<SIGNER_CERT_STORE_INFO>() as u32,
        pSigningCert: cert.0,
        dwCertPolicy: SIGNER_CERT_POLICY_CHAIN, // the signature carries the certificate
        hCertStore: null_mut(),
    };
    let sc = SIGNER_CERT {
        cbSize: size_of::<SIGNER_CERT>() as u32,
        dwCertChoice: SIGNER_CERT_STORE,
        Anonymous: SIGNER_CERT_0 {
            pCertStoreInfo: &mut csi,
        },
        hwnd: null_mut(),
    };
    // SAFETY: an all-zero SIGNER_SIGNATURE_INFO is valid; the fields used are set below.
    let mut sig: SIGNER_SIGNATURE_INFO = unsafe { std::mem::zeroed() };
    sig.cbSize = size_of::<SIGNER_SIGNATURE_INFO>() as u32;
    sig.algidHash = CALG_SHA_256;
    sig.dwAttrChoice = SIGNER_NO_ATTR;
    let mut ctx: *mut SIGNER_CONTEXT = null_mut();
    // SAFETY: every structure is alive for the call and sized as mssign32.h has it.
    let hr = unsafe {
        SignerSignEx2(
            0,
            &si,
            &sc,
            &sig,
            null(),
            0,
            null(),
            null(),
            null(),
            null(),
            &mut ctx,
            null(),
            null(),
        )
    };
    if !ctx.is_null() {
        // SAFETY: the context SignerSignEx2 returned, freed once.
        unsafe { SignerFreeSignerContext(ctx) };
    }
    if hr != 0 {
        return Err(Error(format!(
            "signing {}: {}",
            file.display(),
            errno_text(hr as u32)
        )));
    }
    Ok(())
}
