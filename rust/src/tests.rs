//! Go's install-and-sign test carried over, and the parts it relies on that Go had no test
//! for: the thumbprint, the names Go's parser accepts, and Go's wording of an error.

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::imp::{asn1_string, errno_text, sign_with};
use crate::{Error, install, installed};

fn low_integrity() -> bool {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
        TokenIntegrityLevel,
    };
    let mut n = 0u32;
    // SAFETY: a size query, then a read into a buffer of that size.
    unsafe {
        // GetCurrentProcessToken, an inline function in the headers: the pseudo-handle -4.
        let tok = -4isize as windows_sys::Win32::Foundation::HANDLE;
        GetTokenInformation(tok, TokenIntegrityLevel, std::ptr::null_mut(), 0, &mut n);
        let mut b = vec![0u64; (n as usize).div_ceil(8)];
        assert!(
            GetTokenInformation(tok, TokenIntegrityLevel, b.as_mut_ptr().cast(), n, &mut n) != 0,
            "reading the token's integrity level"
        );
        let sid = (*(b.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        *GetSidSubAuthority(sid, u32::from(count) - 1) < 0x2000 // SECURITY_MANDATORY_MEDIUM_RID
    }
}

fn powershell(script: &str) -> String {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "powershell: {text}");
    text.trim().to_string()
}

/// Why a test that makes a throwaway key can't run here, if it can't.
fn no_user_key() -> Option<&'static str> {
    if low_integrity() {
        // Windows refuses a low-integrity process (a test built in an agent-writable folder)
        // creating a key; home-sync installs from medium or high.
        return Some("needs a medium-integrity process to create the throwaway key");
    }
    if std::env::var("FORGEJO_ACTIONS").as_deref() == Ok("true")
        || std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
    {
        // The Windows runner logs on with no password (S4U), and Windows won't let such a
        // logon create or use a key in the user's store; sign-build doesn't sign there.
        return Some("CI's runner can't hold a user key");
    }
    None
}

/// Removes the throwaway certificate, and the key it names, from the user's store.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &format!(
                r"Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq '{}' | ForEach-Object {{ Remove-Item -LiteralPath $_.PSPath -DeleteKey -ErrorAction SilentlyContinue; Remove-Item -LiteralPath $_.PSPath -ErrorAction SilentlyContinue }}",
                self.0
            )])
            .status();
    }
}

/// A throwaway code-signing certificate's PFX (password "pw"), its thumbprint and subject,
/// with nothing of it left in the user's store.
fn throwaway_pfx(dir: &std::path::Path) -> (Vec<u8>, String, String) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let subject = format!("authenticode-rust-test-{nanos}");
    let pfx_file = dir.join("test.pfx");
    // Made exportable only to write the PFX, then deleted with its key before install.
    // One line: powershell.exe -Command runs only a script's first line.
    let thumb = powershell(&format!(
        r"$c = New-SelfSignedCertificate -Subject 'CN={subject}' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(1); try {{ Export-PfxCertificate -Cert $c -FilePath '{}' -Password (ConvertTo-SecureString -String 'pw' -Force -AsPlainText) -ErrorAction Stop | Out-Null }} finally {{ Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $c.Thumbprint) -DeleteKey }}; $c.Thumbprint",
        pfx_file.display()
    ));
    (std::fs::read(&pfx_file).unwrap(), thumb, subject)
}

/// A throwaway certificate's PFX goes into the user's store the way home-sync installs the
/// at-terminal one, and a program is signed with it and carries that certificate's
/// signature. The certificate and its key are removed after.
#[test]
fn install_and_sign() {
    if let Some(why) = no_user_key() {
        eprintln!("skipped: {why}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (pfx, thumb, subject) = throwaway_pfx(dir.path());
    let _cleanup = Cleanup(thumb.clone());

    assert_eq!(installed(&thumb), Ok(false), "installed before install");
    assert!(
        install(&pfx, "wrong", &thumb).is_err(),
        "a wrong password installed it"
    );
    assert!(
        install(&pfx, "pw", &format!("00{}", &thumb[2..])).is_err(),
        "a PFX without the pinned certificate installed"
    );
    install(&pfx, "pw", &thumb).unwrap();
    assert_eq!(installed(&thumb), Ok(true), "not installed after install");

    let out = powershell(&format!(
        r"(Get-Item Cert:\CurrentUser\My\{thumb}).PrivateKey -ne $null; try {{ $k = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey((Get-Item Cert:\CurrentUser\My\{thumb})); [Convert]::ToBase64String($k.ExportPkcs8PrivateKey()).Length }} catch {{ 'not exportable' }}"
    ));
    assert!(
        out.ends_with("not exportable"),
        "the installed key can be exported: {out}"
    );

    let exe = std::env::current_exe().unwrap();
    let prog = dir.path().join("prog.exe");
    std::fs::copy(&exe, &prog).unwrap();
    sign_with(&prog, &subject).unwrap();
    // Untrusted here (a throwaway root), but a signature by this certificate whose hash
    // matches the file.
    let got = powershell(&format!(
        r#"$s = Get-AuthenticodeSignature -LiteralPath '{}'; "$($s.SignerCertificate.Thumbprint) $($s.Status)""#,
        prog.display()
    ));
    assert!(
        got.starts_with(&format!("{thumb} "))
            && !got.contains("HashMismatch")
            && !got.contains("NotSigned"),
        "signature: {got}"
    );
}

/// The certificate stays and its key is gone, as upstairspc's profile deletion left the
/// at-terminal one (SES-976), where signing failed with 0x80092006 and home-sync, reading
/// it as installed, never put the key back: that isn't installed, and an install over it
/// puts the key back. One install only, so no other container holds a copy of the key.
#[test]
fn a_certificate_whose_key_is_gone_is_not_installed() {
    if let Some(why) = no_user_key() {
        eprintln!("skipped: {why}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (pfx, thumb, _) = throwaway_pfx(dir.path());
    let _cleanup = Cleanup(thumb.clone());
    install(&pfx, "pw", &thumb).unwrap();
    assert_eq!(installed(&thumb), Ok(true), "not installed after install");

    // certutil deletes the container the certificate names, by its name and provider.
    let gone = powershell(&format!(
        r"$o = certutil -user -store My {thumb}; $n = ($o | Select-String 'Key Container = (.+)').Matches[0].Groups[1].Value.Trim(); $p = ($o | Select-String 'Provider = (.+)').Matches[0].Groups[1].Value.Trim(); certutil -user -csp $p -delkey $n | Out-Null; $a = certutil -user -store My {thumb}; if (-not ($a -match 'Cert Hash')) {{ 'certificate gone' }} elseif ($a -match 'Missing stored keyset') {{ 'key gone' }} else {{ 'key still there' }}"
    ));
    assert_eq!(gone, "key gone", "deleting the key alone");
    assert_eq!(
        installed(&thumb),
        Ok(false),
        "a certificate whose key is gone reads as installed"
    );
    install(&pfx, "pw", &thumb).unwrap();
    assert_eq!(
        installed(&thumb),
        Ok(true),
        "not installed after installing over the lost key"
    );
}

#[test]
fn a_thumbprint_is_upper_case_sha1() {
    assert_eq!(
        crate::thumbprint(b"abc"),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
}

/// Each answer here is what Go's x509 parser gives for the same name value.
#[test]
fn names_are_read_as_go_reads_them() {
    assert_eq!(
        asn1_string(19, b"at-terminal"),
        Some(b"at-terminal".to_vec())
    );
    assert_eq!(asn1_string(19, b"a*b&c"), Some(b"a*b&c".to_vec()));
    assert_eq!(asn1_string(19, b"a_b"), None);
    assert_eq!(asn1_string(12, &[0xff]), None);
    assert_eq!(asn1_string(20, &[0xff]), Some(vec![0xff]));
    assert_eq!(asn1_string(22, &[0x80]), None);
    assert_eq!(asn1_string(18, b"12 3"), Some(b"12 3".to_vec()));
    assert_eq!(asn1_string(18, b"12a"), None);
    assert_eq!(asn1_string(30, &[0, b'a', 0, 0]), Some(b"a".to_vec()));
    assert_eq!(asn1_string(30, &[0, b'a', 0]), None);
    assert_eq!(asn1_string(4, b"x"), None);
}

#[test]
fn errors_are_worded_as_go_words_them() {
    assert_eq!(errno_text(5), "Access is denied.");
    assert_eq!(errno_text(0x8009_2004), "Cannot find object or property.");
    assert_eq!(errno_text(0x7fff_fff0), "winapi error #2147483632");
    assert_eq!(
        install(&[], "pw", "00"),
        Err(Error("the PFX is empty".into()))
    );
    assert_eq!(
        install(b"x", "p\0w", "00"),
        Err(Error("invalid argument".into()))
    );
}
