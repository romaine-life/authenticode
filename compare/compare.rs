//! The comparison with the Go, run by hand (CMP_SETUP, CMP_WORK, CMP_OUT); not committed.
use super::*;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn stores(out: &mut String, flag: u32, name: &str) {
    let n: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let s = unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM as usize as *const u8, 0, 0, flag | CERT_STORE_READONLY_FLAG, n.as_ptr() as *const c_void) };
    if s.is_null() {
        writeln!(out, "store {flag:x}/{name} open {name}: {}", last_error()).unwrap();
        return;
    }
    let s = Store(s);
    each(&s, |c| {
        let d = unsafe { der(c) };
        match parse(d) {
            None => writeln!(out, "store {flag:x}/{name} {} unparsed", thumbprint(d)).unwrap(),
            Some(x) => {
                let secs = |t: SystemTime| t.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
                let cn: String = x.common_name.iter().map(|b| format!("{b:02x}")).collect();
                writeln!(out, "store {flag:x}/{name} {} {cn} {} {} key={}", thumbprint(d), secs(x.not_before), secs(x.not_after), has_private_key(c)).unwrap()
            }
        }
        false
    });
}

fn ps(out: &mut String, script: &str) {
    let o = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", script]).output().unwrap();
    if !o.status.success() {
        writeln!(out, "POWERSHELL FAILED").unwrap();
    }
    let t = String::from_utf8_lossy(&o.stdout);
    if !t.trim().is_empty() {
        out.push_str(&t);
    }
}

fn e(r: Result<(), Error>) -> String {
    match r { Ok(()) => "<nil>".into(), Err(e) => e.0 }
}

#[test]
#[ignore]
fn compare() {
    let dir = PathBuf::from(std::env::var("CMP_SETUP").unwrap());
    let work = PathBuf::from(std::env::var("CMP_WORK").unwrap());
    let ws = work.display().to_string();
    let thumb = fs::read_to_string(dir.join("thumb")).unwrap().trim().to_string();
    let subject = fs::read_to_string(dir.join("subject")).unwrap().trim().to_string();
    let pfx = fs::read(dir.join("test.pfx")).unwrap();
    let cer = fs::read(dir.join("test.cer")).unwrap();
    let mut o = String::new();
    for (f, n) in [(0x10000, "My"), (0x10000, "Root"), (0x10000, "CA"), (0x10000, "TrustedPublisher"), (0x10000, "Disallowed"), (0x20000, "Root"), (0x20000, "CA"), (0x20000, "AuthRoot"), (0x20000, "My"), (0x20000, "TrustedPeople"), (0x20000, "Disallowed"), (0x10000, "NoSuchStore")] {
        stores(&mut o, f, n);
    }
    writeln!(o, "thumbprints {} {} {}", thumbprint(&[]), thumbprint(&pfx), thumbprint(&cer)).unwrap();
    let lower = thumb.to_lowercase();
    writeln!(o, "install empty: {}", e(install(&[], "pw", &thumb))).unwrap();
    writeln!(o, "install garbage: {}", e(install(b"not a pfx", "pw", &thumb))).unwrap();
    writeln!(o, "install cer: {}", e(install(&cer, "", &thumb))).unwrap();
    writeln!(o, "install wrong pw: {}", e(install(&pfx, "wrong", &thumb))).unwrap();
    writeln!(o, "install empty pw: {}", e(install(&pfx, "", &thumb))).unwrap();
    writeln!(o, "install nul pw: {}", e(install(&pfx, "p\0w", &thumb))).unwrap();
    writeln!(o, "install other thumb: {}", e(install(&pfx, "pw", &format!("00{}", &thumb[2..])))).unwrap();
    writeln!(o, "install empty thumb: {}", e(install(&pfx, "pw", ""))).unwrap();
    let inst = |t: &str| match installed(t) { Ok(b) => format!("{b} <nil>"), Err(e) => format!("false {}", e.0) };
    writeln!(o, "installed before: {}", inst(&thumb)).unwrap();
    writeln!(o, "install: {}", e(install(&pfx, "pw", &lower))).unwrap();
    writeln!(o, "installed after: {}", inst(&lower)).unwrap();
    writeln!(o, "installed empty: {}", inst("")).unwrap();
    let src = fs::read(dir.join("prog.exe")).unwrap();
    for name in ["prog.exe", "prog2.exe", "text.txt", "empty.exe", "dll.dll", "ps1.ps1"] {
        let p = work.join(name);
        match name {
            "text.txt" => fs::write(&p, "hello\n").unwrap(),
            "empty.exe" => fs::write(&p, "").unwrap(),
            "ps1.ps1" => fs::write(&p, "Write-Output 'hi'\r\n").unwrap(),
            _ => fs::write(&p, &src).unwrap(),
        }
        let r = e(sign_with(&p, &subject)).replace(&ws, "<W>");
        writeln!(o, "sign {name}: {r} {}", sha2_hex(&fs::read(&p).unwrap())).unwrap();
    }
    let p = work.join("prog2.exe");
    let r = e(sign_with(&p, &subject));
    writeln!(o, "resign: {r} {}", sha2_hex(&fs::read(&p).unwrap())).unwrap();
    writeln!(o, "sign missing: {}", e(sign_with(&work.join("missing.exe"), &subject)).replace(&ws, "<W>")).unwrap();
    writeln!(o, "sign nul: {}", e(sign_with(Path::new("a\0b.exe"), &subject))).unwrap();
    writeln!(o, "sign no such subject: {}", e(sign_with(&p, &format!("{subject}-none")))).unwrap();
    ps(&mut o, &format!(r"Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq '{thumb}' | ForEach-Object {{ Remove-Item -LiteralPath $_.PSPath -DeleteKey }}"));
    writeln!(o, "installed after deletion: {}", inst(&thumb)).unwrap();
    writeln!(o, "sign after deletion: {}", e(sign_with(&p, &subject))).unwrap();
    ps(&mut o, &format!(r"Import-Certificate -FilePath '{}' -CertStoreLocation Cert:\CurrentUser\My | Out-Null", dir.join("test.cer").display()));
    writeln!(o, "installed without key: {}", inst(&thumb)).unwrap();
    writeln!(o, "sign without key: {}", e(sign_with(&p, &subject))).unwrap();
    writeln!(o, "remove: {}", e(remove(&lower))).unwrap();
    writeln!(o, "remove again: {}", e(remove(&thumb))).unwrap();
    writeln!(o, "remove empty: {}", e(remove(""))).unwrap();
    ps(&mut o, &format!(r"if (Test-Path Cert:\CurrentUser\My\{thumb}) {{ 'LEFT' }}"));
    fs::write(std::env::var("CMP_OUT").unwrap(), o).unwrap();
}

/// The file's SHA-1 and length, as the Go side prints them.
fn sha2_hex(b: &[u8]) -> String {
    format!("{}:{}", thumbprint(b), b.len())
}
