//go:build windows

package authenticode

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func lowIntegrity(t *testing.T) bool {
	t.Helper()
	var n uint32
	tok := windows.GetCurrentProcessToken()
	_ = windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, nil, 0, &n)
	b := make([]byte, n)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &b[0], n, &n); err != nil {
		t.Fatal(err)
	}
	sid := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&b[0])).Label.Sid
	return sid.SubAuthority(uint32(sid.SubAuthorityCount()-1)) < 0x2000 // SECURITY_MANDATORY_MEDIUM_RID
}

func powershell(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Fatalf("powershell: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// A throwaway certificate's PFX goes into the user's store the way home-sync installs the
// at-terminal one, and a program is signed with it and carries that certificate's
// signature. The certificate and its key are removed after.
func TestInstallAndSign(t *testing.T) {
	if lowIntegrity(t) {
		// Windows refuses a low-integrity process (a test built in an agent-writable folder
		// such as GOTMPDIR) creating a key; home-sync installs from medium or high.
		t.Skip("needs a medium-integrity process to create the throwaway key")
	}
	if os.Getenv("FORGEJO_ACTIONS") == "true" || os.Getenv("GITHUB_ACTIONS") == "true" {
		// The Windows runner logs on with no password (S4U), and Windows won't let such a
		// logon create or use a key in the user's store; sign-build doesn't sign there.
		t.Skip("CI's runner can't hold a user key")
	}
	subject := fmt.Sprintf("at-home-tools-test-%d", time.Now().UnixNano())
	pfxFile := filepath.Join(t.TempDir(), "test.pfx")
	// Made exportable only to write the PFX, then deleted with its key before Install.
	// One line: powershell.exe -Command runs only a script's first line.
	thumb := powershell(t, fmt.Sprintf(`$c = New-SelfSignedCertificate -Subject 'CN=%s' -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(1); `+
		`try { Export-PfxCertificate -Cert $c -FilePath '%s' -Password (ConvertTo-SecureString -String 'pw' -Force -AsPlainText) -ErrorAction Stop | Out-Null } `+
		`finally { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $c.Thumbprint) -DeleteKey }; $c.Thumbprint`, subject, pfxFile))
	t.Cleanup(func() {
		exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf(`Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq '%s' | ForEach-Object { Remove-Item -LiteralPath $_.PSPath -DeleteKey }`, thumb)).Run()
	})
	pfx, err := os.ReadFile(pfxFile)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := Installed(thumb); err != nil || ok {
		t.Fatalf("installed before Install: %v %v", ok, err)
	}
	if err := Install(pfx, "wrong", thumb); err == nil {
		t.Fatal("a wrong password installed it")
	}
	if err := Install(pfx, "pw", "00"+thumb[2:]); err == nil {
		t.Fatal("a PFX without the pinned certificate installed")
	}
	if err := Install(pfx, "pw", thumb); err != nil {
		t.Fatal(err)
	}
	if ok, err := Installed(thumb); err != nil || !ok {
		t.Fatalf("not installed after Install: %v", err)
	}
	if out := powershell(t, fmt.Sprintf(`(Get-Item Cert:\CurrentUser\My\%s).PrivateKey -ne $null; try { $k = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey((Get-Item Cert:\CurrentUser\My\%s)); [Convert]::ToBase64String($k.ExportPkcs8PrivateKey()).Length } catch { 'not exportable' }`, thumb, thumb)); !strings.HasSuffix(out, "not exportable") {
		t.Fatalf("the installed key can be exported: %s", out)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(t.TempDir(), "prog.exe")
	if err := os.WriteFile(prog, b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := signWith(prog, subject); err != nil {
		t.Fatal(err)
	}
	// Untrusted here (a throwaway root), but a signature by this certificate whose hash
	// matches the file.
	got := powershell(t, fmt.Sprintf(`$s = Get-AuthenticodeSignature -LiteralPath '%s'; "$($s.SignerCertificate.Thumbprint) $($s.Status)"`, prog))
	if !strings.HasPrefix(got, thumb+" ") || strings.Contains(got, "HashMismatch") || strings.Contains(got, "NotSigned") {
		t.Fatalf("signature: %s", got)
	}
}
