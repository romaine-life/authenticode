package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"authcmp/authenticode"
)

func ps(script string) {
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		fmt.Println("POWERSHELL FAILED", err, string(out))
	}
}

func e(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func main() {
	dir, work := os.Args[1], os.Args[2] // the setup's folder; this side's own
	b, _ := os.ReadFile(filepath.Join(dir, "thumb"))
	thumb := strings.TrimSpace(string(b))
	subj, _ := os.ReadFile(filepath.Join(dir, "subject"))
	subject := strings.TrimSpace(string(subj))
	pfx, _ := os.ReadFile(filepath.Join(dir, "test.pfx"))
	cer, _ := os.ReadFile(filepath.Join(dir, "test.cer"))
	for _, w := range []struct {
		flag uint32
		name string
	}{{0x10000, "My"}, {0x10000, "Root"}, {0x10000, "CA"}, {0x10000, "TrustedPublisher"}, {0x10000, "Disallowed"}, {0x20000, "Root"}, {0x20000, "CA"}, {0x20000, "AuthRoot"}, {0x20000, "My"}, {0x20000, "TrustedPeople"}, {0x20000, "Disallowed"}, {0x10000, "NoSuchStore"}} {
		for _, l := range authenticode.Stores(w.flag, w.name) {
			fmt.Printf("store %x/%s %s\n", w.flag, w.name, l)
		}
	}
	fmt.Println("thumbprints", authenticode.Thumbprint(nil), authenticode.Thumbprint(pfx), authenticode.Thumbprint(cer))
	lower := strings.ToLower(thumb)
	fmt.Println("install empty:", e(authenticode.Install(nil, "pw", thumb)))
	fmt.Println("install garbage:", e(authenticode.Install([]byte("not a pfx"), "pw", thumb)))
	fmt.Println("install cer:", e(authenticode.Install(cer, "", thumb)))
	fmt.Println("install wrong pw:", e(authenticode.Install(pfx, "wrong", thumb)))
	fmt.Println("install empty pw:", e(authenticode.Install(pfx, "", thumb)))
	fmt.Println("install nul pw:", e(authenticode.Install(pfx, "p\x00w", thumb)))
	fmt.Println("install other thumb:", e(authenticode.Install(pfx, "pw", "00"+thumb[2:])))
	fmt.Println("install empty thumb:", e(authenticode.Install(pfx, "pw", "")))
	ok, err := authenticode.Installed(thumb)
	fmt.Println("installed before:", ok, e(err))
	fmt.Println("install:", e(authenticode.Install(pfx, "pw", lower)))
	ok, err = authenticode.Installed(lower)
	fmt.Println("installed after:", ok, e(err))
	ok, err = authenticode.Installed("")
	fmt.Println("installed empty:", ok, e(err))
	src, _ := os.ReadFile(filepath.Join(dir, "prog.exe"))
	for _, name := range []string{"prog.exe", "prog2.exe", "text.txt", "empty.exe", "dll.dll", "ps1.ps1"} {
		p := filepath.Join(work, name)
		switch name {
		case "text.txt":
			os.WriteFile(p, []byte("hello\n"), 0o644)
		case "empty.exe":
			os.WriteFile(p, nil, 0o644)
		case "ps1.ps1":
			os.WriteFile(p, []byte("Write-Output 'hi'\r\n"), 0o644)
		default:
			os.WriteFile(p, src, 0o755)
		}
		err := authenticode.SignWith(p, subject)
		out, _ := os.ReadFile(p)
		fmt.Printf("sign %s: %s %s:%d\n", name, strings.ReplaceAll(e(err), work, "<W>"), authenticode.Thumbprint(out), len(out))
	}
	p := filepath.Join(work, "prog2.exe")
	err = authenticode.SignWith(p, subject) // signed again
	out, _ := os.ReadFile(p)
	fmt.Printf("resign: %s %s:%d\n", e(err), authenticode.Thumbprint(out), len(out))
	fmt.Println("sign missing:", strings.ReplaceAll(e(authenticode.SignWith(filepath.Join(work, "missing.exe"), subject)), work, "<W>"))
	fmt.Println("sign nul:", e(authenticode.SignWith("a\x00b.exe", subject)))
	fmt.Println("sign no such subject:", e(authenticode.SignWith(p, subject+"-none")))
	ps(fmt.Sprintf(`Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq '%s' | ForEach-Object { Remove-Item -LiteralPath $_.PSPath -DeleteKey }`, thumb))
	ok, err = authenticode.Installed(thumb)
	fmt.Println("installed after deletion:", ok, e(err))
	fmt.Println("sign after deletion:", e(authenticode.SignWith(p, subject)))
	ps(fmt.Sprintf(`Import-Certificate -FilePath '%s' -CertStoreLocation Cert:\CurrentUser\My | Out-Null`, filepath.Join(dir, "test.cer")))
	ok, err = authenticode.Installed(thumb)
	fmt.Println("installed without key:", ok, e(err))
	fmt.Println("sign without key:", e(authenticode.SignWith(p, subject)))
	fmt.Println("remove:", e(authenticode.Remove(lower)))
	fmt.Println("remove again:", e(authenticode.Remove(thumb)))
	fmt.Println("remove empty:", e(authenticode.Remove("")))
	ps(fmt.Sprintf(`if (Test-Path Cert:\CurrentUser\My\%s) { 'LEFT' }`, thumb))
}
