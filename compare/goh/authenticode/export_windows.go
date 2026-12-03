package authenticode

import (
	"crypto/x509"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

func SignWith(file, subject string) error { return signWith(file, subject) }

// Stores lists every certificate in a system store as "thumb ok cn notbefore notafter".
func Stores(where uint32, name string) []string {
	n, _ := windows.UTF16PtrFromString(name)
	s, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, where|windows.CERT_STORE_READONLY_FLAG, uintptr(unsafe.Pointer(n)))
	if err != nil {
		return []string{"open " + name + ": " + err.Error()}
	}
	defer windows.CertCloseStore(s, 0)
	var out []string
	each(s, func(c *windows.CertContext) bool {
		d := der(c)
		x, err := x509.ParseCertificate(d)
		if err != nil {
			out = append(out, fmt.Sprintf("%s unparsed", Thumbprint(d)))
			return false
		}
		out = append(out, fmt.Sprintf("%s %x %d %d key=%v", Thumbprint(d), x.Subject.CommonName, x.NotBefore.Unix(), x.NotAfter.Unix(), hasPrivateKey(c)))
		return false
	})
	return out
}
