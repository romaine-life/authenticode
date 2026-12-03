//go:build windows

// Package authenticode signs Windows programs on a home PC with the at-terminal
// certificate, the one every release carries, so a local build is signed as a release is
// (AHT-229). home-sync installs the certificate, with its private key marked
// non-exportable, in the user's own store (CurrentUser\My); sign-build signs with it.
// Like the release suite's signing (pipeline-templates suites/release/sign-windows.ps1),
// the signature is SHA-256 with no timestamp.
package authenticode

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Subject is the common name of the certificate releases are signed with.
const Subject = "at-terminal"

var (
	crypt32                     = windows.NewLazySystemDLL("crypt32.dll")
	mssign32                    = windows.NewLazySystemDLL("mssign32.dll")
	procCertGetContextProperty  = crypt32.NewProc("CertGetCertificateContextProperty")
	procSignerSignEx2           = mssign32.NewProc("SignerSignEx2")
	procSignerFreeSignerContext = mssign32.NewProc("SignerFreeSignerContext")
)

const (
	certKeyProvInfoPropID = 2 // CERT_KEY_PROV_INFO_PROP_ID
	signerSubjectFile     = 1 // SIGNER_SUBJECT_FILE
	signerCertStore       = 2 // SIGNER_CERT_STORE
	signerCertPolicyChain = 2 // SIGNER_CERT_POLICY_CHAIN: the signature carries the certificate
	signerNoAttr          = 0 // SIGNER_NO_ATTR
	calgSHA256            = 0x0000800c
)

// The SIGNER_* structures of mssign32.h, laid out as on amd64.
type signerFileInfo struct {
	size     uint32
	fileName *uint16
	file     windows.Handle
}

type signerSubjectInfo struct {
	size     uint32
	index    *uint32
	choice   uint32
	fileInfo *signerFileInfo
}

type signerCertStoreInfo struct {
	size       uint32
	cert       *windows.CertContext
	policy     uint32
	extraStore windows.Handle
}

type signerCert struct {
	size      uint32
	choice    uint32
	storeInfo *signerCertStoreInfo
	hwnd      uintptr
}

type signerSignatureInfo struct {
	size            uint32
	hashAlg         uint32
	attrChoice      uint32
	attrAuthcode    uintptr
	authenticated   uintptr
	unauthenticated uintptr
}

// Thumbprint is a certificate's SHA-1 thumbprint as Windows shows it, upper-case hex.
func Thumbprint(der []byte) string {
	h := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

func der(c *windows.CertContext) []byte {
	return unsafe.Slice(c.EncodedCert, c.Length)
}

func hasPrivateKey(c *windows.CertContext) bool {
	var n uint32
	r, _, _ := procCertGetContextProperty.Call(uintptr(unsafe.Pointer(c)), certKeyProvInfoPropID, 0, uintptr(unsafe.Pointer(&n)))
	return r != 0 && n > 0
}

func openMy(flags uint32) (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString("My")
	s, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, windows.CERT_SYSTEM_STORE_CURRENT_USER|flags, uintptr(unsafe.Pointer(name)))
	if err != nil {
		return 0, fmt.Errorf("opening CurrentUser\\My: %w", err)
	}
	return s, nil
}

// each calls f on every certificate in the store until f returns true, and returns that
// certificate, which the caller frees.
func each(store windows.Handle, f func(*windows.CertContext) bool) *windows.CertContext {
	var c *windows.CertContext
	for {
		var err error
		c, err = windows.CertEnumCertificatesInStore(store, c)
		if err != nil || c == nil {
			return nil
		}
		if f(c) {
			return windows.CertDuplicateCertificateContext(c)
		}
	}
}

// Installed says whether the user's store holds the certificate with this thumbprint and
// its private key.
func Installed(thumbprint string) (bool, error) {
	store, err := openMy(windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	c := each(store, func(c *windows.CertContext) bool {
		return strings.EqualFold(Thumbprint(der(c)), thumbprint) && hasPrivateKey(c)
	})
	if c == nil {
		return false, nil
	}
	windows.CertFreeCertificateContext(c)
	return true, nil
}

// Install puts the PFX's certificate with this thumbprint, and its private key, in the
// user's store. The key is kept in the user's key store, not exportable. A PFX holding no
// certificate with the thumbprint is refused.
func Install(pfx []byte, password, thumbprint string) error {
	if len(pfx) == 0 {
		return errors.New("the PFX is empty")
	}
	pw, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return err
	}
	blob := windows.CryptDataBlob{Size: uint32(len(pfx)), Data: &pfx[0]}
	temp, err := windows.PFXImportCertStore(&blob, pw, windows.CRYPT_USER_KEYSET)
	if err != nil {
		return fmt.Errorf("reading the PFX: %w", err)
	}
	defer windows.CertCloseStore(temp, 0)
	c := each(temp, func(c *windows.CertContext) bool {
		return strings.EqualFold(Thumbprint(der(c)), thumbprint)
	})
	if c == nil {
		return fmt.Errorf("the PFX holds no certificate %s", thumbprint)
	}
	defer windows.CertFreeCertificateContext(c)
	if !hasPrivateKey(c) {
		return fmt.Errorf("the PFX holds certificate %s without its private key", thumbprint)
	}
	store, err := openMy(0)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	if err := windows.CertAddCertificateContextToStore(store, c, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil); err != nil {
		return fmt.Errorf("adding it to CurrentUser\\My: %w", err)
	}
	return nil
}

// Remove deletes the certificate with this thumbprint from the user's store, if it is
// there. Its key container stays; tests use it to clean up.
func Remove(thumbprint string) error {
	store, err := openMy(0)
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	for {
		c := each(store, func(c *windows.CertContext) bool { return strings.EqualFold(Thumbprint(der(c)), thumbprint) })
		if c == nil {
			return nil
		}
		if err := windows.CertDeleteCertificateFromStore(c); err != nil {
			return err
		}
	}
}

// signingCertificate is the certificate local builds are signed with: the user's
// CN=at-terminal certificate with a private key, valid now, the latest to expire.
func signingCertificate(subject string) (*windows.CertContext, error) {
	store, err := openMy(windows.CERT_STORE_READONLY_FLAG)
	if err != nil {
		return nil, err
	}
	defer windows.CertCloseStore(store, 0)
	now := time.Now()
	var best *windows.CertContext
	var bestEnd time.Time
	each(store, func(c *windows.CertContext) bool {
		x, err := x509.ParseCertificate(der(c))
		if err != nil || x.Subject.CommonName != subject || now.Before(x.NotBefore) || now.After(x.NotAfter) || !hasPrivateKey(c) {
			return false
		}
		if best == nil || x.NotAfter.After(bestEnd) {
			if best != nil {
				windows.CertFreeCertificateContext(best)
			}
			best, bestEnd = windows.CertDuplicateCertificateContext(c), x.NotAfter
		}
		return false
	})
	if best == nil {
		return nil, fmt.Errorf("CurrentUser\\My has no CN=%s certificate with its private key; home-sync installs it (atTerminal.signingSecretPath in machine/state.json)", subject)
	}
	return best, nil
}

// Sign signs the program with the at-terminal certificate, replacing any signature it
// carries.
func Sign(file string) error {
	return signWith(file, Subject)
}

func signWith(file, subject string) error {
	cert, err := signingCertificate(subject)
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(cert)
	name, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	fi := signerFileInfo{fileName: name}
	fi.size = uint32(unsafe.Sizeof(fi))
	var index uint32
	si := signerSubjectInfo{index: &index, choice: signerSubjectFile, fileInfo: &fi}
	si.size = uint32(unsafe.Sizeof(si))
	csi := signerCertStoreInfo{cert: cert, policy: signerCertPolicyChain}
	csi.size = uint32(unsafe.Sizeof(csi))
	sc := signerCert{choice: signerCertStore, storeInfo: &csi}
	sc.size = uint32(unsafe.Sizeof(sc))
	sig := signerSignatureInfo{hashAlg: calgSHA256, attrChoice: signerNoAttr}
	sig.size = uint32(unsafe.Sizeof(sig))
	var ctx uintptr
	hr, _, _ := procSignerSignEx2.Call(
		0, uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&sc)), uintptr(unsafe.Pointer(&sig)),
		0, 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&ctx)), 0, 0)
	if ctx != 0 {
		procSignerFreeSignerContext.Call(ctx)
	}
	if hr != 0 {
		return fmt.Errorf("signing %s: %w", file, windows.Errno(uint32(hr)))
	}
	return nil
}
