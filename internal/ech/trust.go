package ech

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"runtime"
)

// caName is the certificate's common name, which is how the keychain is asked
// for it before the certificate itself is compared.
const caName = "DPIShield ECH CA"

// Trust makes the certificate trusted for this Mac's users, and Untrust takes
// it away again.
//
// Both are called by the service, which is root: macOS usually lets root
// change the system trust settings without a prompt, which is what lets the
// switch be turned on without an administrator password. It does not always:
// a service with no session of its own can be refused, so Trust says whether
// the certificate really is in the keychain afterwards, and the caller turns
// the switch back off when it is not. A certificate that is already trusted
// counts as trusted, so the switch goes on for a Mac where it was done by
// hand.
//
// Only the certificate this engine made is ever touched. It stays trusted
// while the switch is off: macOS asks for a password to trust it and this
// service cannot always do that, so trusting it once and leaving it is what
// keeps the switch password-free in both directions. Uninstalling removes it.
func Trust(caPath string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	der, err := certDER(caPath)
	if err != nil {
		return err
	}
	// Already trusted: nothing to do. Adding it a second time is an error
	// ("exit status 1"), which used to turn the switch back off for a Mac
	// whose certificate was trusted all along.
	if trustedDER(der) && trustSettings(caPath) {
		return nil
	}
	addErr := exec.Command("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain", caPath).Run()
	// What matters is the trust setting, not the command's word and not the
	// certificate's presence: both can say yes while macOS still refuses the
	// certificates the engine mints from it.
	if !trustedDER(der) || !trustSettings(caPath) {
		if addErr != nil {
			return addErr
		}
		return errors.New("the certificate is in the keychain but macOS does not trust it")
	}
	return nil
}

// Trusted reports whether this exact certificate is the one macOS trusts.
//
// By name alone it is not: an install that was purged can leave a trusted
// certificate of an earlier DPIShield behind (a purge deletes the file the
// trust was removed by), and the next install's certificate, a different one
// under the same name, then read as trusted while nothing trusted it: every
// page the engine inspected showed a warning.
func Trusted(caPath string) bool {
	if runtime.GOOS != "darwin" {
		return true
	}
	der, err := certDER(caPath)
	if err != nil {
		return false
	}
	return trustedDER(der) && trustSettings(caPath)
}

// certDER is the certificate file's DER bytes.
func certDER(caPath string) ([]byte, error) {
	b, err := os.ReadFile(caPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("ech: unreadable CA file")
	}
	return block.Bytes, nil
}

// trustSettings reports whether macOS actually trusts this certificate for
// TLS, not merely whether it is in the keychain. A certificate that landed
// without a trust setting - add-trusted-cert refused, and the file imported
// anyway - is present and trusted by nothing, and every page the engine
// inspects shows a warning while the switch says ECH is on.
func trustSettings(caPath string) bool {
	for _, policy := range []string{"basic", "ssl"} {
		if err := exec.Command("/usr/bin/security", "verify-cert", "-c", caPath,
			"-p", policy, "-L").Run(); err == nil {
			return true
		}
	}
	return false
}

// trustedDER reports whether the system keychain holds this certificate.
func trustedDER(der []byte) bool {
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-p",
		"-c", caName, "/Library/Keychains/System.keychain").Output()
	if err != nil {
		return false
	}
	for block, rest := pem.Decode(out); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "CERTIFICATE" && bytes.Equal(block.Bytes, der) {
			return true
		}
	}
	return false
}

// Untrust removes the trust Trust added. A certificate that is not there is
// not an error: the switch can be turned off on a Mac that never trusted it.
func Untrust(caPath string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return exec.Command("/usr/bin/security", "remove-trusted-cert", "-d", caPath).Run()
}
