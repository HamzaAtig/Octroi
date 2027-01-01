package checks

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// The transport of an https address: what its handshake accepts and what its certificate says.
// Up to three handshakes and no request: one that reads the certificate, one that offers only
// TLS 1.0 and 1.1, one that asks the certificate to chain to an authority.

// The signature algorithms a certificate may name, as both engines write them.
var signatures = map[x509.SignatureAlgorithm]string{
	x509.MD2WithRSA: "md2-rsa", x509.MD5WithRSA: "md5-rsa", x509.SHA1WithRSA: "sha1-rsa",
	x509.SHA256WithRSA: "sha256-rsa", x509.SHA384WithRSA: "sha384-rsa", x509.SHA512WithRSA: "sha512-rsa",
	x509.SHA256WithRSAPSS: "rsa-pss", x509.SHA384WithRSAPSS: "rsa-pss", x509.SHA512WithRSAPSS: "rsa-pss",
	x509.ECDSAWithSHA1: "sha1-ecdsa", x509.ECDSAWithSHA256: "sha256-ecdsa", x509.ECDSAWithSHA384: "sha384-ecdsa",
	x509.ECDSAWithSHA512: "sha512-ecdsa", x509.PureEd25519: "ed25519",
}

// The hashes a signature may no longer rest on.
var brokenSignatures = map[string]bool{"md2-rsa": true, "md5-rsa": true, "sha1-rsa": true, "sha1-ecdsa": true}

const rsaBits = 2048

// shownNames is the names a certificate is valid for: its host names in lower case, then its addresses.
func shownNames(certificate *x509.Certificate) []string {
	names := []string{}
	for _, name := range certificate.DNSNames {
		names = append(names, strings.ToLower(name))
	}
	for _, address := range certificate.IPAddresses {
		names = append(names, address.String())
	}
	return names
}

// namesIt says whether a certificate is valid for a host: one of its alternative names is the host,
// or covers it with a star in place of its first label. An address is matched as an address. The
// common name is never read: browsers stopped reading it.
func namesIt(host string, names []string) bool {
	host = strings.TrimRight(strings.ToLower(host), ".")
	if address := net.ParseIP(host); address != nil {
		host = address.String()
		for _, name := range names {
			if name == host {
				return true
			}
		}
		return false
	}
	_, rest, dotted := strings.Cut(host, ".")
	for _, name := range names {
		if name == host || (strings.HasPrefix(name, "*.") && dotted && rest == name[2:]) {
			return true
		}
	}
	return false
}

func keyOf(certificate *x509.Certificate) (string, int) {
	switch certificate.PublicKeyAlgorithm {
	case x509.RSA:
		if key, ok := certificate.PublicKey.(*rsa.PublicKey); ok {
			return "rsa", key.N.BitLen()
		}
		return "rsa", 0
	case x509.ECDSA:
		return "ec", 0
	case x509.Ed25519:
		return "ed25519", 0
	}
	return "unknown", 0
}

func day(moment time.Time) string { return moment.UTC().Format("2006-01-02") }

func serverTLS(run *campaign.Run) error {
	address := run.Text("secure")
	host := ""
	if parsed, err := url.Parse(address); err == nil {
		host = parsed.Hostname()
	}
	first, err := run.Client.Handshake(address, "a TLS handshake: the certificate is read", false, false)
	if err != nil {
		return err // outside the scope: the run says so, as for any request
	}
	if !first.OK {
		run.Limit("srv.tls", "reachable", false, observed.Saw(observed.Unreachable, observed.V(observed.NameError, first.Error)), []string{first.Evidence})
		return nil
	}
	shown := []string{first.Evidence}
	var out *campaign.ErrOutOfScope
	if old, err := run.Client.Handshake(address, "a TLS handshake that offers only TLS 1.0 and 1.1", false, true); err == nil {
		if !old.Offered {
			// This engine could not offer a deprecated protocol: the target was not asked, so nothing held.
			run.Limit("srv.tls", "offered", false, observed.Saw(observed.OldProtocolNotOffered), []string{old.Evidence})
		} else {
			run.Verdict("srv.tls", "legacy", !old.OK, observed.Saw(observed.OldProtocolAccepted, observed.V(observed.NameProtocol, old.Protocol)), []string{old.Evidence}, "")
		}
	} else if !errors.As(err, &out) {
		return err
	}
	found := first.Certificate
	if found == nil {
		run.Limit("srv.tls", "readable", false, observed.Saw(observed.CertUnreadable), shown)
		return nil
	}
	now := time.Now().Unix()
	inside := found.NotBefore.Unix() <= now && now <= found.NotAfter.Unix()
	run.Verdict("srv.tls", "validity", inside, observed.Saw(observed.CertOutsideDates, observed.V(observed.NameSince, day(found.NotBefore)),
		observed.V(observed.NameUntil, day(found.NotAfter))), shown, "")
	names := shownNames(found)
	run.Verdict("srv.tls", "name", namesIt(host, names), observed.Saw(observed.CertNameMismatch, observed.V(observed.NameAsked, host),
		observed.V(observed.NameNames, names)), shown, "")
	kind, bits := keyOf(found)
	run.Verdict("srv.tls", "key", !(kind == "rsa" && bits < rsaBits), observed.Saw(observed.CertKeyWeak, observed.V(observed.NameAlgorithm, kind),
		observed.V(observed.NameBits, bits)), shown, "")
	signature, known := signatures[found.SignatureAlgorithm]
	if !known {
		signature = "unknown"
	}
	broken := brokenSignatures[signature]
	run.Verdict("srv.tls", "signature", !broken, observed.Saw(observed.CertSignatureWeak, observed.V(observed.NameAlgorithm, signature)), shown, "")
	if !inside || broken {
		return nil // a chain past its dates or signed with a broken hash is not followed: said above
	}
	if bytes.Equal(found.RawSubject, found.RawIssuer) {
		// Signed by itself: no authority answers for it, whether or not the person declared it to reach the target.
		run.Verdict("srv.tls", "trusted", false, observed.Saw(observed.CertSelfSigned, observed.V(observed.NameSubject, found.Subject.CommonName)), shown, "")
		return nil
	}
	chained, err := run.Client.Handshake(address, "a TLS handshake: the certificate must chain to an authority", true, false)
	if err != nil {
		if errors.As(err, &out) {
			return nil
		}
		return err
	}
	unknown := observed.Saw(observed.CertAuthorityUnknown, observed.V(observed.NameIssuer, found.Issuer.CommonName))
	switch {
	case chained.OK:
		run.Verdict("srv.tls", "trusted", true, unknown, []string{chained.Evidence}, "")
	case chained.Untrusted:
		// Signed by an authority this engine does not know: an internal one is sound once it is declared.
		run.Limit("srv.tls", "authority", false, unknown, []string{chained.Evidence})
	default:
		run.Limit("srv.tls", "reachable", false, observed.Saw(observed.Unreachable, observed.V(observed.NameError, chained.Error)), []string{chained.Evidence})
	}
	return nil
}
