package campaign

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// Handshake is one TLS handshake. OK: it completed. Protocol: what was agreed, as tls.VersionName
// says it. Certificate: what the server showed. Untrusted: the certificate did not chain to an
// authority, when the check asked for it. Offered is false when this engine could not offer what
// the check asked for, so the target was not asked: it is always true here, and kept for the first
// engine, whose TLS library may have lost the deprecated protocols.
type Handshake struct {
	Evidence    string
	OK          bool
	Protocol    string
	Certificate *x509.Certificate
	Error       string
	Untrusted   bool
	Offered     bool
}

// TrustOf is the authorities a campaign trusts beside those of the system: the one the target
// declares (caRef, as file:/path of a PEM file). A target behind a private authority is read like
// any other once it is declared. It returns the pool, or the code of what went wrong.
func TrustOf(target Target) (pool *x509.CertPool, problem string) {
	reference := strings.TrimSpace(target.Text("caRef"))
	if reference == "" {
		return nil, ""
	}
	kind, where, _ := strings.Cut(reference, ":")
	if where = strings.TrimSpace(where); kind != "file" || where == "" {
		return nil, "ca_reference"
	}
	raw, err := os.ReadFile(where)
	if err != nil {
		return nil, "ca_unreadable"
	}
	if pool, err = x509.SystemCertPool(); err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(raw) {
		return nil, "ca_unreadable"
	}
	return pool, ""
}

// Trust makes the client verify the targets against these authorities: those of the system and
// the declared one. There is no way to ask it not to verify.
func (c *Client) Trust(pool *x509.CertPool) {
	c.roots = pool
	if transport, ok := c.http.Transport.(*http.Transport); ok {
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
}

// turn is what every contact with the target goes through first: the scope, the limit, the brake, the
// rate. control: a single confirming request the engine sends itself (settle), never braked.
func (c *Client) turn(address string, control bool) error {
	if !c.scope.Allows(address) {
		return &ErrOutOfScope{address}
	}
	if len(c.Evidence) >= c.limit {
		return &ErrOutOfScope{"request limit reached"}
	}
	if c.brake != nil && !control {
		if err := c.brakeBefore(); err != nil {
			return err
		}
	}
	if wait := time.Until(c.last.Add(c.gap)); wait > 0 {
		time.Sleep(wait)
	}
	c.last = time.Now()
	return nil
}

// brakeBefore acts on how many times in a row the target blocked the caller. One stage at a time, in
// order: widen the gap, then pause once, then stop the campaign. Each is written once.
func (c *Client) brakeBefore() error {
	switch {
	case c.streak >= c.brake.Stop:
		if c.braked != "stopped" {
			c.braked = "stopped"
			c.brakeMark("brake_stopped")
		}
		return &ErrBraked{}
	case c.streak >= c.brake.Pause && (c.braked == "" || c.braked == "slowed"):
		c.braked = "paused"
		c.brakeMark("brake_paused")
		time.Sleep(c.brake.PauseFor)
	case c.streak >= c.brake.Slow && c.braked == "":
		c.braked = "slowed"
		c.gap = time.Duration(float64(c.gap) * c.brake.SlowBy)
		c.brakeMark("brake_slowed")
	}
	return nil
}

func (c *Client) brakeMark(code string) {
	c.brakeLog = append(c.brakeLog, JournalEvent{At: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Code: code, Streak: c.streak})
}

// Handshake does one TLS handshake with the server of an https address, and nothing after it: no
// request is sent. verify: the certificate must chain to an authority of the system or to the
// declared one (its name and its strength are judged apart, by the check). deprecated: only TLS 1.0
// and 1.1 are offered. The record keeps what was agreed, or why nothing was.
func (c *Client) Handshake(address, note string, verify, deprecated bool) (*Handshake, error) {
	if err := c.turn(address, false); err != nil {
		return nil, err
	}
	started := time.Now()
	found := &Handshake{Offered: true}
	parsed, err := url.Parse(address)
	if err != nil {
		found.Error = "not sent: " + err.Error()
		parsed = &url.URL{}
	} else {
		port := parsed.Port()
		if port == "" {
			port = "443"
		}
		// What the server shows is read whatever its strength: the check judges it, not the library.
		config := &tls.Config{ServerName: parsed.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
		if deprecated {
			config.MaxVersion = tls.VersionTLS11
		}
		dialer := &net.Dialer{Timeout: 20 * time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(parsed.Hostname(), port), config)
		if err != nil {
			found.Error = "no answer: " + err.Error()
		} else {
			state := conn.ConnectionState()
			conn.Close()
			found.OK, found.Protocol = true, tls.VersionName(state.Version)
			if len(state.PeerCertificates) > 0 {
				found.Certificate = state.PeerCertificates[0]
			}
			if verify {
				if err := c.chains(state.PeerCertificates); err != nil {
					found.OK, found.Untrusted, found.Protocol, found.Error = false, true, "", "not trusted: "+err.Error()
				}
			}
		}
	}
	body := found.Protocol
	if !found.OK {
		body = found.Error
	}
	record := Exchange{ID: fmt.Sprintf("e%d", len(c.Evidence)+1), Note: note, Method: "TLS", URL: c.Clean(parsed.Scheme + "://" + parsed.Host),
		Sent: map[string]string{}, Status: 0, Headers: map[string]string{}, Body: observed.Cut(c.Clean(body), bodyKept),
		Ms: time.Since(started).Milliseconds()}
	if found.OK {
		record.Status = 1
	}
	c.Evidence = append(c.Evidence, record)
	found.Evidence = record.ID
	return found, nil
}

// chains says whether what the server showed chains to an authority the campaign trusts. The name
// is not matched here: the check reads it from the certificate.
func (c *Client) chains(shown []*x509.Certificate) error {
	if len(shown) == 0 {
		return fmt.Errorf("no certificate")
	}
	between := x509.NewCertPool()
	for _, one := range shown[1:] {
		between.AddCert(one)
	}
	_, err := shown[0].Verify(x509.VerifyOptions{Roots: c.roots, Intermediates: between})
	return err
}
