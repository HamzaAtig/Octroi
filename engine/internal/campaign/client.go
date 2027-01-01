package campaign

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/HamzaAtig/Octroi/engine/internal/observed"
	"github.com/HamzaAtig/Octroi/engine/internal/secrets"
)

// keptHeaders are the headers of an answer a result file keeps.
var keptHeaders = []string{"server", "x-powered-by", "www-authenticate", "location", "content-type", "set-cookie", "x-frame-options",
	"content-security-policy", "strict-transport-security", "cache-control", "access-control-allow-origin",
	"access-control-allow-credentials", "vary",
	"via", "x-application-context", "x-content-type-options", "referrer-policy", "permissions-policy", "allow"}

const (
	bodyRead   = 200000 // the most that is read of an answer
	bodyKept   = 600    // the most that is kept of it
	headerKept = 400
	sentKept   = 300
	userAgent  = "lab-console-check"
)

// What an answer may hold that must not be copied into a result file: a value next to a name that
// says it is a secret, and anything shaped like a signed token. The name is kept, the value is not.
var (
	secretValue = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|[a-z_]*_key)[a-z_]*"?'?\s*[:=]\s*(?:\{\s*"value"\s*:\s*)?"?'?)([^"'\s,;}&]{6,})`)
	tokenShape  = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	cookieValue = regexp.MustCompile(`^([^=;]+)=[^;]*`)
)

// Exchange is one request and its answer, as a result file keeps them.
type Exchange struct {
	ID       string            `json:"id"`
	Note     string            `json:"note"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Sent     map[string]string `json:"sent"`
	SentBody string            `json:"sentBody"`
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
	Ms       int64             `json:"ms"`
}

// Answer is what came back. Status 0: nothing came back, and Body says why.
type Answer struct {
	Status   int
	Headers  map[string]string // names in lower case; several values of one name on several lines
	Body     string
	Evidence string // the id of the exchange in the record
	Size     int    // the bytes of the body as it was read: its first bytes, up to bodyRead
	Digest   string // the start of their SHA-256, what an auditor gets again by sending the same request
}

// Header is the value of a header, or nothing.
func (a *Answer) Header(name string) string {
	if a == nil {
		return ""
	}
	return a.Headers[name]
}

// Header is one header of a request.
type Header struct{ Name, Value string }

// Request is one request of a check.
type Request struct {
	Method  string
	URL     string
	Headers []Header
	Body    []byte
	// Shown replaces the value of a header in the record, for a token built by a check.
	Shown map[string]string
	Note  string
	// Private: neither what was sent nor what came back is kept, only their sizes and a digest of
	// what was sent. For a text of the person's own file that no result may copy.
	Private bool
	// Control: a single confirming request the engine sends itself (settle), never braked.
	Control bool
}

type hidden struct{ secret, label string }

// Client sends the requests of the checks. Each one is checked against the scope, paced, and recorded.
type Client struct {
	scope    *Scope
	gap      time.Duration
	limit    int
	http     *http.Client
	secrets  []hidden
	last     time.Time
	roots    *x509.CertPool // the authorities of the system and the declared one; nil: those of the system
	brake    *Brake         // nil: no brake (the lab profile)
	streak   int            // how many times in a row the target blocked the caller
	braked   string         // "", "slowed", "paused", "stopped": the stage the brake reached
	brakeLog []JournalEvent
	Evidence []Exchange
}

// NewClient builds the client of one campaign. rate: requests a second at most.
func NewClient(scope *Scope, rate float64) *Client {
	rate = max(0.2, min(50.0, rate))
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	return &Client{scope: scope, gap: time.Duration(float64(time.Second) / rate), limit: 2000, Evidence: []Exchange{},
		http: &http.Client{Transport: transport, Timeout: 20 * time.Second,
			// A redirect is an answer to read, never a place to go.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Rate is the most requests a second the client sends.
func (c *Client) Rate() float64 { return float64(time.Second) / float64(c.gap) }

// Hide writes this value as its label in everything that is kept from now on.
func (c *Client) Hide(secret, label string) {
	if len(secret) < 8 {
		return
	}
	for i := range c.secrets {
		if c.secrets[i].secret == secret {
			c.secrets[i].label = label
			return
		}
	}
	c.secrets = append(c.secrets, hidden{secret, label})
}

// Clean names the known secrets in a text.
func (c *Client) Clean(text string) string {
	for _, one := range c.secrets {
		text = strings.ReplaceAll(text, one.secret, "<"+one.label+">")
	}
	return text
}

// keptBody is the start of an answer, as it is kept: one line, known secrets named, anything that
// looks like one masked.
func (c *Client) keptBody(text string) string {
	text = tokenShape.ReplaceAllString(c.Clean(oneLine(text)), "<token>")
	// Then what the screen of secrets recognises, on the start of the text: a key a target serves is not copied.
	return observed.Cut(secrets.Mask(secretValue.ReplaceAllString(text, "${1}<masked>")), bodyKept)
}

// oneLine puts one space where a text has spaces, tabs or line breaks.
func oneLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
	}), " ")
}

// maskCookies keeps the names and the flags of cookies, not their values.
func maskCookies(value string) string {
	cookies := strings.Split(value, "\n")
	for i, cookie := range cookies {
		cookies[i] = cookieValue.ReplaceAllString(cookie, "${1}=<value>")
	}
	return strings.Join(cookies, "\n")
}

// Send sends one request. The only error is a request the scope or the limit refuses.
func (c *Client) Send(request Request) (*Answer, error) {
	if err := c.turn(request.URL, request.Control); err != nil {
		return nil, err
	}
	started := time.Now()
	status, found, text, raw := c.exchange(request)
	if c.brake != nil {
		if blocked(status) {
			c.streak++
		} else {
			c.streak = 0
		}
	}

	kept := map[string]string{}
	for name, value := range found {
		if slices.Contains(keptHeaders, name) {
			if name == "set-cookie" {
				value = maskCookies(value)
			}
			kept[name] = observed.Cut(c.Clean(value), headerKept)
		}
	}
	sent := map[string]string{}
	for _, header := range request.Headers {
		if shown, ok := request.Shown[header.Name]; ok {
			sent[header.Name] = shown
		} else {
			sent[header.Name] = c.Clean(header.Value)
		}
	}
	sentBody, body := "", c.keptBody(text)
	if len(request.Body) > 0 {
		sentBody = observed.Cut(c.Clean(decode(request.Body)), sentKept)
	}
	if request.Private {
		digest := sha256.Sum256(request.Body)
		sentBody = fmt.Sprintf("<not kept: %d bytes, sha256 %s>", len(request.Body), hex.EncodeToString(digest[:])[:16])
		body = fmt.Sprintf("<not kept: %d characters>", utf8.RuneCountInString(text))
	}
	record := Exchange{ID: fmt.Sprintf("e%d", len(c.Evidence)+1), Note: request.Note, Method: request.Method, URL: c.Clean(request.URL),
		Sent: sent, SentBody: sentBody, Status: status, Headers: kept, Body: body, Ms: time.Since(started).Milliseconds()}
	c.Evidence = append(c.Evidence, record)
	digest := sha256.Sum256(raw)
	return &Answer{status, found, text, record.ID, len(raw), hex.EncodeToString(digest[:])[:16]}, nil
}

// exchange sends the request and reads the answer. Nothing came back: status 0, and why.
func (c *Client) exchange(request Request) (int, map[string]string, string, []byte) {
	var body io.Reader
	if request.Body != nil {
		body = bytes.NewReader(request.Body)
	}
	sent, err := http.NewRequest(request.Method, request.URL, body)
	if err != nil {
		return 0, map[string]string{}, "not sent: " + err.Error(), nil
	}
	sent.Header.Set("User-Agent", userAgent)
	sent.Header.Set("Accept", "*/*")
	sent.Header.Set("Accept-Encoding", "identity")
	for _, header := range request.Headers {
		if strings.EqualFold(header.Name, "host") {
			sent.Host = header.Value
			continue
		}
		sent.Header.Set(header.Name, header.Value)
	}
	answer, err := c.http.Do(sent)
	if err != nil {
		var wrapped *url.Error
		if errors.As(err, &wrapped) {
			err = wrapped.Err // the address is in the record already
		}
		return 0, map[string]string{}, "no answer: " + err.Error(), nil
	}
	defer answer.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(answer.Body, bodyRead))
	found := map[string]string{}
	for name, values := range answer.Header {
		found[strings.ToLower(name)] = strings.Join(values, "\n")
	}
	return answer.StatusCode, found, decode(raw), raw
}

// decode reads bytes as UTF-8. What is not UTF-8 becomes U+FFFD, one for each run of bytes that
// could have started a character: the rule of the Unicode standard, the one the first engine follows.
func decode(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	var out strings.Builder
	for i := 0; i < len(raw); {
		first := raw[i]
		if first < 0x80 {
			out.WriteByte(first)
			i++
			continue
		}
		more, low, high := 0, byte(0x80), byte(0xBF)
		switch {
		case first >= 0xC2 && first <= 0xDF:
			more = 1
		case first == 0xE0:
			more, low = 2, 0xA0
		case first == 0xED:
			more, high = 2, 0x9F
		case first >= 0xE1 && first <= 0xEF:
			more = 2
		case first == 0xF0:
			more, low = 3, 0x90
		case first >= 0xF1 && first <= 0xF3:
			more = 3
		case first == 0xF4:
			more, high = 3, 0x8F
		}
		end, whole := i+1, more > 0
		for k := 0; k < more; k++ {
			if end >= len(raw) || raw[end] < low || raw[end] > high {
				whole = false
				break
			}
			end++
			low, high = 0x80, 0xBF
		}
		if whole {
			out.Write(raw[i:end])
		} else {
			out.WriteRune(utf8.RuneError)
		}
		i = end
	}
	return out.String()
}
