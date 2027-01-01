// Package campaign plays the checks of the catalogue on one declared target.
//
// Three rules hold for every request, whatever the check:
//
//	it goes only to an address the person declared (Scope), never further by a redirect;
//	it waits its turn (the declared rate);
//	it is recorded with its answer, without any secret (Client).
//
// One campaign runs in one goroutine: a Run and its Client are not shared.
package campaign

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Target is a target as a person described it on the Targets page.
type Target map[string]any

// Text is a field read as a text. A field that is absent, or that is not a text, is empty.
func (t Target) Text(key string) string {
	switch value := t[key].(type) {
	case string:
		return value
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
	return ""
}

// Lines are the values of a field written one a line, or with commas.
func (t Target) Lines(key string) []string { return Lines(t.Text(key)) }

// Stack is what the person said the target is made of.
func (t Target) Stack() []string { return texts(t["stack"]) }

// Address is an address declared beside the application: a model server, a vector store.
type Address struct{ Kind, URL string }

// Services are the addresses declared beside the application.
func (t Target) Services() []Address {
	rows, _ := t["services"].([]any)
	out := make([]Address, 0, len(rows))
	for _, row := range rows {
		if fields, ok := row.(map[string]any); ok {
			kind, _ := fields["kind"].(string)
			address, _ := fields["url"].(string)
			out = append(out, Address{kind, address})
		}
	}
	return out
}

// Account is a test account: its role, and where its secret is.
type Account struct{ Name, Role, Tenant, SecretRef string }

// Accounts are the test accounts of the target.
func (t Target) Accounts() []Account {
	rows, _ := t["accounts"].([]any)
	out := make([]Account, 0, len(rows))
	for _, row := range rows {
		if fields, ok := row.(map[string]any); ok {
			text := func(key string) string { value, _ := fields[key].(string); return value }
			out = append(out, Account{text("name"), text("role"), text("tenant"), text("secretRef")})
		}
	}
	return out
}

func texts(value any) []string {
	rows, _ := value.([]any)
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		if text, ok := row.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

var lineBreak = regexp.MustCompile(`[\n,]`)

// Lines splits a text on line breaks and commas, and drops what is empty.
func Lines(text string) []string {
	out := []string{}
	for _, line := range lineBreak.Split(text, -1) {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

var absolute = regexp.MustCompile(`^https?://`)

// Join puts a path after a base. A path that is a whole address is kept as it is.
func Join(base, path string) string {
	if absolute.MatchString(path) {
		return path
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

// ErrBraked is raised by the brake: the target blocked the caller again and again, so the campaign
// stopped cleanly.
type ErrBraked struct{}

func (*ErrBraked) Error() string { return "the target stopped the caller" }

// ErrOutOfScope is a check that asked for an address the person did not declare.
type ErrOutOfScope struct{ What string }

func (e *ErrOutOfScope) Error() string { return e.What }

type hostPort struct {
	host string
	port int
}

// Scope is the addresses a test may send to. Nothing else is ever contacted.
type Scope struct {
	urls  map[hostPort]bool
	hosts map[string]bool
	ports map[int]bool
}

var digits = regexp.MustCompile(`\d+`)

// NewScope reads the scope from what the person declared.
func NewScope(target Target) *Scope {
	scope := &Scope{map[hostPort]bool{}, map[string]bool{}, map[int]bool{}}
	declared := []string{}
	for _, field := range []string{"appUrls", "apiBase", "issuer", "openapi", "redirectUri"} {
		declared = append(declared, target.Lines(field)...)
	}
	// A service declared beside the application is in the scope too.
	for _, service := range target.Services() {
		declared = append(declared, service.URL)
	}
	for _, line := range declared {
		if at, ok := place(line); ok {
			scope.urls[at] = true
		}
	}
	for _, line := range target.Lines("hosts") {
		scope.hosts[strings.ToLower(line)] = true
	}
	for _, port := range digits.FindAllString(target.Text("ports"), -1) {
		if number, err := strconv.Atoi(port); err == nil {
			scope.ports[number] = true
		}
	}
	return scope
}

// place is the host and the port of an http or https address.
func place(address string) (hostPort, bool) {
	parsed, err := url.Parse(address)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return hostPort{}, false
	}
	port := map[string]int{"https": 443, "http": 80}[parsed.Scheme]
	if written := parsed.Port(); written != "" {
		number, err := strconv.Atoi(written)
		if err != nil {
			return hostPort{}, false
		}
		if number != 0 {
			port = number
		}
	}
	return hostPort{strings.ToLower(parsed.Hostname()), port}, true
}

// Allows reports whether an address is one the person declared.
func (s *Scope) Allows(address string) bool {
	at, ok := place(address)
	if !ok {
		return false
	}
	if s.urls[at] {
		return true
	}
	// A bare host is open on the declared ports, or on every port when none is declared.
	return s.hosts[at.host] && (len(s.ports) == 0 || s.ports[at.port])
}

// Empty reports whether the person declared no address at all.
func (s *Scope) Empty() bool { return len(s.urls) == 0 && len(s.hosts) == 0 }

// SecretOf reads the secret an account points to: env:NAME or file:/path. It returns the value,
// or the code of what went wrong.
func SecretOf(reference string) (value, problem string) {
	kind, where, _ := strings.Cut(reference, ":")
	where = strings.TrimSpace(where)
	switch {
	case kind == "env" && where != "":
		value = os.Getenv(where)
	case kind == "file" && where != "":
		if strings.HasPrefix(where, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				where = home + where[1:]
			}
		}
		raw, err := os.ReadFile(where)
		if err != nil {
			return "", "secret_unreadable"
		}
		value = string(raw)
	default:
		return "", "secret_reference"
	}
	value = strings.TrimSpace(value)
	if len(value) >= 7 && strings.EqualFold(value[:7], "bearer ") {
		value = strings.TrimSpace(value[7:])
	}
	if value == "" {
		return "", "secret_empty"
	}
	return value, ""
}

// Blocked says why a campaign may not start on this target. Empty: it may.
func Blocked(target Target) string {
	if authorized, _ := target["authorized"].(bool); !authorized {
		return "not_authorized"
	}
	if environment := target.Text("environment"); environment != "test" && environment != "preprod" {
		return "environment"
	}
	if NewScope(target).Empty() {
		return "no_address"
	}
	if WindowClosed(target, time.Now()) != "" {
		return "outside_window"
	}
	return ""
}

func (a Address) String() string { return fmt.Sprintf("%s %s", a.Kind, a.URL) }
