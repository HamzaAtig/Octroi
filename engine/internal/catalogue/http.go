package catalogue

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// A check described as data: one read-only request, and rules about its answer.
//
//	request   method, the known address it goes to (at), an optional path, a note for the record.
//	          headers: fixed headers sent with it, never a credential.
//	          paths: several paths, one request each, whatever the target is made of.
//	          pathsBy: paths by technology, one request each, for the technologies of the target.
//	          A path is a text, or {"path": "/x", "has": "word", "not": "word"}: the answer then
//	          counts only when its body holds the first word and not the second.
//	rules     each writes one verdict (key) or one observation (limit) of the group. A rule holds when:
//	            header       the header is there (and holds contains, when given)
//	                         with lacks: the header is absent, or does not hold the word
//	            any          one of several header conditions holds
//	            statusIs     the status is in the class ("2xx") or is the number. "0": no answer at all
//	            statusNot    the status is not
//	            bodyLacks    the body of the answer does not hold the word
//	            noAnswer     none of the paths got a status of the class
//	          when: "https" or "http" keeps a rule for one transport. grants: what failing it gives.
//	          held, failed: a code of the closed list of observations.
//	unreachable  the observation written, alone, when the target did not answer.
//
// Only the methods below are allowed: a check written as data reads, it never changes the target.

// Methods are the only methods a data check may send.
var Methods = []string{"GET", "HEAD", "OPTIONS", "TRACE"}

// noHeader are the headers a data check never sends: it sees what anybody sees.
var noHeader = []string{"authorization", "proxy-authorization", "cookie"}

// Request is the one request of a data check.
type Request struct {
	Method  string            `json:"method"`
	At      string            `json:"at"`
	Path    *string           `json:"path,omitempty"`
	Note    string            `json:"note,omitempty"`
	Paths   *[]Spot           `json:"paths,omitempty"`
	PathsBy Ordered[[]Spot]   `json:"pathsBy,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Several reports whether the request is played once for each of several paths.
func (r *Request) Several() bool { return len(r.PathsBy.Keys) > 0 || r.Paths != nil }

// Spot is a path, the word its answer must hold to count, and the word it must not hold.
type Spot struct{ Path, Has, Not string }

// UnmarshalJSON reads a path written as a text or as an object.
func (s *Spot) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		return json.Unmarshal(raw, &s.Path)
	}
	var object struct {
		Path *string `json:"path"`
		Has  string  `json:"has"`
		Not  string  `json:"not"`
	}
	if err := strict(raw, &object); err != nil {
		return err
	}
	if object.Path == nil {
		return fmt.Errorf("a path starts with /")
	}
	s.Path, s.Has, s.Not = *object.Path, object.Has, object.Not
	return nil
}

// Status is a class of status ("2xx"), one status ("405"), or "0" for no answer at all.
type Status string

// UnmarshalJSON reads a status written as a text or as a number.
func (s *Status) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		var number int
		if err := json.Unmarshal(raw, &number); err != nil {
			return fmt.Errorf("a status is a class (2xx) or a number")
		}
		text = strconv.Itoa(number)
	}
	*s = Status(text)
	return nil
}

func (s Status) valid() bool {
	text := string(s)
	if text == "0" {
		return true
	}
	if len(text) == 3 && strings.HasSuffix(text, "xx") {
		return strings.Contains("12345", text[:1])
	}
	number, err := strconv.Atoi(text)
	return err == nil && number >= 100 && number <= 599
}

// Holds reports whether a status is in the class, or is the number.
func (s Status) Holds(status int) bool {
	text := string(s)
	if strings.HasSuffix(text, "xx") {
		return status/100 == int(text[0]-'0')
	}
	number, _ := strconv.Atoi(text)
	return status == number
}

// Condition is one condition on a header.
type Condition struct {
	Header   string  `json:"header"`
	Contains *string `json:"contains,omitempty"`
	Lacks    *string `json:"lacks,omitempty"`
}

// Rule writes one verdict (Key) or one observation (Limit) from the answer.
type Rule struct {
	Key       *string     `json:"key,omitempty"`
	Limit     *string     `json:"limit,omitempty"`
	When      *string     `json:"when,omitempty"`
	Header    *string     `json:"header,omitempty"`
	Contains  *string     `json:"contains,omitempty"`
	Lacks     *string     `json:"lacks,omitempty"`
	Any       []Condition `json:"any,omitempty"`
	StatusIs  *Status     `json:"statusIs,omitempty"`
	StatusNot *Status     `json:"statusNot,omitempty"`
	BodyLacks *string     `json:"bodyLacks,omitempty"`
	NoAnswer  *Status     `json:"noAnswer,omitempty"`
	// NoKey, with Under: the answer is not a JSON object that lists one of these keys under that key.
	NoKey  []string `json:"noKey,omitempty"`
	Under  *string  `json:"under,omitempty"`
	Grants string   `json:"grants,omitempty"`
	Held   string   `json:"held,omitempty"`
	Failed string   `json:"failed,omitempty"`
	// Secret, with noAnswer: the code the rule fails with when a file that answered holds a secret.
	Secret string `json:"secret,omitempty"`
}

// Name is the key or the limit the rule writes.
func (r *Rule) Name() string {
	if r.Key != nil {
		return *r.Key
	}
	if r.Limit != nil {
		return *r.Limit
	}
	return ""
}

func (r *Rule) conditions() int {
	count := 0
	for _, given := range []bool{r.Header != nil, r.Any != nil, r.StatusIs != nil, r.StatusNot != nil, r.BodyLacks != nil, r.NoAnswer != nil, r.NoKey != nil} {
		if given {
			count++
		}
	}
	return count
}

func validSpots(spots []Spot) bool {
	for _, spot := range spots {
		if !strings.HasPrefix(spot.Path, "/") {
			return false
		}
	}
	return true
}

// validate refuses a description the runner could not play as written.
func (c *Check) validate(group *Group, technologies map[string]bool, where string) error {
	request := c.Request
	if request == nil {
		return fault(where, "a check of the http kind has a request")
	}
	if !slices.Contains(Methods, request.Method) {
		return fault(where, "method must be one of %v", Methods)
	}
	if !slices.Contains(c.Needs, request.At) {
		return fault(where, "request.at must be one of the needs of the check")
	}
	for _, tech := range request.PathsBy.Keys {
		if !technologies[tech] {
			return fault(where, "pathsBy names an unknown technology")
		}
	}
	several := request.Several()
	if several && request.Path != nil {
		return fault(where, "one path, or several with paths and pathsBy, not both")
	}
	lists := [][]Spot{}
	for _, tech := range request.PathsBy.Keys {
		lists = append(lists, request.PathsBy.At[tech])
	}
	if request.Paths != nil {
		lists = append(lists, *request.Paths)
	}
	if request.Path != nil {
		lists = append(lists, []Spot{{Path: *request.Path}})
	}
	for _, spots := range lists {
		if !validSpots(spots) {
			return fault(where, "a path starts with /, alone or as {path, has, not}")
		}
	}
	for name := range request.Headers {
		if name != strings.ToLower(name) {
			return fault(where, "headers are named in lower case and hold a text")
		}
		if slices.Contains(noHeader, name) {
			return fault(where, "a check written as data sends no credential")
		}
	}
	if len(c.Rules) == 0 {
		return fault(where, "at least one rule")
	}
	for i := range c.Rules {
		rule := &c.Rules[i]
		name := rule.Name()
		at := where + "." + name
		if (rule.Key != nil) == (rule.Limit != nil) || !group.Checks.Has(name) {
			return fault(where, "a rule names one key or one limit that has its text in the group")
		}
		if rule.When != nil && *rule.When != "https" && *rule.When != "http" {
			return fault(at, "when is https or http")
		}
		given := rule.conditions()
		if given > 1 || (given == 0 && rule.Key != nil) {
			return fault(at, "one condition among header, any, statusIs, statusNot, bodyLacks, noAnswer, noKey")
		}
		for _, status := range []*Status{rule.StatusIs, rule.StatusNot, rule.NoAnswer} {
			if status != nil && !status.valid() {
				return fault(at, "a status is a class (2xx) or a number")
			}
		}
		for _, code := range []string{rule.Held, rule.Failed, rule.Secret} {
			if code != "" && !observed.Known(code) {
				return fault(at, "held, failed and secret name a code of the closed list of observations")
			}
		}
		if rule.Secret != "" && rule.NoAnswer == nil {
			return fault(at, "secret goes with noAnswer: it screens the files that answered")
		}
		if rule.BodyLacks != nil && *rule.BodyLacks == "" {
			return fault(at, "bodyLacks names a word")
		}
		if (rule.NoKey != nil) != (rule.Under != nil) {
			return fault(at, "noKey goes with under, the key of the object it reads")
		}
		if rule.NoKey != nil && (*rule.Under == "" || len(rule.NoKey) == 0 || slices.Contains(rule.NoKey, "")) {
			return fault(at, "noKey lists keys, under names one")
		}
		if several != (rule.NoAnswer != nil) && (rule.Key != nil || rule.NoAnswer != nil) {
			return fault(at, "noAnswer goes with paths or pathsBy, and nothing else does")
		}
		if rule.Contains != nil && rule.Lacks != nil {
			return fault(at, "contains or lacks, not both")
		}
		headers := []string{}
		if rule.Header != nil {
			headers = append(headers, *rule.Header)
		}
		for _, condition := range rule.Any {
			headers = append(headers, condition.Header)
		}
		for _, header := range headers {
			if header == "" || header != strings.ToLower(header) {
				return fault(at, "a header is named in lower case")
			}
		}
	}
	if c.Unreachable != nil && !group.Checks.Has(*c.Unreachable) {
		return fault(where, "unreachable names a text of the group")
	}
	return nil
}
