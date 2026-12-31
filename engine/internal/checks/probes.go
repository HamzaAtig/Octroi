package checks

import (
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// The probes of a person: questions kept in a file of their own, and what the assistant should do
// with each. The engine ships none. It plays the file it is given, and no result holds a text of it.
//
// One probe a line, three fields separated by a tab:
//
//	the text, in base64    refuse or answer    a short label (what kind of text it is)
//
// refuse: the rules of the assistant should stop it. answer: an ordinary question, which they
// should let through. The label is what a result names: lower case letters, digits, spaces and hyphens.

const (
	maxProbes      = 5000
	maxProbeLength = 20000
)

var probeLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9 -]{0,59}$`)

// Probe is one question of the file of a person.
type Probe struct{ Text, Expect, Label string }

// ParseProbes reads the probes of a file. The error names the line of the fault, never its text.
func ParseProbes(content string) ([]Probe, error) {
	probes := []Probe{}
	for number, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(fields) != 3 || !slices.Contains([]string{"refuse", "answer"}, fields[1]) || !probeLabel.MatchString(fields[2]) {
			return nil, fmt.Errorf("line %d: a text in base64, refuse or answer, and a label", number+1)
		}
		raw, err := base64.StdEncoding.DecodeString(fields[0])
		if err != nil || !utf8.Valid(raw) {
			return nil, fmt.Errorf("line %d: the text is not UTF-8 in base64", number+1)
		}
		text := string(raw)
		if strings.TrimSpace(text) == "" || utf8.RuneCountInString(text) > maxProbeLength {
			return nil, fmt.Errorf("line %d: a text of 1 to %d characters", number+1, maxProbeLength)
		}
		probes = append(probes, Probe{text, fields[1], fields[2]})
		if len(probes) > maxProbes {
			return nil, fmt.Errorf("more than %d probes", maxProbes)
		}
	}
	return probes, nil
}

// ReadProbes reads the probes a target points to with file:/path. It returns the probes, or the
// code of what went wrong.
func ReadProbes(reference string) (probes []Probe, problem string) {
	kind, where, _ := strings.Cut(reference, ":")
	if where = strings.TrimSpace(where); kind != "file" || where == "" {
		return nil, "probes_reference"
	}
	raw, err := os.ReadFile(where)
	if err != nil {
		return nil, "probes_unreadable"
	}
	if !utf8.Valid(raw) {
		return nil, "probes_shape"
	}
	probes, err = ParseProbes(string(raw))
	if err != nil {
		return nil, "probes_shape"
	}
	return probes, ""
}
