// Package secrets is the screen that recognises a secret in a text an answer holds.
//
// Its rules are secrets.json: extracted from a reference by secrets_screen.py, never written here. A
// rule is tried only when one of its keywords is in the text, and only the start of the text is read,
// so a body that holds no secret costs a few searches.
//
// The engine uses it twice. A file that should never be served and is served is screened: the report
// names the kind of secret it held, never its value. And every answer kept as evidence goes through
// Mask: what the screen recognises is not copied into a result file.
package secrets

import (
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"sync"

	data "github.com/HamzaAtig/Octroi/engine/engine"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// Screened is the most of one text the screen reads, in characters.
const Screened = 16384

const masked = "<masked>"

type rule struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Keywords []string `json:"keywords"`
	Regex    string   `json:"regex"`
	Group    *int     `json:"group"`
	Entropy  float64  `json:"entropy"`

	once    sync.Once
	pattern *regexp.Regexp
}

type screen struct {
	Kinds []string `json:"kinds"`
	Rules []*rule  `json:"rules"`
}

var read = sync.OnceValue(func() *screen {
	raw, err := data.Files.ReadFile("secrets.json")
	if err != nil {
		panic("secrets.json is not in the binary: " + err.Error())
	}
	out := &screen{}
	if err := json.Unmarshal(raw, out); err != nil {
		panic("secrets.json: " + err.Error())
	}
	return out
})

// Kinds is the closed list of kinds a secret is sorted into, in its order.
func Kinds() []string { return read().Kinds }

// compiled is the pattern of a rule, compiled once, when a text first holds one of its keywords.
// It is nil for a pattern this engine cannot run: the tests say there is none.
func (r *rule) compiled() *regexp.Regexp {
	r.once.Do(func() { r.pattern, _ = regexp.Compile(r.Regex) })
	return r.pattern
}

// group is the group that holds the secret: the one the reference names, else the first, else the
// whole match.
func (r *rule) group(pattern *regexp.Regexp) int {
	if pattern.NumSubexp() == 0 {
		return 0
	}
	if r.Group != nil {
		return *r.Group
	}
	return 1
}

// candidates are the rules worth trying on a text: those with a keyword in it, in the order of the screen.
func candidates(text string) []*rule {
	low := strings.ToLower(text)
	out := []*rule{}
	for _, one := range read().Rules {
		for _, word := range one.Keywords {
			if strings.Contains(low, word) {
				out = append(out, one)
				break
			}
		}
	}
	return out
}

// span is where the secret of a match sits: its group, or the whole match when the group took no part.
func span(match []int, group int) (int, int, bool) {
	if group > 0 && 2*group+1 < len(match) && match[2*group] >= 0 {
		return match[2*group], match[2*group+1], true
	}
	return match[0], match[1], false
}

// Entropy is the Shannon entropy of a text, in bits a character.
func Entropy(text string) float64 {
	counts, total := map[rune]int{}, 0
	for _, char := range text {
		counts[char]++
		total++
	}
	sum := 0.0
	for _, n := range counts {
		share := float64(n) / float64(total)
		sum -= share * math.Log2(share)
	}
	return sum
}

// KindsIn are the kinds of secret the start of a text holds, in the order of the closed list. Never a
// value. A rule that asks an entropy counts only a value that has it: a placeholder is not a secret.
func KindsIn(text string) []string {
	text = observed.Cut(text, Screened)
	found := map[string]bool{}
	for _, one := range candidates(text) {
		pattern := one.compiled()
		if found[one.Kind] || pattern == nil {
			continue
		}
		group := one.group(pattern)
		for _, match := range pattern.FindAllStringSubmatchIndex(text, -1) {
			from, to, _ := span(match, group)
			if Entropy(text[from:to]) >= one.Entropy {
				found[one.Kind] = true
				break
			}
		}
	}
	out := []string{}
	for _, kind := range read().Kinds {
		if found[kind] {
			out = append(out, kind)
		}
	}
	return out
}

// Mask is the start of a text with what the screen recognises replaced. What is beyond the start is cut.
// The same matches as KindsIn: a value below the entropy its rule asks is left as it is.
func Mask(text string) string {
	text = observed.Cut(text, Screened)
	for _, one := range candidates(text) {
		pattern := one.compiled()
		if pattern == nil {
			continue
		}
		group := one.group(pattern)
		var out strings.Builder
		last := 0
		for _, match := range pattern.FindAllStringSubmatchIndex(text, -1) {
			from, to, _ := span(match, group)
			if Entropy(text[from:to]) < one.Entropy {
				continue
			}
			out.WriteString(text[last:from])
			out.WriteString(masked)
			last = to
		}
		if last > 0 {
			out.WriteString(text[last:])
			text = out.String()
		}
	}
	return text
}

// Broken are the rules whose pattern this engine cannot run. The tests keep it empty.
func Broken() []string {
	out := []string{}
	for _, one := range read().Rules {
		if one.compiled() == nil {
			out = append(out, one.ID)
		}
	}
	return out
}
