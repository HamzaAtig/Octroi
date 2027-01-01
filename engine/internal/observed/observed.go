// Package observed is the closed list of what a check may say it saw.
//
// A check never writes a sentence. It names a code, and gives values under names of the list. The
// names it gives to what it tries are labels of the list too. The texts are in observed.json, one
// place for the report, the tickets and the trace. This package reads that file and builds the one
// English line a result keeps beside the code.
package observed

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	data "github.com/HamzaAtig/Octroi/engine/engine"
)

// Text is a short text in the two languages of the pages. Proof, on an observation, is how well a
// failed verdict that carries it is demonstrated; it is empty on an observation that is a mere signal.
type Text struct {
	En    string `json:"en"`
	Fr    string `json:"fr"`
	Proof string `json:"proof,omitempty"`
}

// Lists are the three closed lists of observed.json.
type Lists struct {
	Observations map[string]Text `json:"observations"`
	Values       map[string]Text `json:"values"`
	Labels       map[string]Text `json:"labels"`
}

var lists = mustRead()

func mustRead() Lists {
	raw, err := data.Files.ReadFile("observed.json")
	if err != nil {
		panic("observed.json: " + err.Error())
	}
	var file struct {
		About string `json:"about"`
		Lists
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		panic("observed.json: " + err.Error())
	}
	return file.Lists
}

// All returns the closed lists.
func All() Lists { return lists }

// Known says whether a code is an observation of the list. A pack rule is checked with it.
func Known(code string) bool {
	_, ok := lists.Observations[code]
	return ok
}

// ProofOf is how well a failed verdict that carries this code is demonstrated: proven (a differential
// against a control, or a body read), signal (a status or a single signal, to confirm), declared (read
// from the target's own metadata or token) or present (a header or a posture). An unlisted code is a
// signal. The level lives with the observation in observed.json, one source for both engines.
func ProofOf(code string) string {
	if p := lists.Observations[code].Proof; p != "" {
		return p
	}
	return "signal"
}

// Replayable says whether a failure that carries this code names its exchanges: it is proven or a
// signal, said so in the list.
func Replayable(code string) bool {
	p := lists.Observations[code].Proof
	return p == "proven" || p == "signal"
}

// Pair is one value under its name. The order of the pairs is the order a reader sees.
type Pair struct {
	Name  Name
	Value any
}

// V names a value.
func V(name Name, value any) Pair { return Pair{name, value} }

// Entry is one thing counted: what it is, and what was seen for it.
type Entry struct{ Key, Value any }

// Counted is what was seen for several things, in the order they were tried.
type Counted []Entry

// Tag is a label of the closed list with what completes it: the name of one thing a check tries.
type Tag struct {
	Code Label
	With []Pair
}

// L builds a label.
func L(code Label, with ...Pair) Tag { return Tag{code, with} }

// String is the English text of the label.
func (t Tag) String() string {
	text := lists.Labels[string(t.Code)].En
	for _, pair := range t.With {
		text = strings.ReplaceAll(text, "{"+string(pair.Name)+"}", Plain(pair.Value))
	}
	return text
}

// Seen is what a check saw: a code and its values. The zero value says nothing.
type Seen struct {
	Code   Code
	Values []Pair
}

// Saw builds an observation.
func Saw(code Code, values ...Pair) Seen { return Seen{code, values} }

// Said reports whether there is an observation at all.
func (s Seen) Said() bool { return s.Code != "" }

// String is one English line, for a log or a file: the text of the code, then each value.
func (s Seen) String() string {
	if !s.Said() {
		return ""
	}
	parts := make([]string, 0, len(s.Values))
	for _, pair := range s.Values {
		parts = append(parts, lists.Values[string(pair.Name)].En+": "+Plain(pair.Value))
	}
	text := lists.Observations[string(s.Code)].En
	if len(parts) > 0 {
		text += " (" + strings.Join(parts, "; ") + ")"
	}
	return text
}

// Plain puts a value on one line: a list with commas, what was counted as a name and its value.
func Plain(value any) string {
	switch v := value.(type) {
	case nil:
		return "none"
	case Counted:
		parts := make([]string, 0, len(v))
		for _, entry := range v {
			parts = append(parts, Plain(entry.Key)+" = "+Plain(entry.Value))
		}
		return orNone(parts)
	case []any:
		parts := make([]string, 0, len(v))
		for _, one := range v {
			parts = append(parts, Plain(one))
		}
		return orNone(parts)
	case []string:
		return orNone(v)
	case Tag:
		return v.String()
	case string:
		return v
	case int:
		return strconv.Itoa(v)
	default:
		return fmt.Sprint(v)
	}
}

func orNone(parts []string) string {
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// The bounds of what a result file keeps of one value.
const (
	mostEntries = 40
	mostText    = 300
)

// Kept is a value as the result file holds it: a number, a text, a label, a list, or what was
// counted, each bounded. clean names the known secrets in a text.
func Kept(value any, clean func(string) string) any {
	switch v := value.(type) {
	case nil:
		return nil
	case int:
		return v
	case Tag:
		with := make(Object, 0, len(v.With))
		for _, pair := range v.With {
			with = append(with, Member{string(pair.Name), Kept(pair.Value, clean)})
		}
		return Object{{"label", string(v.Code)}, {"with", with}}
	case Counted:
		rows := make([]any, 0, min(len(v), mostEntries))
		for _, entry := range v[:min(len(v), mostEntries)] {
			rows = append(rows, []any{Kept(entry.Key, clean), Kept(entry.Value, clean)})
		}
		return Object{{"map", rows}}
	case []any:
		rows := make([]any, 0, min(len(v), mostEntries))
		for _, one := range v[:min(len(v), mostEntries)] {
			rows = append(rows, Kept(one, clean))
		}
		return rows
	case []string:
		rows := make([]any, 0, min(len(v), mostEntries))
		for _, one := range v[:min(len(v), mostEntries)] {
			rows = append(rows, Kept(one, clean))
		}
		return rows
	default:
		return Cut(clean(Plain(v)), mostText)
	}
}

// Record is the observation as a result file holds it: the code, and the values in their order.
func (s Seen) Record(clean func(string) string) Object {
	values := make(Object, 0, len(s.Values))
	for _, pair := range s.Values {
		values = append(values, Member{string(pair.Name), Kept(pair.Value, clean)})
	}
	return Object{{"code", string(s.Code)}, {"values", values}}
}

// Member is one key of a JSON object.
type Member struct {
	Key   string
	Value any
}

// Object is a JSON object that keeps the order of its keys.
type Object []Member

// MarshalJSON writes the keys in their order.
func (o Object) MarshalJSON() ([]byte, error) {
	var out strings.Builder
	out.WriteByte('{')
	for i, member := range o {
		if i > 0 {
			out.WriteByte(',')
		}
		key, _ := json.Marshal(member.Key)
		value, err := json.Marshal(member.Value)
		if err != nil {
			return nil, err
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')
	return []byte(out.String()), nil
}

// Cut keeps the first characters of a text. It counts characters, not bytes.
func Cut(text string, most int) string {
	if len(text) <= most {
		return text
	}
	count := 0
	for i := range text {
		if count == most {
			return text[:i]
		}
		count++
	}
	return text
}
