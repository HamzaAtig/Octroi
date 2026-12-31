// Package catalogue reads the packs. A pack is one JSON file: the engine knows this shape and
// nothing of what a pack holds, so a layer, a technology, a check or a chain is added as data.
//
//	pack, about     its name and what it is for
//	layer           the layer it fills: id, and once for each layer its title (en, fr) and order.
//	                always: played in every campaign and not part of a target's description.
//	                play: its place among the layers that hold checks.
//	technologies    what a target of this layer can be made of: id, label, adds (en, fr)
//	references      the sources its groups cite: id -> title, url
//	groups          one per defense: severity, family, read (its sources), maps (the frameworks it
//	                answers to), title, goal, how, attack, control, fix, limits, fixBy (the fix in
//	                the words of a product), checks (the name of each verdict, en and fr)
//	checks          what is played: id, group, stage, needs, selectedBy, optional, and its kind:
//	                code (a function of the engine carries the same id) or http (see http.go)
//	capabilities    what a failed check can grant an attacker, each with its text in two languages
//	chains          attack paths: a title, and links of capabilities, each granted by a group
//	services        the kinds of address a target may declare beside the application
//
// Words, as ISO/IEC 27005 uses them: a layer and its technologies are the supporting assets, the
// attack of a group is its threat, a failed check is a vulnerability, the control of a group is
// the control, its fix is the treatment, a capability is a consequence, a chain is a risk scenario.
//
// A pack that breaks the shape stops the load, with the place of the fault. Nothing is guessed.
package catalogue

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Error is a pack that does not hold the shape the engine reads.
type Error struct{ Where, What string }

func (e *Error) Error() string { return e.Where + ": " + e.What }

func fault(where, format string, args ...any) error {
	return &Error{where, fmt.Sprintf(format, args...)}
}

// Text is a text in English and in French.
type Text struct {
	En string `json:"en"`
	Fr string `json:"fr"`
}

func (t *Text) both(where string) error {
	if t == nil || strings.TrimSpace(t.En) == "" || strings.TrimSpace(t.Fr) == "" {
		return fault(where, "a text in en and fr")
	}
	return nil
}

// Layer is a layer as one pack writes it. Only one pack gives it its title.
type Layer struct {
	ID     string `json:"id"`
	Order  *int   `json:"order,omitempty"`
	Title  *Text  `json:"title,omitempty"`
	Always bool   `json:"always,omitempty"`
	Play   *int   `json:"play,omitempty"`
}

// Label is the name of a technology: the name of a product, or a text in two languages.
type Label struct {
	Product string
	Text    *Text
}

// UnmarshalJSON reads a label written as a name or as a text in two languages.
func (l *Label) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		return json.Unmarshal(raw, &l.Product)
	}
	return strict(raw, &l.Text)
}

// MarshalJSON writes the label as it was read.
func (l Label) MarshalJSON() ([]byte, error) {
	if l.Text != nil {
		return json.Marshal(l.Text)
	}
	return json.Marshal(l.Product)
}

func (l Label) empty() bool {
	return l.Product == "" && (l.Text == nil || l.Text.En == "" || l.Text.Fr == "")
}

// Technology is one thing a target can be made of.
type Technology struct {
	ID    string `json:"id"`
	Label Label  `json:"label"`
	Layer string `json:"layer"`
	Adds  *Text  `json:"adds"`
}

// Service is a kind of address a target may declare beside the application.
type Service struct {
	ID    string `json:"id"`
	Label *Text  `json:"label"`
	Hint  *Text  `json:"hint"`
	Layer string `json:"layer"`
}

// Reference is a source a group cites.
type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Group is one defense: what it is for, how it is attacked, what holds it, how to fix it.
type Group struct {
	Title    *Text             `json:"title"`
	Goal     *Text             `json:"goal"`
	How      *Text             `json:"how"`
	Attack   *Text             `json:"attack"`
	Control  *Text             `json:"control"`
	Fix      *Text             `json:"fix"`
	Limits   *Text             `json:"limits,omitempty"`
	Severity string            `json:"severity"`
	Family   *string           `json:"family"`
	Read     []string          `json:"read"`
	Maps     Ordered[[]string] `json:"maps"`
	FixBy    Ordered[*Text]    `json:"fixBy"`
	Checks   Ordered[*Text]    `json:"checks"`
	Layer    string            `json:"layer"`
}

// Check is what is played. Kind code: a function of the engine carries its id. Kind http: the
// request and the rules are written here.
type Check struct {
	ID          string   `json:"id"`
	Group       string   `json:"group"`
	Stage       string   `json:"stage"`
	Needs       []string `json:"needs"`
	SelectedBy  []string `json:"selectedBy"`
	Kind        string   `json:"kind"`
	Optional    bool     `json:"optional"`
	Request     *Request `json:"request,omitempty"`
	Rules       []Rule   `json:"rules,omitempty"`
	Unreachable *string  `json:"unreachable,omitempty"`
	Layer       string   `json:"-"`
	Pack        string   `json:"-"`
}

// Link is one step of an attack path: a capability, and the group of checks that would grant it.
type Link struct {
	Cap string `json:"cap"`
	By  string `json:"by"`
}

// Chain is an attack path.
type Chain struct {
	ID    string   `json:"id"`
	Techs []string `json:"techs"`
	Links []Link   `json:"links"`
	Title *Text    `json:"title"`
}

// pack is one file, as written.
type pack struct {
	Pack         string             `json:"pack"`
	About        json.RawMessage    `json:"about"`
	Layer        *Layer             `json:"layer"`
	Technologies []packTechnology   `json:"technologies"`
	Services     []packService      `json:"services"`
	References   Ordered[Reference] `json:"references"`
	Groups       Ordered[packGroup] `json:"groups"`
	Checks       []packCheck        `json:"checks"`
	Capabilities Ordered[*Text]     `json:"capabilities"`
	Chains       []Chain            `json:"chains"`
}

// What a pack may write of a technology, a service, a group and a check: the layer is not theirs
// to name, it is the layer of the pack.
type packTechnology struct {
	ID    string `json:"id"`
	Label Label  `json:"label"`
	Adds  *Text  `json:"adds"`
}

type packService struct {
	ID    string `json:"id"`
	Label *Text  `json:"label"`
	Hint  *Text  `json:"hint"`
}

type packGroup struct {
	Title    *Text             `json:"title"`
	Goal     *Text             `json:"goal"`
	How      *Text             `json:"how"`
	Attack   *Text             `json:"attack"`
	Control  *Text             `json:"control"`
	Fix      *Text             `json:"fix"`
	Limits   *Text             `json:"limits"`
	Severity string            `json:"severity"`
	Family   *string           `json:"family"`
	Read     []string          `json:"read"`
	Maps     Ordered[[]string] `json:"maps"`
	FixBy    Ordered[*Text]    `json:"fixBy"`
	Checks   Ordered[*Text]    `json:"checks"`
}

type packCheck struct {
	ID          string   `json:"id"`
	Group       string   `json:"group"`
	Stage       *string  `json:"stage"`
	Needs       []string `json:"needs"`
	SelectedBy  []string `json:"selectedBy"`
	Kind        *string  `json:"kind"`
	Optional    bool     `json:"optional"`
	Request     *Request `json:"request"`
	Rules       []Rule   `json:"rules"`
	Unreachable *string  `json:"unreachable"`
}

// Framework is a framework a group can answer to, with the entries that were checked on source.
type Framework struct {
	Title   string                  `json:"title"`
	Short   string                  `json:"short,omitempty"`
	URL     string                  `json:"url"`
	Checked string                  `json:"checked"`
	Entries Ordered[FrameworkEntry] `json:"entries"`
}

// FrameworkEntry is one entry of a framework.
type FrameworkEntry struct {
	Title string `json:"title"`
	Label string `json:"label,omitempty"`
	URL   string `json:"url,omitempty"`
}
