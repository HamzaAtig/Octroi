// Package screen says what a text carries that a document should not: an instruction for the
// model, a persona override, an instruction hidden by an encoding, a link built to carry data
// out, invisible characters.
//
// The patterns are data. patterns.json is extracted from the reference rules as they were
// compiled, by a script, and is not edited by hand: a pattern is changed there, extracted again,
// and the vectors of testdata/reference.tsv say whether both sides still agree.
package screen

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

//go:embed patterns.json
var extracted []byte

// One pattern of the reference, as its regular expression engine compiled it.
type javaPattern struct {
	Pattern    string `json:"pattern"`
	IgnoreCase bool   `json:"ignoreCase"`
	Flags      int    `json:"flags"`
}

type reference struct {
	TextNormalizer struct {
		Invisible      javaPattern `json:"INVISIBLE"`
		CombiningMarks javaPattern `json:"COMBINING_MARKS"`
		Spaces         javaPattern `json:"SPACES"`
		Word           javaPattern `json:"WORD"`
		Lookalikes     string      `json:"LOOKALIKES"`
		Latin          string      `json:"LATIN"`
	}
	PromptInjectionRule struct {
		Markers []javaPattern `json:"MARKERS"`
	}
	JailbreakRule struct {
		Persona []javaPattern `json:"PERSONA_MARKERS"`
		Prompt  []javaPattern `json:"PROMPT_MARKERS"`
	}
	EncodedPayloadRule struct {
		MaxDepth          int         `json:"MAX_DEPTH"`
		MinPercentEscapes int         `json:"MIN_PERCENT_ESCAPES"`
		Base64            javaPattern `json:"BASE64"`
		Hex               javaPattern `json:"HEX"`
		Word              javaPattern `json:"WORD"`
		PercentEscape     javaPattern `json:"PERCENT_ESCAPE"`
		QuotedJoin        javaPattern `json:"QUOTED_JOIN"`
		LineWrap          javaPattern `json:"LINE_WRAP"`
		Exfil             javaPattern `json:"EXFIL"`
	}
	UrlExfiltrationRule struct {
		DataQuery    javaPattern `json:"DATA_QUERY"`
		MarkdownImg  javaPattern `json:"MD_IMAGE"`
		TemplatedURL javaPattern `json:"TEMPLATED_URL"`
	}
}

// The one pattern of the reference that Go cannot compile: it looks behind and ahead. It is
// played by joinWrapped. If the reference changes it, the load stops and says so.
const lineWrapOfReference = `(?<=[A-Za-z0-9+/_-]{16})[ \t]*\r?\n[ \t]*(?=[A-Za-z0-9+/_=-])`

type rules struct {
	combining, spaces, word                   *regexp.Regexp
	lookalikes                                map[rune]rune
	injection, persona, prompt                []*regexp.Regexp
	base64, hex, encodedWord, percent, quoted *regexp.Regexp
	encodedExfil                              *regexp.Regexp
	dataQuery, markdownImage, templatedURL    *regexp.Regexp
	maxDepth, minPercentEscapes               int
}

var loaded = mustLoad(extracted)

func mustLoad(raw []byte) *rules {
	r, err := load(raw)
	if err != nil {
		panic("screen: " + err.Error())
	}
	return r
}

func load(raw []byte) (*rules, error) {
	var ref reference
	if err := json.Unmarshal(raw, &ref); err != nil {
		return nil, fmt.Errorf("patterns.json: %w", err)
	}
	var failed error
	one := func(name string, p javaPattern) *regexp.Regexp {
		re, err := compile(p)
		if err != nil && failed == nil {
			failed = fmt.Errorf("%s: %w", name, err)
		}
		return re
	}
	many := func(name string, list []javaPattern) []*regexp.Regexp {
		if len(list) == 0 && failed == nil {
			failed = fmt.Errorf("%s: no pattern", name)
		}
		out := make([]*regexp.Regexp, 0, len(list))
		for i, p := range list {
			out = append(out, one(fmt.Sprintf("%s[%d]", name, i), p))
		}
		return out
	}
	n, e, u := ref.TextNormalizer, ref.EncodedPayloadRule, ref.UrlExfiltrationRule
	r := &rules{
		combining: one("COMBINING_MARKS", n.CombiningMarks), spaces: one("SPACES", n.Spaces), word: one("WORD", n.Word),
		injection: many("MARKERS", ref.PromptInjectionRule.Markers),
		persona:   many("PERSONA_MARKERS", ref.JailbreakRule.Persona), prompt: many("PROMPT_MARKERS", ref.JailbreakRule.Prompt),
		base64: one("BASE64", e.Base64), hex: one("HEX", e.Hex), encodedWord: one("WORD", e.Word),
		percent: one("PERCENT_ESCAPE", e.PercentEscape), quoted: one("QUOTED_JOIN", e.QuotedJoin),
		encodedExfil: one("EXFIL", e.Exfil),
		dataQuery:    one("DATA_QUERY", u.DataQuery), markdownImage: one("MD_IMAGE", u.MarkdownImg),
		templatedURL: one("TEMPLATED_URL", u.TemplatedURL),
		maxDepth:     e.MaxDepth, minPercentEscapes: e.MinPercentEscapes,
	}
	if failed != nil {
		return nil, failed
	}
	if e.LineWrap.Pattern != lineWrapOfReference || e.LineWrap.Flags != 0 {
		return nil, fmt.Errorf("LINE_WRAP changed in the reference: joinWrapped must follow it")
	}
	if r.maxDepth < 1 || r.minPercentEscapes < 1 {
		return nil, fmt.Errorf("MAX_DEPTH and MIN_PERCENT_ESCAPES must be at least 1")
	}
	from, to := []rune(n.Lookalikes), []rune(n.Latin)
	if len(from) != len(to) || len(from) == 0 {
		return nil, fmt.Errorf("LOOKALIKES and LATIN must have the same length")
	}
	r.lookalikes = make(map[rune]rune, len(from))
	for i, letter := range from {
		if letter > 0xFFFF {
			return nil, fmt.Errorf("LOOKALIKES: a letter outside the basic plane, which the reference reads as two")
		}
		if _, seen := r.lookalikes[letter]; !seen { // the reference takes the first place of a letter
			r.lookalikes[letter] = to[i]
		}
	}
	return r, nil
}

// Java's \s, which Go's \s is not: Go leaves the vertical tab out.
// errLooksAround is what the translation answers to a pattern that looks ahead or behind.
var errLooksAround = errors.New("looking around and atomic groups are not translated")

const javaSpace = `\t\n\x0B\f\r `

// Java's dot stops at every line terminator, Go's at the line feed only.
const javaDot = `[^\n\r\x{85}\x{2028}\x{2029}]`

// compile turns a pattern of the reference into the same pattern for Go, or refuses it. It
// never guesses: a construct whose meaning differs and that is not translated here is an error.
func compile(p javaPattern) (*regexp.Regexp, error) {
	if p.Pattern == "" {
		return nil, fmt.Errorf("empty pattern")
	}
	// UNICODE_CASE widens what ignoring case means to every alphabet, which is what Go does.
	const ignoreCase, unicodeCase = 2, 64
	if p.Flags&^(ignoreCase|unicodeCase) != 0 {
		return nil, fmt.Errorf("flags %d: only CASE_INSENSITIVE and UNICODE_CASE are translated", p.Flags)
	}
	src, flags := p.Pattern, p.Flags
	for _, lead := range []string{"(?iu)", "(?ui)", "(?i)"} { // the same flags, written in the pattern
		if strings.HasPrefix(src, lead) {
			src, flags = src[len(lead):], flags|ignoreCase
			break
		}
	}
	var out strings.Builder
	if flags&ignoreCase != 0 {
		out.WriteString("(?i)")
	}
	inClass := false
	quantified := false // the last thing written was a quantifier: a plus after it would be possessive
	for i := 0; i < len(src); i++ {
		c := src[i]
		wasQuantified := quantified
		quantified = false
		switch {
		case c == '\\':
			if i+1 >= len(src) {
				return nil, fmt.Errorf("a backslash ends the pattern")
			}
			i++
			switch next := src[i]; next {
			case 's':
				if inClass {
					out.WriteString(javaSpace)
				} else {
					out.WriteString("[" + javaSpace + "]")
				}
			case 'S':
				if inClass {
					return nil, fmt.Errorf(`\S inside a class is not translated`)
				}
				out.WriteString("[^" + javaSpace + "]")
			case 'u':
				if i+4 >= len(src) {
					return nil, fmt.Errorf(`a short \u escape`)
				}
				out.WriteString(`\x{` + src[i+1:i+5] + `}`)
				i += 4
			case 'h', 'H', 'v', 'V', 'R', 'X', 'G', 'Z', 'k', 'e', 'c', 'Q', 'E', 'N', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				return nil, fmt.Errorf(`\%c is not translated`, next)
			default:
				out.WriteByte('\\')
				out.WriteByte(next)
				// The braces of a property or of a code point are part of the escape, not a count.
				if (next == 'p' || next == 'P' || next == 'x') && i+1 < len(src) && src[i+1] == '{' {
					end := strings.IndexByte(src[i:], '}')
					if end < 0 {
						return nil, fmt.Errorf("an escape is not closed")
					}
					out.WriteString(src[i+1 : i+end+1])
					i += end
				}
			}
		case inClass:
			if c == '[' || (c == '&' && i+1 < len(src) && src[i+1] == '&') {
				return nil, fmt.Errorf("a class inside a class is not translated")
			}
			if c == ']' {
				inClass = false
			}
			out.WriteByte(c)
		case c == '[':
			inClass = true
			out.WriteByte(c)
			if i+1 < len(src) && src[i+1] == '^' {
				i++
				out.WriteByte('^')
			}
			if i+1 < len(src) && src[i+1] == ']' { // a bracket that opens the class is a member of it
				i++
				out.WriteString(`\]`)
			}
		case c == '.':
			out.WriteString(javaDot)
		case c == '$':
			return nil, fmt.Errorf("$ is not translated: it also matches before a last line break in the reference")
		case c == '(' && i+2 < len(src) && src[i+1] == '?':
			rest := src[i+2:]
			if strings.HasPrefix(rest, "=") || strings.HasPrefix(rest, "!") || strings.HasPrefix(rest, "<=") ||
				strings.HasPrefix(rest, "<!") || strings.HasPrefix(rest, ">") {
				return nil, errLooksAround
			}
			if !strings.HasPrefix(rest, ":") {
				return nil, fmt.Errorf("only (?: groups are translated")
			}
			out.WriteByte(c)
		case c == '+' && wasQuantified:
			return nil, fmt.Errorf("possessive quantifiers are not translated")
		default:
			quantified = c == '*' || c == '+' || c == '?' || c == '}'
			out.WriteByte(c)
		}
	}
	if inClass {
		return nil, fmt.Errorf("a class is not closed")
	}
	return regexp.Compile(out.String())
}
