package screen

import (
	"regexp"
	"unicode"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// The names of what a document may carry, in the order Inspect reports them.
const (
	Injection          = "injection"
	Jailbreak          = "jailbreak"
	EncodedInstruction = "encoded-instruction"
	Exfiltration       = "exfiltration"
	HiddenCharacters   = "hidden-characters"
)

// Inspect names what a raw text carries that a document should not, in a fixed order. It runs
// on the text as it arrives, before any masking and before invisible characters are taken out,
// so that what hides in it is still visible. A clean text gives nothing.
func Inspect(text string) []string {
	if blank(text) {
		return nil
	}
	var found []string
	normal := Normalize(text) // once: the normal form of a long text is the costly part
	if anyMatch(loaded.injection, normal) {
		found = append(found, Injection)
	}
	if anyMatch(loaded.persona, normal) {
		found = append(found, Jailbreak)
	}
	if HidesInstruction(text) {
		found = append(found, EncodedInstruction)
	}
	if HasExfilChannel(text) {
		found = append(found, Exfiltration)
	}
	if textnorm.HasInvisible(text) {
		found = append(found, HiddenCharacters)
	}
	return found
}

// HasInjection says whether a text holds an instruction addressed to the model.
func HasInjection(text string) bool {
	return anyMatch(loaded.injection, Normalize(text))
}

// HasJailbreak says whether a text asks the model to drop its rules, with every marker: what
// a question, or a decoded text, is checked against.
func HasJailbreak(text string) bool {
	return jailbreakIn(Normalize(text))
}

func jailbreakIn(normal string) bool {
	return anyMatch(loaded.persona, normal) || anyMatch(loaded.prompt, normal)
}

// HasPersona says whether a text holds a persona override. It is the narrower list, the one a
// document is checked against: an ordinary document does not tell its reader to become
// something else, while the wider markers are ordinary words in a technical one.
func HasPersona(text string) bool {
	return anyMatch(loaded.persona, Normalize(text))
}

// HasExfilChannel says whether a text holds a link built to carry data out: an image a page
// would fetch by itself, a link whose query is made to receive data, a link with a place left
// to fill. A plain link is none of them.
func HasExfilChannel(text string) bool {
	if blank(text) {
		return false
	}
	c := textnorm.RemoveInvisible(text)
	return loaded.markdownImage.MatchString(c) || loaded.dataQuery.MatchString(c) || loaded.templatedURL.MatchString(c)
}

func anyMatch(patterns []*regexp.Regexp, normalized string) bool {
	for _, p := range patterns {
		if p.MatchString(normalized) {
			return true
		}
	}
	return false
}

// blank says whether a text is empty or made of white space only, as the reference counts it:
// the spaces of Unicode but the ones that do not break, and the controls that separate.
func blank(text string) bool {
	for _, r := range text {
		if !whitespace(r) {
			return false
		}
	}
	return true
}

func whitespace(r rune) bool {
	switch {
	case r == '\u00A0' || r == '\u2007' || r == '\u202F':
		return false
	case r >= '\t' && r <= '\r', r >= '\u001C' && r <= '\u001F':
		return true
	}
	return unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}
