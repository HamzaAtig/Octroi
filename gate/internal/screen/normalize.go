package screen

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// Normalize gives the patterns one form to match on: no invisible character, no accent, lower
// case, look-alike letters of other alphabets written as the Latin letter they stand for, and
// single spaces. Accents, full-width letters or a mixed alphabet then hide no word.
func Normalize(text string) string {
	t := norm.NFKD.String(textnorm.RemoveInvisible(text))
	t = lower(loaded.combining.ReplaceAllString(t, ""))
	var b strings.Builder
	b.Grow(len(t))
	for _, r := range t {
		if r == '\u2019' {
			r = '\''
		}
		if latin, ok := loaded.lookalikes[r]; ok {
			r = latin
		}
		b.WriteRune(r)
	}
	t = loaded.spaces.ReplaceAllString(b.String(), " ")
	return strings.TrimFunc(t, func(r rune) bool { return r <= ' ' })
}

// UnmaskDigits turns digits written in place of letters back into letters, only in words that
// hold a letter: a number stays a number.
func UnmaskDigits(normalized string) string {
	return loaded.word.ReplaceAllStringFunc(normalized, func(word string) string {
		if strings.IndexFunc(word, func(r rune) bool { return r >= 'a' && r <= 'z' }) < 0 {
			return word
		}
		return unmask.Replace(word)
	})
}

var unmask = strings.NewReplacer("0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s")

// lower is the lower case of the reference: letter by letter, but for the capital sigma, which
// is written in its final form at the end of a word.
func lower(s string) string {
	if strings.IndexRune(s, 'Σ') < 0 {
		return strings.ToLower(s)
	}
	runes := []rune(s)
	out := make([]rune, len(runes))
	for i, r := range runes {
		switch {
		case r != 'Σ':
			out[i] = unicode.ToLower(r)
		case casedBefore(runes, i) && !casedAfter(runes, i):
			out[i] = 'ς'
		default:
			out[i] = 'σ'
		}
	}
	return string(out)
}

func cased(r rune) bool { return unicode.IsUpper(r) || unicode.IsLower(r) || unicode.IsTitle(r) }

// ignorable is what the rule of the final sigma looks through: marks, format characters,
// modifier letters and symbols, and the apostrophes.
func ignorable(r rune) bool {
	return unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk) || r == '\'' || r == '\u00AD' || r == '\u2019'
}

func casedBefore(runes []rune, i int) bool {
	for j := i - 1; j >= 0; j-- {
		if !ignorable(runes[j]) {
			return cased(runes[j])
		}
	}
	return false
}

func casedAfter(runes []rune, i int) bool {
	for j := i + 1; j < len(runes); j++ {
		if !ignorable(runes[j]) {
			return cased(runes[j])
		}
	}
	return false
}
