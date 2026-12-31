package ingest

import (
	"strings"
	"unicode"
)

// trim removes the spaces and control characters at both ends.
func trim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' })
}

// blank reports whether a text has nothing to read: only white space, of any script. A
// non-breaking space is not white space here: it holds two words together.
func blank(s string) bool {
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r' || (r >= 0x1C && r <= 0x1F):
		case r == 0x00A0 || r == 0x2007 || r == 0x202F:
			return false
		case unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp):
		default:
			return false
		}
	}
	return true
}

// Split cuts a text in chunks of size characters at most. Each chunk starts overlap characters
// before the end of the one before it, so that a sentence cut in two is whole in one of them.
// Characters are counted, not bytes: a character is never cut.
func Split(text string, size, overlap int) []string {
	if blank(text) {
		return nil
	}
	size, overlap = max(1, size), max(0, overlap)
	runes := []rune(text)
	var chunks []string
	for start := 0; start < len(runes); {
		end := min(len(runes), start+size)
		if chunk := trim(string(runes[start:end])); !blank(chunk) {
			chunks = append(chunks, chunk)
		}
		if end == len(runes) {
			break
		}
		// An overlap as large as the chunk would never move forward.
		start = max(start+1, end-overlap)
	}
	return chunks
}
