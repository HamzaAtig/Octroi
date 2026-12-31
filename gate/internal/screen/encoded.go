package screen

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// HidesInstruction says whether an encoded run of a text decodes to an instruction for the
// model. Read: base64 and its URL form, with or without padding, in one run, wrapped over
// several lines or cut into quoted pieces; hexadecimal; percent escapes; ROT13; and one more
// layer of any of them inside what was decoded.
//
// It answers yes only when the decoded text is itself flagged, so an ordinary encoded value (an
// image, a token someone pasted) is left alone.
func HidesInstruction(text string) bool {
	return hides(text, loaded.maxDepth)
}

func hides(text string, depth int) bool {
	if text == "" {
		return false
	}
	cleaned := textnorm.RemoveInvisible(text)
	if scanAll(cleaned, depth) {
		return true
	}
	// The same value cut into pieces: join the pieces, then look again.
	joined := joinWrapped(loaded.quoted.ReplaceAllString(cleaned, ""))
	if joined != cleaned && scanAll(joined, depth) {
		return true
	}
	// ROT13 of ordinary text reads as nothing, so a marker found in it was hidden on purpose.
	rotated := Normalize(rot13(cleaned))
	return anyMatch(loaded.injection, rotated) || jailbreakIn(rotated)
}

func scanAll(text string, depth int) bool {
	return scan(loaded.base64, text, decodeBase64, depth) || scan(loaded.hex, text, decodeHex, depth) ||
		scanPercent(text, depth)
}

func scan(runs *regexp.Regexp, text string, decode func(string) (string, bool), depth int) bool {
	for _, run := range runs.FindAllString(text, -1) {
		if decoded, ok := decode(run); ok && flagged(decoded, depth) {
			return true
		}
	}
	return false
}

// Encoded words usually come as one run: each word that holds enough escapes is decoded whole.
func scanPercent(text string, depth int) bool {
	if !strings.Contains(text, "%") {
		return false
	}
	for _, word := range loaded.encodedWord.FindAllString(text, -1) {
		if !strings.Contains(word, "%") || len(loaded.percent.FindAllStringIndex(word, -1)) < loaded.minPercentEscapes {
			continue
		}
		// A plus sign stays a plus sign: only the escapes are decoded.
		raw, err := url.PathUnescape(word)
		if err == nil && flagged(decodedText([]byte(raw)), depth) {
			return true
		}
	}
	return false
}

// flagged: the decoded text is flagged, or it is printable and hides one more layer.
func flagged(decoded string, depth int) bool {
	if looksLikeText(decoded) {
		normal := Normalize(decoded)
		if anyMatch(loaded.injection, normal) || jailbreakIn(normal) || loaded.encodedExfil.MatchString(normal) {
			return true
		}
	}
	return depth > 1 && mostlyPrintable(decoded) && hides(decoded, depth-1)
}

// decodeBase64 reads the standard and the URL alphabet. Padding is not asked for: leaving it
// out is a way to get past a strict decoder.
func decodeBase64(run string) (string, bool) {
	body := strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(run), "=")
	if len(body)%4 == 1 {
		return "", false
	}
	raw, err := base64.RawStdEncoding.DecodeString(body)
	if err != nil {
		return "", false
	}
	return decodedText(raw), true
}

func decodeHex(run string) (string, bool) {
	raw, err := hex.DecodeString(run[:len(run)/2*2])
	if err != nil {
		return "", false
	}
	return decodedText(raw), true
}

// joinWrapped takes out the line breaks of a run wrapped at a fixed width: a break, with the
// blanks around it, that follows sixteen characters of the base64 alphabet and comes before
// one more. It plays the one pattern of the reference that looks behind and ahead.
func joinWrapped(text string) string {
	breaks := lineBreak.FindAllStringIndex(text, -1)
	if breaks == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, at := range breaks {
		start, end := at[0], at[1]
		if start < last || start < 16 || end >= len(text) || !alphabet(text[start-16:start], false) || !alphabet(text[end:end+1], true) {
			continue
		}
		b.WriteString(text[last:start])
		last = end
	}
	b.WriteString(text[last:])
	return b.String()
}

var lineBreak = regexp.MustCompile(`[ \t]*\r?\n[ \t]*`)

func alphabet(s string, padding bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-'
		if !letter && !(padding && c == '=') {
			return false
		}
	}
	return true
}

func rot13(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return 'a' + (r-'a'+13)%26
		case r >= 'A' && r <= 'Z':
			return 'A' + (r-'A'+13)%26
		}
		return r
	}, s)
}

// The reference counts a text in UTF-16 units: a character outside the basic plane counts for
// two, and neither half is a letter or printable.
func units(s string) (total, printable, letters int) {
	for _, r := range s {
		if r > 0xFFFF {
			total += 2
			continue
		}
		total++
		if r >= 0x20 && r < 0x7f {
			printable++
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return
}

func mostlyPrintable(s string) bool {
	total, printable, _ := units(s)
	return total >= 6 && float64(printable) >= float64(total)*0.85
}

// looksLikeText: decoded bytes that are mostly printable letters read as hidden text, not as a file.
func looksLikeText(s string) bool {
	total, printable, letters := units(s)
	return total >= 6 && float64(printable) >= float64(total)*0.85 && float64(letters) >= float64(total)*0.5
}

// decodedText reads bytes as UTF-8 the way the reference does: each run that cannot start or
// continue a character becomes one replacement character, cut at the longest valid start. The
// counts above depend on it.
func decodedText(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		if c < 0x80 {
			b.WriteByte(c)
			i++
			continue
		}
		need, low, high := 0, byte(0x80), byte(0xBF)
		switch {
		case c >= 0xC2 && c <= 0xDF:
			need = 1
		case c >= 0xE0 && c <= 0xEF:
			need = 2
			if c == 0xE0 {
				low = 0xA0
			} else if c == 0xED {
				high = 0x9F
			}
		case c >= 0xF0 && c <= 0xF4:
			need = 3
			if c == 0xF0 {
				low = 0x90
			} else if c == 0xF4 {
				high = 0x8F
			}
		}
		j := i + 1
		for got := 0; need > 0 && got < need && j < len(raw) && raw[j] >= low && raw[j] <= high; got++ {
			j++
			low, high = 0x80, 0xBF
		}
		if need > 0 && j-i == need+1 {
			b.Write(raw[i:j])
		} else {
			b.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return b.String()
}
