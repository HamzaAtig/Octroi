// Package privacy is the one engine that masks secrets and personal data. It runs on request
// attributes and on stored documents, so every path masks the same formats.
//
// Secrets are masked one way: PEM private key (closed or cut short), JWT, AWS access key, vendor
// API keys, credentials in a URL, an Authorization header, key=value and JSON credentials, bearer
// tokens. A passport number is masked next to its keyword.
//
// Personal data goes through a replacer: email, IBAN, card number, phone, national id (French
// NIR, US SSN). The default one writes a fixed label.
//
// Numbers are checked before they are masked: Luhn for a card, the key for a NIR, mod 97 for an
// IBAN typed in lower case. An ordinary figure passes through untouched.
//
// Known limit: names and postal addresses in free text are not detected. That needs entity
// recognition, not patterns.
//
// The patterns run on the standard regexp package: the time is linear in the size of the text,
// whatever the text. That package has no look-around, so the three patterns that need one
// (passport, phone, SSN) are matched without it and checked by hand, in scan.
package privacy

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Redaction is a text once masked, and the kinds of data that were found in it, sorted.
type Redaction struct {
	Text       string
	Categories []string
}

// Replacer chooses what replaces one piece of personal data. The category is email, iban, card,
// phone or national-id.
type Replacer func(category, matched string) string

// Labels is the default replacer: a fixed label by category.
func Labels(category, _ string) string {
	switch category {
	case "email":
		return "[EMAIL]"
	case "iban":
		return "[IBAN]"
	case "card":
		return "[CARD_PAN]"
	case "phone":
		return "[PHONE]"
	}
	return "[NATIONAL_ID]"
}

// SecretCategories are secrets, not personal data. A document that holds one is RESTRICTED.
var SecretCategories = map[string]bool{
	"private-key": true, "jwt": true, "aws-key": true, "api-key": true, "url-credential": true,
	"auth-header": true, "credential": true, "bearer-token": true,
}

// sp is the white space of the patterns, written out so that it does not depend on the engine.
const (
	sp    = `[\t\n\x0B\f\r ]`
	notSp = `[^\t\n\x0B\f\r ]`
)

var (
	pem = regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z ]+ )?PRIVATE KEY-----|\z)`)
	jwt = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	aws = regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}\b`)
	// OpenAI, Anthropic, Stripe, GitHub, GitLab, Slack, Google, Hugging Face.
	vendorKey = regexp.MustCompile(`\b(?:` +
		`sk-[A-Za-z0-9_-]{20,}` +
		`|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}` +
		`|gh[pousr]_[A-Za-z0-9]{30,}` +
		`|github_pat_[A-Za-z0-9_]{22,}` +
		`|glpat-[A-Za-z0-9_-]{20,}` +
		`|xox[abeprs]-[A-Za-z0-9-]{10,}` +
		`|AIza[0-9A-Za-z_-]{35}` +
		`|hf_[A-Za-z0-9]{30,})`)
	urlCredentials = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]{1,15})://[^\t\n\x0B\f\r /:@]+:[^\t\n\x0B\f\r /@]+@`)
	authHeader     = regexp.MustCompile(`(?i)\b(authorization` + sp + `*[:=]` + sp + `*(?:basic|digest|negotiate|ntlm))` + sp + `+` + notSp + `+`)
	// The key may carry a prefix or a suffix (db_password, AWS_SECRET_ACCESS_KEY) and may be
	// quoted, as in JSON, or set in bold, as in Markdown. The value may be quoted too.
	keyValue = regexp.MustCompile(`(?i)["']?\b(?:[\w.-]*[_.-])?` +
		`(?:api[_-]?key|secret|password|passwd|pwd|mot de passe|access[_-]?token|private[_-]?key|token)` +
		"(?:[_-]\\w+)*[\"'*`]*" + sp + `*[:=]` + sp + "*[*`]*" + sp + `*(?:"[^"\n]*"|'[^'\n]*'|` + notSp + `+)`)
	bearer = regexp.MustCompile(`(?i)\bbearer` + sp + `+[A-Za-z0-9._~+/-]{16,}=*`)
	// The number must hold a digit: checked in code.
	passport = regexp.MustCompile(`(?i)\b(pass(?:e)?port(?:` + sp + `+(?:no\.?|number|n°|num[eé]ro))?)` + sp + `*[:#]?` + sp + `*([A-Z0-9]{6,9})\b`)

	email     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	iban      = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b`)
	ibanLoose = regexp.MustCompile(`(?i)\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b`)
	card      = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	// Not after a word character or a dot, not before a word character: checked in code.
	phoneBody = `(?:(?:\+|00)\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,6}` +
		`|0\d(?:[ .-]?\d{2}){4}` +
		`|\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4})`
	phone      = regexp.MustCompile(phoneBody)
	phoneWhole = regexp.MustCompile(`^` + phoneBody + `$`)
	nir        = regexp.MustCompile(`\b[12][ ]?\d{2}[ ]?(?:0[1-9]|1[0-2]|[2-9]\d)[ ]?(?:\d{2}|2[ABab])[ ]?\d{3}[ ]?\d{3}[ ]?\d{2}\b`)
	// Not 000, 666 or 9xx first, not 00 in the middle, not 0000 last: checked in code.
	ssn = regexp.MustCompile(`\b(\d{3})-(\d{2})-(\d{4})\b`)
)

// Text masks a text with the default labels.
func Text(text string) string {
	return Redact(text, Labels).Text
}

// Redact masks a text. The caller chooses what replaces each piece of personal data; secrets are
// always masked one way.
func Redact(text string, pii Replacer) Redaction {
	if text == "" {
		return Redaction{Text: text}
	}
	hit := map[string]bool{}
	fixed := func(in string, re *regexp.Regexp, replacement, category string) string {
		if !re.MatchString(in) {
			return in
		}
		hit[category] = true
		return re.ReplaceAllString(in, replacement)
	}
	checked := func(in string, re *regexp.Regexp, category string, accept func(string) bool) string {
		return re.ReplaceAllStringFunc(in, func(matched string) string {
			if accept != nil && !accept(matched) {
				return matched
			}
			hit[category] = true
			return pii(category, matched)
		})
	}

	// Secrets first: a PEM block or a key=value may hold characters the other rules would nibble.
	out := fixed(text, pem, "[PRIVATE_KEY]", "private-key")
	out = fixed(out, jwt, "[JWT]", "jwt")
	out = fixed(out, aws, "[AWS_KEY]", "aws-key")
	out = fixed(out, vendorKey, "[API_KEY]", "api-key")
	out = fixed(out, urlCredentials, "${1}://[REDACTED]@", "url-credential")
	out = fixed(out, authHeader, "${1} [REDACTED]", "auth-header")
	out = fixed(out, keyValue, "[SECRET]", "credential")
	out = fixed(out, bearer, "bearer [REDACTED]", "bearer-token")
	out = scan(out, passport, true, func(s string, m []int) (int, string, bool) {
		if !strings.ContainsAny(s[m[4]:m[5]], "0123456789") {
			return 0, "", false
		}
		hit["passport"] = true
		return m[1], s[m[2]:m[3]] + " [PASSPORT]", true
	})

	// Personal data: longest and strictest formats first, so a card is not half masked as a phone.
	out = checked(out, email, "email", nil)
	out = checked(out, iban, "iban", nil)
	// An IBAN typed in lower or mixed case. The shape alone would match ordinary words, so it is
	// masked only when the mod 97 check passes. The match may have swallowed the words that
	// follow: trailing groups are dropped until the check passes or nothing plausible is left.
	out = ibanLoose.ReplaceAllStringFunc(out, func(matched string) string {
		valid := longestValidIBAN(matched)
		if valid == "" {
			return matched
		}
		hit["iban"] = true
		return pii("iban", valid) + matched[len(valid):]
	})
	out = checked(out, nir, "national-id", nirValid)
	out = scan(out, ssn, true, func(s string, m []int) (int, string, bool) {
		area, group, serial := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]]
		if area == "000" || area == "666" || area[0] == '9' || group == "00" || serial == "0000" {
			return 0, "", false
		}
		hit["national-id"] = true
		return m[1], pii("national-id", s[m[0]:m[1]]), true
	})
	out = checked(out, card, "card", luhnValid)
	out = scan(out, phone, false, func(s string, m []int) (int, string, bool) {
		start, end := m[0], m[1]
		if start > 0 && (isWord(s[start-1]) || s[start-1] == '.') {
			return 0, "", false
		}
		// A shorter number is taken when the longest one runs into a word.
		for ; end > start; end-- {
			if (end == len(s) || !isWord(s[end])) && (end == m[1] || phoneWhole.MatchString(s[start:end])) {
				hit["phone"] = true
				return end, pii("phone", s[start:end]), true
			}
		}
		return 0, "", false
	})

	categories := make([]string, 0, len(hit))
	for category := range hit {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	return Redaction{Text: out, Categories: categories}
}

// scan replaces the matches of re that accept keeps. accept gets the text and the positions of
// the match and its groups; it returns where the match ends and what replaces it. A match it
// refuses is left as it is, and the search goes on one character further, as an engine with
// look-around would do. wordStart says the pattern starts at a word boundary: the boundary is
// checked again here, since a search that starts in the middle of the text sees its start as one.
func scan(s string, re *regexp.Regexp, wordStart bool, accept func(s string, m []int) (end int, replacement string, ok bool)) string {
	var out strings.Builder
	pos, copied := 0, 0
	for pos < len(s) {
		m := re.FindStringSubmatchIndex(s[pos:])
		if m == nil {
			break
		}
		for i := range m {
			if m[i] >= 0 {
				m[i] += pos
			}
		}
		start := m[0]
		kept := !(wordStart && start == pos && pos > 0 && isWord(s[pos-1]) == isWord(s[pos]))
		var end int
		var replacement string
		if kept {
			end, replacement, kept = accept(s, m)
		}
		if !kept || end <= start {
			_, size := utf8.DecodeRuneInString(s[start:])
			pos = start + size
			continue
		}
		out.WriteString(s[copied:start])
		out.WriteString(replacement)
		copied, pos = end, end
	}
	out.WriteString(s[copied:])
	return out.String()
}

func isWord(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func longestValidIBAN(candidate string) string {
	for current := candidate; ; {
		if ibanValid(current) {
			return current
		}
		cut := strings.LastIndexByte(current, ' ')
		if cut < 0 {
			return ""
		}
		current = current[:cut]
	}
}

// ibanValid moves the first four characters to the end, reads letters as numbers (A is 10) and
// checks that the whole is 1 modulo 97.
func ibanValid(candidate string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(candidate, " ", ""))
	if len(compact) < 15 || len(compact) > 34 {
		return false
	}
	rest := 0
	for _, c := range []byte(compact[4:] + compact[:4]) {
		switch {
		case c >= '0' && c <= '9':
			rest = (rest*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rest = (rest*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rest == 1
}

// nirValid checks a French NIR: the last two digits are 97 minus the first thirteen modulo 97.
// Corsica is written 2A or 2B.
func nirValid(candidate string) bool {
	compact := strings.ToUpper(strings.ReplaceAll(candidate, " ", ""))
	if len(compact) != 15 {
		return false
	}
	body := strings.ReplaceAll(strings.ReplaceAll(compact[:13], "2A", "19"), "2B", "18")
	key := compact[13:]
	rest, got := 0, 0
	for _, c := range []byte(body) {
		if c < '0' || c > '9' {
			return false
		}
		rest = (rest*10 + int(c-'0')) % 97
	}
	for _, c := range []byte(key) {
		if c < '0' || c > '9' {
			return false
		}
		got = got*10 + int(c-'0')
	}
	return 97-rest == got
}

func luhnValid(candidate string) bool {
	sum, count, double := 0, 0, false
	for i := len(candidate) - 1; i >= 0; i-- {
		c := candidate[i]
		if c < '0' || c > '9' {
			continue
		}
		d := int(c - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
		count++
	}
	return count >= 13 && count <= 19 && sum%10 == 0
}
