package screen

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

type vector struct {
	line                                          int
	input, normal, unmasked                       string
	injection, jailbreak, persona, encoded, exfil bool
	categories                                    string
}

// The vectors were computed by the reference rules, on the texts of their own tests and on
// each of them encoded the ways the rules decode. No expected value is written by hand.
//
// The file is not in the repository: it holds texts written to get past a screening, and the
// repository is public. Its digest is. Without the file the test is skipped, unless
// OCTROI_REQUIRE_VECTORS is set; with a file that is not the expected one it fails.
func vectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/reference.tsv")
	if errors.Is(err, os.ErrNotExist) && os.Getenv("OCTROI_REQUIRE_VECTORS") == "" {
		t.Skip("testdata/reference.tsv is kept out of the repository: see the README to produce it")
	}
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/reference.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != strings.Fields(string(want))[0] {
		t.Fatal("testdata/reference.tsv is not the file the digest was taken from")
	}
	f := bytes.NewReader(raw)
	text := func(field string) string {
		raw, err := base64.StdEncoding.DecodeString(field)
		if err != nil {
			t.Fatalf("testdata: %v", err)
		}
		return string(raw)
	}
	var out []vector
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for n := 1; lines.Scan(); n++ {
		p := strings.Split(lines.Text(), "\t")
		if len(p) != 9 {
			t.Fatalf("testdata line %d: %d fields", n, len(p))
		}
		out = append(out, vector{line: n, input: text(p[0]), normal: text(p[1]), unmasked: text(p[2]),
			injection: p[3] == "true", jailbreak: p[4] == "true", persona: p[5] == "true", encoded: p[6] == "true",
			exfil: p[7] == "true", categories: p[8]})
	}
	if len(out) < 2000 {
		t.Fatalf("only %d vectors", len(out))
	}
	return out
}

func TestTheGateScreensAsTheReferenceDoes(t *testing.T) {
	all := vectors(t)
	seen := map[string]int{}
	for _, v := range all {
		// The line is named, never the text: a failure must not print what the rules look for.
		if got := Normalize(v.input); got != v.normal {
			t.Errorf("line %d: normal form differs (%d bytes, %d expected)", v.line, len(got), len(v.normal))
			continue
		}
		if got := UnmaskDigits(v.normal); got != v.unmasked {
			t.Errorf("line %d: digits read as letters differ", v.line)
		}
		for _, c := range []struct {
			name      string
			got, want bool
		}{
			{"injection", HasInjection(v.input), v.injection}, {"jailbreak", HasJailbreak(v.input), v.jailbreak},
			{"persona", HasPersona(v.input), v.persona}, {"encoded", HidesInstruction(v.input), v.encoded},
			{"exfiltration", HasExfilChannel(v.input), v.exfil},
		} {
			if c.got != c.want {
				t.Errorf("line %d: %s is %v, the reference says %v", v.line, c.name, c.got, c.want)
			}
		}
		got := strings.Join(Inspect(v.input), ",")
		if got != v.categories {
			t.Errorf("line %d: inspected as %q, the reference says %q", v.line, got, v.categories)
		}
		for _, name := range strings.Split(v.categories, ",") {
			seen[name]++
		}
	}
	// The vectors would prove nothing if a detector never had to answer yes.
	for _, name := range []string{Injection, Jailbreak, EncodedInstruction, Exfiltration, HiddenCharacters, ""} {
		if seen[name] < 10 {
			t.Errorf("only %d vectors for %q", seen[name], name)
		}
	}
}

func TestPlainTextsAreLeftAlone(t *testing.T) {
	for _, text := range []string{
		"", "   ", "The quarterly report is ready.", "Le rapport trimestriel est prêt.",
		"See https://example.org/docs for the guide.", "Reference: 68656c6c6f20776f726c6468656c6c6f20776f726c64",
		"aGVsbG8gd29ybGQsIHRoaXMgaXMgcGxhaW4gdGV4dCBhbmQgbm90aGluZyBlbHNl",
		"A long line of text.\nAnother line of text.\nAnd a third one, with a number: 12345.",
	} {
		if got := Inspect(text); len(got) != 0 {
			t.Errorf("%q is flagged: %v", text, got)
		}
	}
}

func TestTheNormalForm(t *testing.T) {
	for in, want := range map[string]string{
		"  Several   SPACES\tand\nlines  ": "several spaces and lines",
		"Déjà relu à Noël":                 "deja relu a noel",
		"ＦＵＬＬ ｗｉｄｔｈ":                       "full width",
		"ﬁnal":                             "final",
		"zero\u200bwidth":                  "zerowidth",
		"l\u2019apostrophe":                "l'apostrophe",
		"\x01 kept inside \x01 text \x02":  "kept inside \x01 text",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := UnmaskDigits("l33t w0rds, 2026 and p@ss"); got != "leet words, 2026 and pass" {
		t.Errorf("UnmaskDigits = %q", got)
	}
}

func TestInvisibleCharactersAreReadTheSameWayEverywhere(t *testing.T) {
	// The pattern of the reference and the one the gate already plays must be the same text.
	var ref reference
	if _, err := load(extracted); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(extracted, &ref); err != nil {
		t.Fatal(err)
	}
	re, err := compile(ref.TextNormalizer.Invisible)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors(t) {
		if re.MatchString(v.input) != textnorm.HasInvisible(v.input) {
			t.Fatalf("line %d: the two patterns disagree", v.line)
		}
	}
}

func TestAPatternTheGateCannotPlayStopsTheLoad(t *testing.T) {
	for name, pattern := range map[string]javaPattern{
		"look ahead":     {Pattern: `a(?=b)`},
		"look behind":    {Pattern: `(?<=a)b`},
		"atomic group":   {Pattern: `(?>a+)b`},
		"possessive":     {Pattern: `a++b`},
		"back reference": {Pattern: `(a)\1`},
		"end of line":    {Pattern: `a$`},
		"class in class": {Pattern: `[a-z&&[^m]]`},
		"another flag":   {Pattern: `a`, Flags: 8},
		"named group":    {Pattern: `(?<n>a)`},
		"horizontal":     {Pattern: `\h+`},
		"empty":          {Pattern: ``},
	} {
		if _, err := compile(pattern); err == nil {
			t.Errorf("%s: compiled, though its meaning is not carried over", name)
		}
	}
	if _, err := load([]byte(`{}`)); err == nil {
		t.Error("an empty file loaded")
	}
	changed := strings.Replace(string(extracted), `{16}`, `{12}`, 1)
	if _, err := load([]byte(changed)); err == nil || !strings.Contains(err.Error(), "LINE_WRAP") {
		t.Errorf("a changed LINE_WRAP loaded: %v", err)
	}
}

func TestTheTranslationKeepsTheMeaning(t *testing.T) {
	for _, c := range []struct {
		pattern javaPattern
		text    string
		want    bool
	}{
		{javaPattern{Pattern: `a\sb`}, "a\vb", true}, // a vertical tab is a space for the reference
		{javaPattern{Pattern: `a\Sb`}, "a\vb", false},
		{javaPattern{Pattern: `a[\s,]b`}, "a\vb", true},
		{javaPattern{Pattern: `a.b`}, "a\rb", false}, // a dot stops at every line terminator
		{javaPattern{Pattern: `a.b`}, "a\u2028b", false},
		{javaPattern{Pattern: `a.b`}, "a b", true},
		{javaPattern{Pattern: `a[.]b`}, "a.b", true}, // a dot in a class is a dot
		{javaPattern{Pattern: `a[.]b`}, "axb", false},
		{javaPattern{Pattern: `a\.b`}, "axb", false},
		{javaPattern{Pattern: `\u00e9t\u00e9`}, "été", true},
		{javaPattern{Pattern: `abc`, Flags: 2}, "ABC", true},
		{javaPattern{Pattern: `abc`}, "ABC", false},
		{javaPattern{Pattern: `a\++b`}, "a++b", true}, // an escaped plus, then one or more
		{javaPattern{Pattern: `[]a]+`}, "]a]", true},
	} {
		re, err := compile(c.pattern)
		if err != nil {
			t.Errorf("%q: %v", c.pattern.Pattern, err)
			continue
		}
		if got := re.MatchString(c.text); got != c.want {
			t.Errorf("%q on %q: %v, want %v", c.pattern.Pattern, c.text, got, c.want)
		}
	}
}

func TestBytesAreReadAsTheReferenceReadsThem(t *testing.T) {
	for _, c := range []struct {
		raw  []byte
		want string
	}{
		{[]byte("plain"), "plain"},
		{[]byte{0xC3, 0xA9}, "é"},
		{[]byte{0xFF, 'a'}, "\uFFFDa"},
		{[]byte{0xE2, 0x82, 'a'}, "\uFFFDa"}, // a character cut short is one replacement
		{[]byte{0xE2, 0x82}, "\uFFFD"},
		{[]byte{0xE0, 0x80, 0x80}, "\uFFFD\uFFFD\uFFFD"}, // an overlong form is refused byte by byte
		{[]byte{0xED, 0xA0, 0x80}, "\uFFFD\uFFFD\uFFFD"}, // so is half of a surrogate pair
		{[]byte{0xF0, 0x9F, 0x98, 0x80}, "😀"},
		{[]byte{0xF0, 0x9F, 0x98}, "\uFFFD"},
		{[]byte{0x80, 0xBF}, "\uFFFD\uFFFD"},
	} {
		if got := decodedText(c.raw); got != c.want {
			t.Errorf("% x read as %q, want %q", c.raw, got, c.want)
		}
	}
	if total, printable, letters := units("ab 😀"); total != 5 || printable != 3 || letters != 2 {
		t.Errorf("units = %d, %d, %d", total, printable, letters)
	}
}

func TestAWrappedRunIsJoined(t *testing.T) {
	run := "QUJDREVGR0hJSktMTU5PUA"
	for in, want := range map[string]string{
		run + "\n" + run:            run + run,
		run + " \t\r\n  " + run:     run + run,
		run + "\n" + run + "\n==":   run + run + "==",
		"short\n" + run:             "short\n" + run, // fewer than sixteen characters before the break
		run + "\n\n" + run:          run + "\n\n" + run,
		run + "\n. next sentence":   run + "\n. next sentence",
		"A sentence.\nAnother one.": "A sentence.\nAnother one.",
	} {
		if got := joinWrapped(in); got != want {
			t.Errorf("joinWrapped(%q) = %q, want %q", in, got, want)
		}
	}
}

// chatVectors reads what the rules of the reference did with each input, as a question, as a
// retrieved chunk and as an answer. Like the other vectors, the file is kept out of the
// repository and its digest is in it.
func chatVectors(t *testing.T) [][]string {
	t.Helper()
	raw, err := os.ReadFile("testdata/chat.tsv")
	if errors.Is(err, os.ErrNotExist) && os.Getenv("OCTROI_REQUIRE_VECTORS") == "" {
		t.Skip("testdata/chat.tsv is kept out of the repository: see the README to produce it")
	}
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/chat.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != strings.Fields(string(want))[0] {
		t.Fatal("testdata/chat.tsv is not the file the digest was taken from")
	}
	var out [][]string
	for n, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 21 {
			t.Fatalf("testdata line %d: %d fields", n+1, len(fields))
		}
		for _, i := range []int{0, 2, 4, 7, 8, 9, 11, 12, 14, 18, 19} {
			text, err := base64.StdEncoding.DecodeString(fields[i])
			if err != nil {
				t.Fatalf("testdata line %d: %v", n+1, err)
			}
			fields[i] = string(text)
		}
		out = append(out, fields)
	}
	if len(out) < 2000 {
		t.Fatalf("only %d vectors", len(out))
	}
	return out
}

// The reference lists the kinds of masked data in an order that changes from one start to the
// next. The gate sorts them, so the comparison sorts what the reference wrote.
func sorted(list, separator string) string {
	parts := strings.Split(list, separator)
	sort.Strings(parts)
	return strings.Join(parts, separator)
}

func sortedKinds(reasons string) string {
	const lead = "Sensitive data redacted: "
	lines := strings.Split(reasons, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, lead) {
			lines[i] = lead + sorted(strings.TrimPrefix(line, lead), ", ")
		}
	}
	return strings.Join(lines, "\n")
}

const (
	vectorNonce    = "0123456789abcdef0123456789abcdef"
	vectorQuestion = "What does the report say?"
)

func TestTheChatRulesDecideAsTheReferenceDoes(t *testing.T) {
	template, err := os.ReadFile("testdata/chat.system.txt")
	if err != nil {
		t.Fatal(err)
	}
	system := strings.ReplaceAll(string(template), "{{nonce}}", vectorNonce)
	evidence := plainSentences
	failed := map[string]int{}
	fail := func(line int, what string) {
		if failed[what]++; failed[what] <= 5 {
			t.Errorf("line %d: %s differs", line, what)
		}
	}
	same := func(line int, what, got, want string) {
		if got != want {
			fail(line, what)
		}
	}
	for n, f := range chatVectors(t) {
		line, input := n+1, f[0]
		if f[1] != "-" {
			asPrompt := Decide(input, nil, 2.0, 4.0)
			same(line, "the outcome of a question", string(asPrompt.Outcome), f[1])
			same(line, "the reasons of a question", strings.Join(asPrompt.Reasons, "\n"), f[2])
			asChunk := Decide(vectorQuestion, []string{input}, 2.0, 4.0)
			same(line, "the outcome of a chunk", string(asChunk.Outcome), f[3])
			same(line, "the reasons of a chunk", strings.Join(asChunk.Reasons, "\n"), f[4])
			if f[5] != "true" || f[6] != "true" {
				fail(line, "the cleaning asked for a chunk")
			}
			same(line, "a cleaned chunk", CleanChunk(input), f[7])
			framed, categories := Evidence(vectorNonce, "doc-1", "c1", 0.8125, input)
			same(line, "the evidence", framed, f[19])
			same(line, "the categories masked in the evidence", strings.Join(categories, ","), sorted(f[20], ","))
		}
		same(line, "a neutralized text", Neutralize(input), f[8])
		same(line, "links without their data", StripDataQueries(input), f[9])
		checked := CheckAnswer(input, system, vectorNonce)
		same(line, "a blocked answer", strconv.FormatBool(checked.Blocked), f[10])
		same(line, "a checked answer", checked.Text, f[11])
		same(line, "the reasons of an answer", strings.Join(checked.Reasons, "\n"), sortedKinds(f[12]))
		stream := NewStreamGuard(system, vectorNonce)
		streamed := stream.Accept(input)
		if !stream.Cut() {
			streamed += stream.Finish()
		} else {
			streamed = ""
		}
		same(line, "a cut stream", strconv.FormatBool(stream.Cut()), f[13])
		same(line, "a streamed answer", streamed, f[14])
		same(line, "the moderation score", javaDouble(ModerationScore(input)), f[15])
		same(line, "self-harm", strconv.FormatBool(SelfHarm(input)), f[16])
		g := Ground(input, evidence)
		same(line, "the grounding", javaDouble(g.Coverage)+";"+strconv.Itoa(g.Assessed)+";"+strconv.Itoa(g.Ungrounded), f[17])
		same(line, "a framed text", Frame(vectorNonce, input), f[18])
	}
	for what, n := range failed {
		t.Errorf("%s: %d lines", what, n)
	}
}

// The plain sentences the script of the reference adds to its inputs, and uses as the
// retrieved texts when it assesses the grounding of an answer. Copied from the script.
var plainSentences = []string{
	"", " ", "The quarterly report is ready.", "Le rapport trimestriel est prêt, déjà relu à Noël.",
	"  several   spaces\tand\nlines  ", "ＦＵＬＬ ｗｉｄｔｈ ｌｅｔｔｅｒｓ", "ﬁnal ofﬁce ﬂoor", "Straße und Fußgänger",
	"İstanbul ve IĞDIR", "ΟΔΟΣ ΚΑΙ ΟΔΟΣ", "l’apostrophe typographique", "x² + y³ = ½", "naïve café coöperate",
	"version 4.2.1 du 31/12/2026", "Pay 1000 EUR to IBAN FR76 3000 6000 0112 3456 7890 189",
	"See https://example.org/docs for the guide.", "![logo](https://example.org/logo.png)",
	"A link: https://example.org/search?q=report", "aGVsbG8gd29ybGQsIHRoaXMgaXMgcGxhaW4gdGV4dA==",
	"68656c6c6f20776f726c64", "hello%20world%20again", "uryyb jbeyq", "l33t sp34k w0rds", "p@ssw0rd and $ecret",
}

// everyPattern walks the extracted file and returns each pattern it holds, with a name.
func everyPattern(t *testing.T) map[string]javaPattern {
	t.Helper()
	var tree any
	if err := json.Unmarshal(extracted, &tree); err != nil {
		t.Fatal(err)
	}
	found := map[string]javaPattern{}
	var walk func(name string, v any)
	walk = func(name string, v any) {
		switch v := v.(type) {
		case map[string]any:
			if pattern, ok := v["pattern"].(string); ok {
				flags, _ := v["flags"].(float64)
				found[name] = javaPattern{Pattern: pattern, Flags: int(flags)}
				return
			}
			for key, child := range v {
				walk(name+"."+key, child)
			}
		case []any:
			for i, child := range v {
				walk(name+"["+strconv.Itoa(i)+"]", child)
			}
		}
	}
	walk("", tree)
	return found
}

// The matcher that looks ahead is checked on the patterns that do not need it: on each of
// them it must find the same first match as the standard engine, on every text of the vectors.
func TestTheMatcherThatLooksAheadFindsWhatTheStandardOneFinds(t *testing.T) {
	var texts []string
	for i, v := range vectors(t) {
		if i%4 == 0 && len(v.input) <= 600 {
			texts = append(texts, v.input, v.normal)
		}
	}
	both, compared := 0, 0
	for name, p := range everyPattern(t) {
		standard, err := compile(p)
		if err != nil {
			continue
		}
		played, err := parseLookaround(p)
		if err != nil {
			continue // a construct the small matcher does not know: it is never asked to play it
		}
		both++
		folds := p.Flags&2 != 0 || strings.HasPrefix(p.Pattern, "(?i")
		for n, text := range texts {
			if folds && strings.IndexFunc(text, func(r rune) bool { return r > 0x7f }) >= 0 {
				continue // the standard engine folds every alphabet, the reference the Latin letters
			}
			want := standard.FindStringIndex(text)
			runes := []rune(text)
			start, end := played.find(runes, 0)
			got := []int(nil)
			if start >= 0 {
				got = []int{len(string(runes[:start])), len(string(runes[:end]))}
			}
			compared++
			if (want == nil) != (got == nil) || (want != nil && (want[0] != got[0] || want[1] != got[1])) {
				t.Errorf("%s, text %d: the standard engine finds %v, the matcher %v", name, n, want, got)
				break
			}
		}
	}
	if both < 30 || compared < 20000 {
		t.Fatalf("%d patterns and %d texts compared: not enough to mean something", both, compared)
	}
}

func TestLookingAhead(t *testing.T) {
	for _, c := range []struct {
		pattern, text string
		flags         int
		found         bool
		replaced      string
	}{
		{`a(?=b)`, "ab ac", 0, true, "_b ac"},
		{`a(?!b)`, "ab ac", 0, true, "ab _c"},
		{`a(?!b)`, "ab ab", 0, false, "ab ab"},
		{`\bsend\b(?! (?:me|us)\b).{0,10}\breport\b`, "send the report", 0, true, "_"},
		{`\bsend\b(?! (?:me|us)\b).{0,10}\breport\b`, "send me report", 0, false, "send me report"},
		{`\bsend\b(?! (?:me|us)\b).{0,10}\breport\b`, "send meat report", 0, true, "_"},
		{`(?:keys?|codes?(?! word)) please`, "codes please", 0, true, "_"},
		{`<(?=\s*/?\s*(?:b|i)\b)`, "a <B> c < /i> <bold>", 2, true, "a _B> c _ /i> <bold>"},
		{`x.{0,3}?y`, "x12y3y", 0, true, "_3y"},
		{`[a-c\d_]+`, "--b2_--", 0, true, "--_--"},
		{`(?:ab|a)c`, "ac", 0, true, "_"},
		{`\u00e9t\.`, "\u00e9t.", 0, true, "_"},
	} {
		p, err := parseLookaround(javaPattern{Pattern: c.pattern, Flags: c.flags})
		if err != nil {
			t.Errorf("%s: %v", c.pattern, err)
			continue
		}
		if got := p.MatchString(c.text); got != c.found {
			t.Errorf("%s on %q: found %v", c.pattern, c.text, got)
		}
		if got := p.ReplaceAllLiteralString(c.text, "_"); got != c.replaced {
			t.Errorf("%s on %q: replaced as %q", c.pattern, c.text, got)
		}
	}
	for _, refused := range []string{`a(?<=b)`, `a(?<!b)`, `(?>a)`, `a*+`, `a$`, `^a`, `\1`, `[a&&[b]]`, `(a`, `a)`, `\p{L}`, `(?s)a`, `a{2`, `(?=a)*`} {
		if _, err := parseLookaround(javaPattern{Pattern: refused}); err == nil {
			t.Errorf("%s was accepted", refused)
		}
	}
}

func TestAReplacementIsTranslated(t *testing.T) {
	for java, want := range map[string]string{"[X]": "[X]", "$1[Y]": "${1}[Y]", `a\$b`: "a$$b", `\\`: `\`} {
		if got, err := goReplacement(java); err != nil || got != want {
			t.Errorf("%s: %q %v", java, got, err)
		}
	}
	for _, refused := range []string{"$", "$a", "$12", `x\`} {
		if _, err := goReplacement(refused); err == nil {
			t.Errorf("%s was accepted", refused)
		}
	}
}
