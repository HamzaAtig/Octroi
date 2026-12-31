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
