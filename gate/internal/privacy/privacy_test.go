package privacy

import (
	"bufio"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

type vector struct {
	in, out, categories, level string
	invisible                  bool
	visible                    string
}

// The file holds, for each input, what the first version of this engine answers: the masked
// text, the kinds found, the level, and the text without its invisible characters. It was
// computed by running that version, not written by hand. Fields are in base64: the inputs look
// like keys and tokens, and all of them are made up.
func vectors(t *testing.T) []vector {
	t.Helper()
	f, err := os.Open("testdata/reference.tsv")
	if err != nil {
		t.Fatalf("vectors: %v", err)
	}
	defer f.Close()
	decode := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("vectors: %v", err)
		}
		return string(b)
	}
	var all []vector
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	for lines.Scan() {
		p := strings.Split(lines.Text(), "\t")
		if len(p) != 6 {
			t.Fatalf("vectors: %d fields in %q", len(p), lines.Text())
		}
		all = append(all, vector{in: decode(p[0]), out: decode(p[1]), categories: p[2], level: p[3],
			invisible: p[4] == "true", visible: decode(p[5])})
	}
	if len(all) < 300 {
		t.Fatalf("only %d vectors", len(all))
	}
	return all
}

func TestSameAnswersAsTheFirstVersion(t *testing.T) {
	wrong, apart := 0, 0
	for _, v := range vectors(t) {
		// One difference is wanted, and tested on its own below.
		if strings.ContainsAny(v.in, "\u017f\u212a") {
			apart++
			continue
		}
		got := Redact(v.in, Labels)
		level, _ := Classify(v.in)
		if got.Text != v.out || strings.Join(got.Categories, ",") != v.categories || level.String() != v.level {
			wrong++
			t.Errorf("input    %q\n got     %q %v %s\n want    %q [%s] %s", v.in, got.Text, got.Categories, level, v.out, v.categories, v.level)
		}
		if textnorm.HasInvisible(v.in) != v.invisible || textnorm.RemoveInvisible(v.in) != v.visible {
			wrong++
			t.Errorf("invisible characters of %q: got %v %q, want %v %q", v.in, textnorm.HasInvisible(v.in),
				textnorm.RemoveInvisible(v.in), v.invisible, v.visible)
		}
	}
	if wrong > 0 {
		t.Fatalf("%d answers differ", wrong)
	}
	if apart > 10 {
		t.Fatalf("%d vectors set apart: the comparison is losing its meaning", apart)
	}
}

// The one wanted difference with the first version. A key word written with a letter that only
// looks like the ASCII one (the long s, the Kelvin sign) is read as that key word here. The first
// version let it through, and with it the secret that follows.
func TestLookAlikeLettersAreRead(t *testing.T) {
	for in, want := range map[string]string{
		"pa\u017f\u017fword=tiger":       "[SECRET]",
		"to\u212aen: abc":                "[SECRET]",
		"pa\u017f\u017fport no AB123456": "pa\u017f\u017fport no [PASSPORT]",
	} {
		if got := Text(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestLevels(t *testing.T) {
	if l, ok := ParseLevel(" confidential "); !ok || l != Confidential || !l.NeedsReaders() {
		t.Fatalf("parse: %v %v", l, ok)
	}
	if _, ok := ParseLevel("SECRET"); ok {
		t.Fatal("an unknown level was accepted")
	}
	if Raise(Internal, Restricted) != Restricted || Raise(Restricted, Public) != Restricted {
		t.Fatal("a declared level was lowered, or a detected one ignored")
	}
	if Public.NeedsReaders() || Internal.NeedsReaders() {
		t.Fatal("an open level asks for readers")
	}
}

// The caller chooses what replaces personal data. A secret is masked one way whatever it chooses.
func TestReplacer(t *testing.T) {
	got := Redact("write to jane@example.org, password=tiger", func(category, matched string) string {
		return "<" + category + ":" + matched + ">"
	})
	if got.Text != "write to <email:jane@example.org>, [SECRET]" {
		t.Fatalf("got %q", got.Text)
	}
}

// The time grows with the size of the text and nothing else: a text made to slow a pattern down
// costs what an ordinary one costs.
func TestTimeIsLinear(t *testing.T) {
	shapes := map[string]string{
		"digits and spaces":      "1 2 3 4 5 6 7 8 9 0 ",
		"almost a phone":         "+33 1 23 45 67 89x ",
		"almost a passport":      "passport passport ",
		"almost a key and value": "password password_ ",
		"almost an iban":         "fr76 abcd efgh ijkl ",
		"almost a number":        "123-45-0000-",
	}
	for name, shape := range shapes {
		text := strings.Repeat(shape, 200_000/len(shape))
		start := time.Now()
		Redact(text, Labels)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: %v for %d bytes", name, took, len(text))
		}
	}
}
