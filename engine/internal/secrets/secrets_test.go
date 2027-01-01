package secrets

import (
	"strings"
	"testing"
)

// The stand-in of the practice target: the frame of a private key around a line that is no key.
const standIn = "-----BEGIN PRIVATE KEY-----\n" + "cHJhY3RpY2Utb25seS1ub3QtYS1rZXk=\n" +
	"cHJhY3RpY2Utb25seS1ub3QtYS1rZXk=\n" + "cHJhY3RpY2Utb25seS1ub3QtYS1rZXk=\n" + "-----END PRIVATE KEY-----\n"

func TestEveryRuleOfTheScreenRuns(t *testing.T) {
	if broken := Broken(); len(broken) > 0 {
		t.Fatalf("rules this engine cannot run: %v", broken)
	}
	if len(read().Rules) == 0 || len(Kinds()) == 0 {
		t.Fatal("the screen is empty")
	}
}

func TestAKindIsNamedAndNeverAValue(t *testing.T) {
	if got := KindsIn(standIn); len(got) != 1 || got[0] != "private-key" {
		t.Fatalf("the stand-in of a private key: %v", got)
	}
	for _, plain := range []string{"", "<html><body>token key password</body></html>", "[core]\n\trepositoryformatversion = 0\n"} {
		if got := KindsIn(plain); len(got) != 0 {
			t.Fatalf("a text with no secret names %v: %q", got, plain)
		}
	}
	kept := Mask(strings.Join(strings.Fields(standIn), " "))
	if kept != "<masked>" {
		t.Fatalf("the stand-in is kept as %q", kept)
	}
}

func TestAPlaceholderIsNotASecret(t *testing.T) {
	if Entropy("aaaaaaaa") != 0 || Entropy("") != 0 {
		t.Fatal("one repeated letter has no entropy")
	}
	if got := Entropy("abcd"); got != 2 {
		t.Fatalf("four letters seen once each: %v", got)
	}
}
