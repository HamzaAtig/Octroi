package observed

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

func identity(text string) string { return text }

// The constants of codes.go are the closed lists, no more and no less: a code added to the file
// without its constant, or a constant left behind, fails here.
func TestTheConstantsAreTheClosedLists(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "codes.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		if spec, ok := node.(*ast.ValueSpec); ok && spec.Type != nil && len(spec.Values) == 1 {
			value, _ := strconv.Unquote(spec.Values[0].(*ast.BasicLit).Value)
			kind := spec.Type.(*ast.Ident).Name
			found[kind] = append(found[kind], value)
		}
		return true
	})
	for kind, list := range map[string]map[string]Text{"Code": All().Observations, "Name": All().Values, "Label": All().Labels} {
		want := slices.Sorted(maps.Keys(list))
		slices.Sort(found[kind])
		if !slices.Equal(want, found[kind]) {
			t.Errorf("%s: codes.go is not observed.json. Run python3 internal/observed/gen.py", kind)
		}
	}
}

func TestEveryEntryIsShortAndInBothLanguages(t *testing.T) {
	holes := regexp.MustCompile(`\{\w*\}`)
	for part, list := range map[string]map[string]Text{"observations": All().Observations, "values": All().Values, "labels": All().Labels} {
		for code, text := range list {
			if text.En == "" || text.Fr == "" || len(text.En) >= 60 {
				t.Errorf("%s.%s: a short text in en and fr", part, code)
			}
			en, fr := holes.FindAllString(text.En, -1), holes.FindAllString(text.Fr, -1)
			slices.Sort(en)
			slices.Sort(fr)
			if !slices.Equal(en, fr) {
				t.Errorf("%s.%s: the two languages do not name the same values", part, code)
			}
		}
	}
}

// One observation with a list, a count and a label: the line and the record the first engine writes.
func TestAnObservationIsOneLineAndARecord(t *testing.T) {
	guess := L(LabelSignedWithGuess, V("alg", "HS256"), V("secret", "changeit"))
	seen := Saw(ForgedTokensAccepted, V(NameSent, 51), V(NameAccepted, Counted{{guess, 200}}))
	if got, want := seen.String(), "Forged tokens accepted (sent: 51; accepted: HS256 signed with 'changeit' = 200)"; got != want {
		t.Errorf("line: %q", got)
	}
	record, _ := json.Marshal(seen.Record(identity))
	want := `{"code":"FORGED_TOKENS_ACCEPTED","values":{"sent":51,"accepted":{"map":[[{"label":"SIGNED_WITH_GUESS","with":{"alg":"HS256","secret":"changeit"}},200]]}}}`
	if string(record) != want {
		t.Errorf("record: %s", record)
	}
}

func TestWhatIsEmptyIsSaidAndWhatIsLongIsCut(t *testing.T) {
	for value, want := range map[string]any{"none": nil} {
		if got := Plain(want); got != value {
			t.Errorf("Plain(%v) = %q", want, got)
		}
	}
	if Plain([]string{}) != "none" || Plain(Counted{}) != "none" || Plain([]any{1, "a"}) != "1, a" {
		t.Error("a list on one line")
	}
	if Saw(NoProductNamed).String() != "No product named" || (Seen{}).String() != "" || (Seen{}).Said() {
		t.Error("an observation with no value, and no observation at all")
	}
	many := make([]string, 60)
	if kept := Kept(many, identity).([]any); len(kept) != 40 {
		t.Errorf("a list keeps 40 entries, not %d", len(kept))
	}
	long := Kept(string(make([]rune, 400)), identity).(string)
	if len([]rune(long)) != 300 {
		t.Errorf("a text keeps 300 characters, not %d", len([]rune(long)))
	}
	if Cut("éééé", 2) != "éé" {
		t.Error("a cut counts characters, not bytes")
	}
	hidden := Kept("the token abc", func(string) string { return "the token <token of alice>" })
	if hidden != "the token <token of alice>" {
		t.Error("a kept text names the known secrets")
	}
}
