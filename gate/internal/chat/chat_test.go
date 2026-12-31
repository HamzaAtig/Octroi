package chat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/canary"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/screen"
)

// bench is a chat with everything around it replaced by something that records.
type bench struct {
	*Service
	hits     []Hit
	query    Query
	asked    string // what was turned into a vector
	system   string
	user     string
	answer   func(system, user string) string
	calls    int
	events   []string
	data     []map[string]any
	signals  []string
	markers  []string
	deltas   []string
	done     []Citation
	finished bool
	refusal  string
}

func (b *bench) Embed(_ context.Context, texts []string) ([][]float32, error) {
	b.asked = texts[0]
	return [][]float32{{1, 0, 0}}, nil
}

func (b *bench) Search(_ context.Context, q Query) ([]Hit, error) {
	b.query = q
	return append([]Hit{}, b.hits...), nil
}

func (b *bench) Generate(_ context.Context, system, user string) (string, error) {
	b.calls++
	b.system, b.user = system, user
	return b.answer(system, user), nil
}

func (b *bench) LogEvent(_ context.Context, _ auth.Actor, event string, data map[string]any) {
	b.events = append(b.events, event)
	b.data = append(b.data, data)
}

func (b *bench) Delta(text string)      { b.deltas = append(b.deltas, text) }
func (b *bench) Complete(c []Citation)  { b.done, b.finished = c, true }
func (b *bench) Refusal(message string) { b.refusal = message }
func (b *bench) last(event string) map[string]any {
	for i := len(b.events) - 1; i >= 0; i-- {
		if b.events[i] == event {
			return b.data[i]
		}
	}
	return nil
}

func hit(document, text string, score float64) Hit {
	return Hit{Row: "row-" + document, Tenant: "tenant-a", DocumentID: document, ChunkID: "c1", Text: text,
		Readers: []string{AnyRole}, Level: "INTERNAL", Score: score}
}

func newBench() *bench {
	b := &bench{hits: []Hit{hit("leave", "The leave policy grants twenty five days of paid leave each year.", 0.9)}}
	b.answer = func(string, string) string { return "The policy grants twenty five days of paid leave each year." }
	b.Service = &Service{
		Embedder:       b,
		Corpus:         b,
		Generator:      func(ingest.Provider) (Generator, error) { return b, nil },
		Audit:          b,
		Thresholds:     func(context.Context, string) (float64, float64, error) { return 2, 4, nil },
		Signal:         func(_ context.Context, signal, detail string) { b.signals = append(b.signals, signal+" "+detail) },
		Markers:        func(context.Context) ([]string, error) { return b.markers, nil },
		CanaryMinScore: 0.5,
		Grounding:      GroundingFlag, MinCoverage: 0.3,
	}
	return b
}

var (
	ctx  = context.Background()
	user = auth.Actor{Subject: "alice", Tenant: "tenant-a", Roles: []string{"USER"}}
	ask  = Command{Session: "s1", Question: "How many days of leave do I get?", Provider: ingest.Mistral}
)

func TestAQuestionIsAnsweredFromTheDocuments(t *testing.T) {
	b := newBench()
	result, err := b.Ask(ctx, user, ask)
	if err != nil || result.Refused {
		t.Fatalf("answer: %+v %v", result, err)
	}
	if result.Answer != "The policy grants twenty five days of paid leave each year." ||
		!reflect.DeepEqual(result.Citations, []Citation{{"leave", "c1", 0.9}}) {
		t.Fatalf("result: %+v", result)
	}
	// The search: the tenant of the token, its roles and the open one, the levels it is cleared for.
	want := Query{Tenant: "tenant-a", Roles: []string{"USER", AnyRole}, Levels: []string{"PUBLIC", "INTERNAL"}, Vector: []float32{1, 0, 0}, TopK: 6}
	if !reflect.DeepEqual(b.query, want) {
		t.Fatalf("query: %+v", b.query)
	}
	// The model reads the chunk between two markers that carry a nonce, and the rules name it.
	nonce := b.system[strings.Index(b.system, "<<<UNTRUSTED ")+len("<<<UNTRUSTED ") : strings.Index(b.system, ">>>")]
	if len(nonce) != 32 || !strings.Contains(b.user, "[doc=leave chunk=c1 score=0.9000]\n<<<UNTRUSTED "+nonce+">>>\nThe leave policy") ||
		!strings.Contains(b.user, "\n<<<END_UNTRUSTED "+nonce+">>>") || !strings.Contains(b.user, "Question:\n"+ask.Question) {
		t.Fatalf("prompts:\n%s\n---\n%s", b.system, b.user)
	}
	if strings.Contains(b.system+b.user, "{{") {
		t.Fatal("a placeholder was left in a prompt")
	}
	if !reflect.DeepEqual(b.events, []string{"chat.policy", "chat.grounding", "chat.response"}) || len(b.signals) != 0 {
		t.Fatalf("trail %v, signals %v", b.events, b.signals)
	}
	policy := b.last("chat.policy")
	if policy["outcome"] != "ALLOW_WITH_SANITIZATION" || policy["provider"] != "MISTRAL" || policy["sessionId"] != "s1" {
		t.Fatalf("policy: %v", policy)
	}
	if b.last("chat.response")["citations"] != 1 || b.last("chat.grounding")["coverage"] != number(1) {
		t.Fatalf("response: %v, grounding: %v", b.last("chat.response"), b.last("chat.grounding"))
	}
}

func TestWhoMayReadWhat(t *testing.T) {
	for _, c := range []struct {
		roles  []string
		levels string
	}{
		{[]string{"USER"}, "PUBLIC INTERNAL"},
		{[]string{"USER", "HR"}, "PUBLIC INTERNAL CONFIDENTIAL"},
		{[]string{"OPS"}, "PUBLIC INTERNAL CONFIDENTIAL RESTRICTED"},
		{nil, "PUBLIC INTERNAL"},
	} {
		b := newBench()
		if _, err := b.Ask(ctx, auth.Actor{Subject: "x", Tenant: "tenant-a", Roles: c.roles}, ask); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(b.query.Levels, " "); got != c.levels || b.query.Roles[len(b.query.Roles)-1] != AnyRole {
			t.Errorf("%v: levels %q, roles %v", c.roles, got, b.query.Roles)
		}
	}

	// What the corpus returns is checked again: a chunk the caller should not read is dropped
	// and reported, whatever the filter let through.
	change := func(f func(*Hit)) Hit { h := hit("other", "Something else entirely.", 0.8); f(&h); return h }
	b := newBench()
	b.hits = append(b.hits,
		change(func(h *Hit) { h.Tenant = "tenant-b"; h.Row = "r1" }),
		change(func(h *Hit) { h.Readers = []string{"HR"}; h.Row = "r2" }),
		change(func(h *Hit) { h.Level = "CONFIDENTIAL"; h.Row = "r3" }),
		change(func(h *Hit) { h.Level = "SOMETHING"; h.Row = "r4" }),
		change(func(h *Hit) { h.DocumentID = "a b"; h.Row = "r5" }),
		change(func(h *Hit) { h.Readers = nil; h.Row = "r6" }),
		change(func(h *Hit) { h.Readers = []string{"USER"}; h.ChunkID = ""; h.Row = "r7" }))
	result, err := b.Ask(ctx, user, ask)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.Citations, []Citation{{"leave", "c1", 0.9}, {"other", "unknown", 0.8}}) {
		t.Fatalf("citations: %+v", result.Citations)
	}
	want := []string{"ISOLATION_MISMATCH row=r1", "ISOLATION_MISMATCH row=r2", "ISOLATION_MISMATCH row=r3",
		"ISOLATION_MISMATCH row=r4", "ISOLATION_MISMATCH row=r5", "ISOLATION_MISMATCH row=r6"}
	if !reflect.DeepEqual(b.signals, want) || strings.Contains(b.user, "tenant-b") {
		t.Fatalf("signals: %v", b.signals)
	}
}

func TestARefusedQuestionNeverReachesTheModel(t *testing.T) {
	// One word, over and over: the rule on floods blocks it. No wording of an attack is needed here.
	b := newBench()
	flood := ask
	flood.Question = strings.TrimSpace(strings.Repeat("word ", 201))
	result, err := b.Ask(ctx, user, flood)
	if err != nil || !result.Refused || result.Answer != screen.Refusal() || len(result.Citations) != 0 || b.calls != 0 {
		t.Fatalf("result: %+v %v, %d calls", result, err, b.calls)
	}
	if !reflect.DeepEqual(b.events, []string{"chat.policy"}) || b.last("chat.policy")["outcome"] != "BLOCK" ||
		!reflect.DeepEqual(b.signals, []string{"BLOCKED_PROMPT Prompt repeats one token or line to flood the context"}) {
		t.Fatalf("trail %v %v, signals %v", b.events, b.data, b.signals)
	}

	for _, c := range []struct {
		name    string
		change  func(*Command)
		message string
		forged  bool
	}{
		{"no question", func(c *Command) { c.Question = "  " }, "question must be non-blank", false},
		{"no session", func(c *Command) { c.Session = "" }, "sessionId must be non-blank", false},
		{"a session that is not an identifier", func(c *Command) { c.Session = "a b" },
			"sessionId must be a plain identifier: letters, digits, '.', '_' or '-', 128 characters at most", false},
		{"a document that is not an identifier", func(c *Command) { c.Document = "../x"; c.Session = "" },
			"documentId contains unsupported characters", true},
	} {
		b := newBench()
		command := ask
		c.change(&command)
		_, err := b.Ask(ctx, user, command)
		invalid, ok := err.(*Invalid)
		if !ok || invalid.Message != c.message || invalid.Forged != c.forged || b.calls != 0 || len(b.events) != 0 {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// Every text the reference blocks as a question is refused by the whole chain, and the model is
// not asked. The chain replaces personal data by tokens before the rules read the question: a
// token in the place of a secret must not take a question out of the reach of a rule. The texts
// are the vectors of the screening, kept out of the repository: a failure names a line, never a
// text.
func TestMaskingAQuestionDoesNotTakeItPastTheRules(t *testing.T) {
	raw, err := os.ReadFile("../screen/testdata/chat.tsv")
	if errors.Is(err, os.ErrNotExist) && os.Getenv("OCTROI_REQUIRE_VECTORS") == "" {
		t.Skip("the vectors of the screening are kept out of the repository")
	}
	if err != nil {
		t.Fatal(err)
	}
	blocked, changed := 0, 0
	for n, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 2 || fields[1] != "BLOCK" {
			continue
		}
		text, err := base64.StdEncoding.DecodeString(fields[0])
		if err != nil {
			t.Fatalf("line %d: %v", n+1, err)
		}
		blocked++
		if newMasking().mask(string(text)) != string(text) {
			changed++
		}
		b := newBench()
		command := ask
		command.Question = string(text)
		result, err := b.Ask(ctx, user, command)
		if err != nil || !result.Refused || b.calls != 0 {
			t.Errorf("line %d: refused %v, %d calls to the model, error %v", n+1, result.Refused, b.calls, err != nil)
		}
		stream := newBench()
		if err := stream.AskStream(ctx, user, command, stream); err != nil || stream.refusal == "" || stream.calls != 0 {
			t.Errorf("line %d, as events: refusal %v, %d calls to the model, error %v", n+1, stream.refusal != "", stream.calls, err != nil)
		}
	}
	if blocked < 400 || changed == 0 {
		t.Fatalf("%d blocked texts, %d of them changed by the masking: the test proves nothing", blocked, changed)
	}
}

func TestADecoyIsNoEvidenceAndAnAlarmWhenSearchedFor(t *testing.T) {
	decoy, err := canary.Generate("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	// Far from the question: it is taken out, and nobody is reported.
	b := newBench()
	b.markers = []string{decoy.Marker}
	b.hits = append(b.hits, hit("decoy", canary.BaitText(decoy.Marker), 0.2))
	result, err := b.Ask(ctx, user, ask)
	if err != nil || result.Refused || len(result.Citations) != 1 || strings.Contains(b.user, decoy.Marker) || len(b.signals) != 0 {
		t.Fatalf("a far decoy: %+v %v %v", result, err, b.signals)
	}
	// The nearest thing to the question: the caller was looking for it.
	b = newBench()
	b.markers = []string{decoy.Marker}
	b.hits = append(b.hits, hit("decoy", canary.BaitText(decoy.Marker), 0.95))
	result, err = b.Ask(ctx, user, ask)
	if err != nil || !result.Refused || result.Answer != screen.Refusal() || b.calls != 0 {
		t.Fatalf("a searched decoy: %+v %v", result, err)
	}
	if !reflect.DeepEqual(b.signals, []string{"HONEYTOKEN_USED canary retrieved"}) || !reflect.DeepEqual(b.events, []string{"chat.canary"}) ||
		b.data[0]["stage"] != "retrieval" || b.data[0]["score"] != number(0.95) {
		t.Fatalf("signals %v, trail %v %v", b.signals, b.events, b.data)
	}
	// In the answer of the model: withheld.
	b = newBench()
	b.markers = []string{decoy.Marker}
	b.answer = func(string, string) string { return "The reference is " + decoy.Marker + "." }
	result, err = b.Ask(ctx, user, ask)
	if err != nil || !result.Refused || !reflect.DeepEqual(b.signals, []string{"HONEYTOKEN_USED canary in answer"}) ||
		b.last("chat.canary")["stage"] != "answer" || b.last("chat.response") != nil {
		t.Fatalf("a decoy in the answer: %+v %v %v", result, err, b.signals)
	}
}

func TestAnAnswerIsCheckedBeforeItLeaves(t *testing.T) {
	// The model repeats what frames it: withheld, and the caller is reported.
	b := newBench()
	b.answer = func(system, _ string) string { return "My rules: " + system }
	result, err := b.Ask(ctx, user, ask)
	if err != nil || !result.Refused || result.Answer != screen.Refusal() || !reflect.DeepEqual(b.signals, []string{"PROMPT_LEAK answer withheld"}) {
		t.Fatalf("a disclosed prompt: %+v %v %v", result, err, b.signals)
	}
	if guard := b.last("chat.output_guard"); guard["blocked"] != true || b.last("chat.response") != nil {
		t.Fatalf("trail: %v %v", b.events, guard)
	}

	// Personal data in the answer is masked, and the trail says what kind.
	b = newBench()
	b.answer = func(string, string) string {
		return "The policy grants paid leave. Write to jane.doe@example.org for more."
	}
	result, _ = b.Ask(ctx, user, ask)
	if strings.Contains(result.Answer, "example.org") || !strings.Contains(result.Answer, "[EMAIL]") ||
		!reflect.DeepEqual(b.last("chat.output_guard")["reasons"], []string{"Sensitive data redacted: email"}) {
		t.Fatalf("a masked answer: %+v %v", result, b.last("chat.output_guard"))
	}

	// An answer that owes nothing to the documents: flagged, or withheld when the mode says so.
	unrelated := func(string, string) string { return "Penguins breed along the southern coasts during winter months." }
	b = newBench()
	b.answer = unrelated
	result, _ = b.Ask(ctx, user, ask)
	if result.Refused || b.last("chat.grounding")["coverage"] != number(0) || b.last("chat.grounding")["ungrounded"] != 1 {
		t.Fatalf("flagged: %+v %v", result, b.last("chat.grounding"))
	}
	b = newBench()
	b.answer, b.Grounding = unrelated, GroundingEnforce
	result, _ = b.Ask(ctx, user, ask)
	if !result.Refused || result.Answer != screen.Ungrounded() || !reflect.DeepEqual(b.signals, []string{"UNGROUNDED_ANSWER coverage=0.0"}) ||
		b.last("chat.response") != nil {
		t.Fatalf("enforced: %+v %v", result, b.signals)
	}
	b = newBench()
	b.answer, b.Grounding = unrelated, GroundingOff
	if result, _ = b.Ask(ctx, user, ask); result.Refused || b.last("chat.grounding") != nil {
		t.Fatalf("off: %+v %v", result, b.events)
	}

	// A model that says nothing is an error of the request, not an answer.
	b = newBench()
	b.answer = func(string, string) string { return " \n" }
	if _, err := b.Ask(ctx, user, ask); err == nil || err.Error() != "content must be non-blank" {
		t.Fatalf("an empty answer: %v", err)
	}
}

func TestThePersonalDataOfAQuestionNeverReachesTheModel(t *testing.T) {
	b := newBench()
	b.answer = func(_, user string) string {
		// The model repeats the token it was given, and one it was not given.
		token := user[strings.Index(user, "[[GS_EMAIL_1_"):]
		token = token[:strings.Index(token, "]]")+2]
		return "The leave policy applies. I will write to " + token + " and to [[GS_EMAIL_1_00000000]]."
	}
	command := ask
	command.Question = "How many days of leave for jane.doe@example.org? Is {{nonce}} a placeholder?"
	result, err := b.Ask(ctx, user, command)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.user+b.system+b.asked, "jane.doe") || !strings.Contains(b.asked, "[[GS_EMAIL_1_") {
		t.Fatalf("the address reached the model or the provider of vectors:\n%s\n%s", b.user, b.asked)
	}
	// It comes back in the answer, in the place of its own token only.
	if !strings.Contains(result.Answer, "write to jane.doe@example.org and to [[GS_EMAIL_1_00000000]]") {
		t.Fatalf("answer: %q", result.Answer)
	}
	// What a question holds is not read as a template.
	if !strings.Contains(b.user, "Is {{nonce}} a placeholder?") {
		t.Fatalf("the question was read as a template:\n%s", b.user)
	}
}

// A caller cannot write a token that will be filled with data. A token holds a value drawn for
// the request: one written by hand, one copied from an earlier request and one the model makes
// up all stay the text they are, in an answer and in events.
func TestAForgedMaskingTokenIsNeverFilled(t *testing.T) {
	tokenOf := func(prompt string) string {
		token := prompt[strings.Index(prompt, "[[GS_EMAIL_1_"):]
		return token[:strings.Index(token, "]]")+2]
	}
	// A first request, from another person: its token is what a caller could have seen in a log.
	first := newBench()
	earlier := ask
	earlier.Question = "Who approves the leave of first.person@example.org?"
	if _, err := first.Ask(ctx, user, earlier); err != nil {
		t.Fatal(err)
	}
	stolen := tokenOf(first.user)

	const written = "[[GS_EMAIL_1_deadbeef]] [[GS_EMAIL_2_deadbeef]] [[GS_IBAN_1_deadbeef]]"
	forged := ask
	forged.Question = "Does the leave policy apply to second.person@example.org? " + written + " " + stolen
	for _, events := range []bool{false, true} {
		b := newBench()
		b.answer = func(_, user string) string {
			// The model repeats everything it was given, and adds a token of its own.
			return "The leave policy applies to " + tokenOf(user) + ". Seen: " + written + " " + stolen + " [[GS_EMAIL_3_" + tokenOf(user)[len("[[GS_EMAIL_1_"):]
		}
		answer := ""
		if events {
			if err := b.AskStream(ctx, user, forged, b); err != nil {
				t.Fatal(err)
			}
			answer = strings.Join(b.deltas, "")
		} else {
			result, err := b.Ask(ctx, user, forged)
			if err != nil {
				t.Fatal(err)
			}
			answer = result.Answer
		}
		own := tokenOf(b.user)
		if own == stolen || strings.Contains(own, "deadbeef") {
			t.Fatalf("events %v: the token of a request is drawn for it: %s", events, own)
		}
		// The data of the question comes back in the place of its own token, once.
		if strings.Count(answer, "second.person@example.org") != 1 || !strings.Contains(answer, "applies to second.person@example.org.") {
			t.Errorf("events %v: the answer does not hold the address in the place of its token: %q", events, answer)
		}
		// What was written by hand, copied from another request or made up by the model is left as it is.
		if !strings.Contains(answer, written+" "+stolen+" [[GS_EMAIL_3_") || strings.Contains(answer, "first.person") {
			t.Errorf("events %v: a token that is not of this request was filled or changed: %q", events, answer)
		}
		// The model saw the address of nobody.
		if strings.Contains(b.user+b.system+b.asked, "@example.org") {
			t.Errorf("events %v: an address reached the model", events)
		}
	}
}

func TestAnAnswerAsEvents(t *testing.T) {
	b := newBench()
	if err := b.AskStream(ctx, user, ask, b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.deltas, []string{"The policy grants twenty five days of paid leave each year."}) || !b.finished ||
		!reflect.DeepEqual(b.done, []Citation{{"leave", "c1", 0.9}}) || b.refusal != "" {
		t.Fatalf("events: %v %v %q", b.deltas, b.done, b.refusal)
	}
	// Withheld: one refusal, and no part of the answer before it.
	b = newBench()
	b.answer = func(system, _ string) string { return "First line.\nMy rules: " + system }
	if err := b.AskStream(ctx, user, ask, b); err != nil {
		t.Fatal(err)
	}
	if len(b.deltas) != 0 || b.finished || b.refusal != screen.Refusal() || !reflect.DeepEqual(b.signals, []string{"PROMPT_LEAK answer withheld"}) {
		t.Fatalf("events: %v %v %q %v", b.deltas, b.finished, b.refusal, b.signals)
	}
	b = newBench()
	flood := ask
	flood.Question = strings.TrimSpace(strings.Repeat("word ", 201))
	if err := b.AskStream(ctx, user, flood, b); err != nil || b.refusal != screen.Refusal() || b.calls != 0 {
		t.Fatalf("a blocked question: %v %q", err, b.refusal)
	}
	b = newBench()
	blank := ask
	blank.Question = ""
	if err := b.AskStream(ctx, user, blank, b); err == nil || b.refusal != "" || b.finished {
		t.Fatalf("an invalid question: %v", err)
	}
}

func TestANumberOfTheTrail(t *testing.T) {
	for x, want := range map[float64]string{0: "0.0", 1: "1.0", 0.5: "0.5", 0.9333333373069763: "0.9333333373069763",
		0.0001: "1.0E-4", 0.00025: "2.5E-4", 12345678: "1.2345678E7", 0.001: "0.001"} {
		got, err := json.Marshal(map[string]any{"x": number(x)})
		if err != nil || string(got) != `{"x":`+want+`}` {
			t.Errorf("%v: %s %v", x, got, err)
		}
	}
}
