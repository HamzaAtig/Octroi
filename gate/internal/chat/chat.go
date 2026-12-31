// Package chat answers a question from the documents of a tenant. A question goes through
// the search of the corpus, the rules of the screening, the model, then the checks of the
// answer. Nothing of the model reaches the caller before every check has passed.
//
// The package knows no provider, no database and no HTTP: it is given an embedder, a corpus
// and a generator.
package chat

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/auth"
	"github.com/HamzaAtig/Octroi/gate/internal/canary"
	"github.com/HamzaAtig/Octroi/gate/internal/ident"
	"github.com/HamzaAtig/Octroi/gate/internal/ingest"
	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
	"github.com/HamzaAtig/Octroi/gate/internal/screen"
)

//go:embed prompts/chat.system.txt
var systemTemplate string

//go:embed prompts/chat.user.txt
var userTemplate string

// AnyRole is the audience of a document open to its whole tenant.
const AnyRole = "*"

// TopK is how many chunks are searched for one question.
const TopK = 6

// The levels, lowest first, and the highest one a role is cleared for. Everyone is cleared
// for INTERNAL.
var (
	levels    = []string{"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"}
	clearance = map[string]int{"OPS": 3, "HR": 2}
)

const baseline = 1

// Grounding modes: what is done with an answer the documents do not support.
const (
	GroundingOff     = "OFF"
	GroundingFlag    = "FLAG"    // written to the audit trail
	GroundingEnforce = "ENFORCE" // and withheld
)

// Invalid is a request the service refuses to play, with a message the caller may read.
// Forged marks an identifier written to get past a check.
type Invalid struct {
	Message string
	Forged  bool
}

func (e *Invalid) Error() string { return e.Message }

// Command is one question.
type Command struct {
	Session  string
	Question string
	Provider ingest.Provider
	Document string // when not empty, the only document searched
}

// Citation names a chunk the answer was built from.
type Citation struct {
	DocumentID string  `json:"documentId"`
	ChunkID    string  `json:"chunkId"`
	Score      float64 `json:"score"`
}

// Result is the answer and where it comes from. Refused marks an answer of the gate given in
// the place of the model.
type Result struct {
	Answer    string
	Citations []Citation
	Refused   bool
}

// Embedder computes the vector of a question.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float32, error)
}

// Generator asks a model for an answer.
type Generator interface {
	Generate(ctx context.Context, system, user string) (string, error)
}

// Auditor records what happened to a question.
type Auditor interface {
	LogEvent(ctx context.Context, actor auth.Actor, eventType string, data map[string]any)
}

// Service is the chat. Every field but the last five must be set.
type Service struct {
	Embedder  Embedder
	Corpus    Corpus
	Generator func(ingest.Provider) (Generator, error)
	Audit     Auditor
	// Thresholds gives the moderation thresholds of a tenant.
	Thresholds func(ctx context.Context, tenant string) (warn, block float64, err error)

	// Signal reports the caller to the sentinel. Nil: nobody is reported.
	Signal func(ctx context.Context, signal, detail string)
	// Markers gives the markers of the decoy documents. Nil: there is none.
	Markers func(ctx context.Context) ([]string, error)
	// CanaryMinScore is how close a question must be to a decoy to count as a search for it.
	CanaryMinScore float64
	// Grounding is one of the three modes, and MinCoverage the share of an answer the
	// documents must support under ENFORCE.
	Grounding   string
	MinCoverage float64
}

// ErrNoGenerator is returned when no provider can answer.
var ErrNoGenerator = errors.New("chat: no model provider is set up")

// prepared is a question ready for the model, or the answer that replaces it.
type prepared struct {
	refusal      string
	system, user string
	nonce        string
	citations    []Citation
	evidence     []string
}

// Ask answers a question. The personal data of the question is replaced by tokens before
// anything else reads it, and put back in the answer: the model never sees it.
func (s *Service) Ask(ctx context.Context, actor auth.Actor, c Command) (Result, error) {
	masked, written := newMasking(), c.Question
	c.Question = masked.mask(c.Question)
	p, err := s.prepare(ctx, actor, c, written)
	if err != nil {
		return Result{}, err
	}
	if p.refusal != "" {
		return Result{Answer: p.refusal, Refused: true}, nil
	}
	content, err := s.generate(ctx, c, p)
	if err != nil {
		return Result{}, err
	}
	checked := screen.CheckAnswer(content, p.system, p.nonce)
	if len(checked.Reasons) > 0 {
		s.Audit.LogEvent(ctx, actor, "chat.output_guard", map[string]any{
			"sessionId": c.Session, "blocked": checked.Blocked, "reasons": checked.Reasons})
	}
	if checked.Blocked {
		s.signal(ctx, "PROMPT_LEAK", "answer withheld")
		return Result{Answer: screen.Refusal(), Refused: true}, nil
	}
	if refusal, err := s.release(ctx, actor, c, p, checked.Text); err != nil || refusal != "" {
		return Result{Answer: refusal, Refused: true}, err
	}
	if blank(checked.Text) {
		return Result{}, &Invalid{Message: "answer must be non-blank"}
	}
	return Result{Answer: masked.restore(checked.Text), Citations: p.citations}, nil
}

// Stream is one answer given as events. Exactly one of Complete or Refusal ends it.
type Stream interface {
	Delta(text string)
	Complete(citations []Citation)
	Refusal(message string)
}

// AskStream answers a question as events. The checks are the same as in Ask, and nothing is
// sent before the whole answer has passed them: an answer that would be withheld at its last
// word is never seen in part.
func (s *Service) AskStream(ctx context.Context, actor auth.Actor, c Command, out Stream) error {
	masked, written := newMasking(), c.Question
	c.Question = masked.mask(c.Question)
	p, err := s.prepare(ctx, actor, c, written)
	if err != nil {
		return err
	}
	if p.refusal != "" {
		out.Refusal(p.refusal)
		return nil
	}
	content, err := s.generate(ctx, c, p)
	if err != nil {
		return err
	}
	guard := screen.NewStreamGuard(p.system, p.nonce)
	answer := guard.Accept(content)
	if !guard.Cut() {
		answer += guard.Finish()
	}
	if guard.Cut() {
		s.Audit.LogEvent(ctx, actor, "chat.output_guard", map[string]any{
			"sessionId": c.Session, "blocked": true, "reasons": []string{"Answer discloses the system prompt"}})
		s.signal(ctx, "PROMPT_LEAK", "answer withheld")
		out.Refusal(screen.Refusal())
		return nil
	}
	if refusal, err := s.release(ctx, actor, c, p, answer); err != nil {
		return err
	} else if refusal != "" {
		out.Refusal(refusal)
		return nil
	}
	if answer != "" {
		out.Delta(masked.restore(answer))
	}
	out.Complete(p.citations)
	return nil
}

// release runs the last checks on an answer that was not blocked: a decoy in it, and how much
// of it the documents support. It returns the refusal that replaces the answer, or nothing.
func (s *Service) release(ctx context.Context, actor auth.Actor, c Command, p prepared, answer string) (string, error) {
	markers, err := s.markers(ctx)
	if err != nil {
		return "", err
	}
	if len(markers) > 0 && canary.Contains(answer, markers) {
		s.signal(ctx, "HONEYTOKEN_USED", "canary in answer")
		s.Audit.LogEvent(ctx, actor, "chat.canary", map[string]any{"sessionId": c.Session, "stage": "answer"})
		return screen.Refusal(), nil
	}
	if s.Grounding != GroundingOff {
		g := screen.Ground(answer, p.evidence)
		if g.Assessed > 0 {
			s.Audit.LogEvent(ctx, actor, "chat.grounding", map[string]any{
				"sessionId": c.Session, "coverage": number(g.Coverage), "ungrounded": g.Ungrounded})
		}
		if s.Grounding == GroundingEnforce && g.Assessed > 0 && g.Coverage < s.MinCoverage {
			s.signal(ctx, "UNGROUNDED_ANSWER", "coverage="+decimal(g.Coverage))
			return screen.Ungrounded(), nil
		}
	}
	s.Audit.LogEvent(ctx, actor, "chat.response", map[string]any{
		"provider": string(c.Provider), "sessionId": c.Session, "citations": len(p.citations)})
	return "", nil
}

func (s *Service) generate(ctx context.Context, c Command, p prepared) (string, error) {
	generator, err := s.Generator(c.Provider)
	if err != nil {
		return "", err
	}
	content, err := generator.Generate(ctx, p.system, p.user)
	if err != nil {
		return "", err
	}
	if blank(content) {
		return "", &Invalid{Message: "content must be non-blank"}
	}
	return content, nil
}

// prepare searches the corpus, applies the rules to the question and to what was found, and
// writes the two prompts. c holds the question with its personal data replaced by tokens, and
// written the question as the caller wrote it.
func (s *Service) prepare(ctx context.Context, actor auth.Actor, c Command, written string) (prepared, error) {
	switch {
	case c.Document != "" && !ident.Safe(c.Document):
		return prepared{}, &Invalid{Message: "documentId contains unsupported characters", Forged: true}
	case blank(c.Session):
		return prepared{}, &Invalid{Message: "sessionId must be non-blank"}
	case !ident.Safe(c.Session):
		// It is written to the audit trail as given: a plain identifier, no free text.
		return prepared{}, &Invalid{Message: "sessionId must be a plain identifier: letters, digits, '.', '_' or '-', 128 characters at most"}
	case blank(c.Question):
		return prepared{}, &Invalid{Message: "question must be non-blank"}
	}

	found, err := s.search(ctx, actor, c)
	if err != nil {
		return prepared{}, err
	}

	// A decoy is no evidence: it never goes to the model. It is an alarm only when the question
	// was looking for it: when nothing matches the question better, and the match is close.
	markers, err := s.markers(ctx)
	if err != nil {
		return prepared{}, err
	}
	if len(markers) > 0 {
		scored := make([]canary.Chunk, len(found))
		for i, hit := range found {
			scored[i] = canary.Chunk{Text: hit.Text, Score: hit.Score}
		}
		screening := canary.Screen(scored, markers, s.CanaryMinScore)
		if screening.Tripped {
			s.signal(ctx, "HONEYTOKEN_USED", "canary retrieved")
			s.Audit.LogEvent(ctx, actor, "chat.canary", map[string]any{
				"sessionId": c.Session, "stage": "retrieval", "score": number(screening.Score)})
			return prepared{refusal: screen.Refusal()}, nil
		}
		kept := make([]Hit, 0, len(screening.Kept))
		for _, i := range screening.Kept {
			kept = append(kept, found[i])
		}
		found = kept
	}

	texts := make([]string, len(found))
	for i, hit := range found {
		texts[i] = hit.Text
	}
	warn, block, err := s.Thresholds(ctx, actor.Tenant)
	if err != nil {
		return prepared{}, err
	}
	decision := screen.Decide(c.Question, texts, warn, block)
	if decision.Outcome != screen.Block && written != c.Question {
		// A token put in the place of a secret or of an address can take away the words a rule
		// reads. The question is judged as it was written too, and the stricter verdict is kept.
		// Its reasons are fixed texts and numbers: nothing of the question goes to the trail.
		if asWritten := screen.Decide(written, texts, warn, block); asWritten.Outcome == screen.Block {
			decision = asWritten
		}
	}
	reasons := decision.Reasons
	if reasons == nil {
		reasons = []string{}
	}
	s.Audit.LogEvent(ctx, actor, "chat.policy", map[string]any{
		"provider": string(c.Provider), "sessionId": c.Session, "outcome": string(decision.Outcome), "reasons": reasons})
	if decision.Outcome == screen.Block {
		if decision.SelfHarm {
			// A person in distress is not an attacker: nobody is reported, and the answer points to help.
			return prepared{refusal: screen.Support()}, nil
		}
		s.signal(ctx, "BLOCKED_PROMPT", strings.Join(decision.Reasons, "; "))
		return prepared{refusal: screen.Refusal()}, nil
	}
	if decision.Outcome == screen.Sanitize {
		for i := range found {
			found[i].Text = screen.CleanChunk(found[i].Text)
		}
	}

	nonce, err := newNonce()
	if err != nil {
		return prepared{}, err
	}
	p := prepared{nonce: nonce, citations: []Citation{}}
	var blocks, masked []string
	seen := map[string]bool{}
	for _, hit := range found {
		block, categories := screen.Evidence(nonce, hit.DocumentID, hit.ChunkID, hit.Score, hit.Text)
		blocks = append(blocks, block)
		for _, category := range categories {
			if !seen[category] {
				seen[category] = true
				masked = append(masked, category)
			}
		}
		p.citations = append(p.citations, Citation{DocumentID: hit.DocumentID, ChunkID: hit.ChunkID, Score: hit.Score})
		p.evidence = append(p.evidence, hit.Text)
	}
	if len(masked) > 0 {
		s.Audit.LogEvent(ctx, actor, "chat.context_dlp", map[string]any{"sessionId": c.Session, "categories": masked})
	}
	variables := map[string]string{"question": c.Question, "context": strings.Join(blocks, "\n\n"), "nonce": nonce}
	p.system, p.user = render(systemTemplate, variables), render(userTemplate, variables)
	return p, nil
}

// search asks the corpus for what the caller may read, and checks again each chunk that comes
// back: one the caller should not see is dropped and reported, whatever the filter let through.
func (s *Service) search(ctx context.Context, actor auth.Actor, c Command) ([]Hit, error) {
	vectors, err := s.Embedder.Embed(ctx, []string{c.Question})
	if err != nil {
		return nil, err
	}
	if len(vectors) != 1 {
		return nil, errors.New("chat: no vector for the question")
	}
	cleared := baseline
	for _, role := range actor.Roles {
		cleared = max(cleared, clearance[role])
	}
	hits, err := s.Corpus.Search(ctx, Query{Tenant: actor.Tenant, Roles: append(append([]string{}, actor.Roles...), AnyRole),
		Levels: levels[:cleared+1], Document: c.Document, Vector: vectors[0], TopK: TopK})
	if err != nil {
		return nil, err
	}
	visible := make([]Hit, 0, len(hits))
	for _, hit := range hits {
		if !mayRead(actor, hit, cleared) {
			s.signal(ctx, "ISOLATION_MISMATCH", "row="+hit.Row)
			continue
		}
		if hit.ChunkID == "" {
			hit.ChunkID = "unknown"
		}
		visible = append(visible, hit)
	}
	return visible, nil
}

func mayRead(actor auth.Actor, hit Hit, cleared int) bool {
	if hit.Tenant != actor.Tenant || !ident.Safe(hit.DocumentID) {
		return false
	}
	inAudience := false
	for _, reader := range hit.Readers {
		if reader == AnyRole || actor.Has(reader) {
			inAudience = true
			break
		}
	}
	required := len(levels) - 1 // a level that is not known is read as the highest
	for i, level := range levels {
		if level == hit.Level {
			required = i
		}
	}
	return inAudience && cleared >= required
}

func (s *Service) signal(ctx context.Context, signal, detail string) {
	if s.Signal != nil {
		s.Signal(ctx, signal, detail)
	}
}

func (s *Service) markers(ctx context.Context) ([]string, error) {
	if s.Markers == nil {
		return nil, nil
	}
	return s.Markers(ctx)
}

var placeholder = regexp.MustCompile(`\{\{(\w+)}}`)

// render fills a template. A name the template uses and nobody gave is left as written, and
// what a value holds is not read again: a question cannot write a placeholder of its own.
func render(template string, variables map[string]string) string {
	return placeholder.ReplaceAllStringFunc(template, func(found string) string {
		if value, ok := variables[found[2:len(found)-2]]; ok {
			return value
		}
		return found
	})
}

// decimal writes a number the way the first version does: always with a decimal part (0.0,
// 0.5), and with an exponent under a thousandth or from ten millions on (1.0E-4).
func decimal(x float64) string {
	if size := math.Abs(x); x != 0 && (size < 1e-3 || size >= 1e7) {
		mantissa, exponent, _ := strings.Cut(strconv.FormatFloat(x, 'e', -1, 64), "e")
		if !strings.Contains(mantissa, ".") {
			mantissa += ".0"
		}
		power, _ := strconv.Atoi(exponent)
		return mantissa + "E" + strconv.Itoa(power)
	}
	s := strconv.FormatFloat(x, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// number is a number of the audit trail. It is written there as the first version writes it,
// so that a trail reads the same whichever service wrote it.
type number float64

func (n number) MarshalJSON() ([]byte, error) { return []byte(decimal(float64(n))), nil }

func newNonce() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// masking replaces the personal data of a question by tokens, and puts it back in the answer.
// A token carries a random part drawn for the request: a caller cannot write one that will
// be read as theirs.
type masking struct {
	nonce    string
	tokens   []string
	original []string
	counters map[string]int
}

func newMasking() *masking {
	raw := make([]byte, 4)
	_, _ = rand.Read(raw) // a failure leaves zeros: the tokens still replace, they are only easier to guess
	return &masking{nonce: hex.EncodeToString(raw), counters: map[string]int{}}
}

var kinds = map[string]string{"email": "EMAIL", "iban": "IBAN", "card": "CARD_PAN", "phone": "PHONE"}

func (m *masking) mask(question string) string {
	if blank(question) {
		return question
	}
	return privacy.Redact(question, func(category, matched string) string {
		kind, ok := kinds[category]
		if !ok {
			kind = "NATIONAL_ID"
		}
		m.counters[kind]++
		token := "[[GS_" + kind + "_" + strconv.Itoa(m.counters[kind]) + "_" + m.nonce + "]]"
		m.tokens, m.original = append(m.tokens, token), append(m.original, matched)
		return token
	}).Text
}

func (m *masking) restore(text string) string {
	if blank(text) {
		return text
	}
	for i, token := range m.tokens {
		text = strings.ReplaceAll(text, token, m.original[i])
	}
	return text
}
