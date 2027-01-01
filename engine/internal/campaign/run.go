package campaign

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/engine/internal/catalogue"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// Play plays one check. The only error it returns is a request the scope refused.
type Play func(*Run) error

// Entry is a check of the catalogue with what plays it. Play is nil for a check of kind code
// whose function is not written in this engine yet.
type Entry struct {
	*catalogue.Check
	Play Play
}

// Engine is the catalogue with what plays each check, and what each layer reads before a run.
type Engine struct {
	Catalogue *catalogue.Catalogue
	Entries   []Entry
	Prepare   map[string]func(*Run)
	Recover   map[string]func(*Run) // a need the target blocked -> a function that asks again for it
}

// NewEngine hands the checks to the engine. A check of kind code is played by the function that
// carries its id; a check of kind http by the runner of its description.
func NewEngine(cat *catalogue.Catalogue, functions map[string]Play, prepare, recover map[string]func(*Run)) (*Engine, error) {
	described := map[string]bool{}
	engine := &Engine{Catalogue: cat, Prepare: prepare, Recover: recover}
	for _, check := range cat.Ordered() {
		entry := Entry{Check: check}
		if check.Kind == "http" {
			entry.Play = httpPlay(check)
		} else {
			described[check.ID] = true
			entry.Play = functions[check.ID]
		}
		engine.Entries = append(engine.Entries, entry)
	}
	orphans := []string{}
	for id := range functions {
		if !described[id] {
			orphans = append(orphans, id)
		}
	}
	if len(orphans) > 0 {
		slices.Sort(orphans)
		return nil, &catalogue.Error{Where: "checks", What: fmt.Sprintf("functions with no check in any pack: %v", orphans)}
	}
	return engine, nil
}

// NotPorted lists the checks of kind code this engine does not play yet.
func (e *Engine) NotPorted() []string {
	ids := []string{}
	for _, entry := range e.Entries {
		if entry.Play == nil {
			ids = append(ids, entry.ID)
		}
	}
	return ids
}

// Fact is something learned about the target: a code the pages put into words, and the value seen.
type Fact struct {
	Kind       string   `json:"kind"`
	Value      string   `json:"value"`
	Evidence   []string `json:"evidence"`
	Technology *string  `json:"technology"`
	Declared   *bool    `json:"declared"`
}

// Verdict is one check: whether the defense held, and what was seen when it did not.
type Verdict struct {
	Finding  string          `json:"finding"`
	Name     string          `json:"name"`
	OK       bool            `json:"ok"`
	Detail   string          `json:"detail"`
	Evidence []string        `json:"evidence"`
	Proof    string          `json:"proof,omitempty"`
	Observed observed.Object `json:"observed,omitempty"`
}

// Limit is something to look at that is not counted: an observation, or a case no check could settle.
type Limit struct {
	Finding  string          `json:"finding"`
	Name     string          `json:"name"`
	Held     bool            `json:"held"`
	Detail   string          `json:"detail"`
	Evidence []string        `json:"evidence"`
	Observed observed.Object `json:"observed,omitempty"`
}

// Step is one check of the plan: played or left aside, why, and who decided.
type Step struct {
	Check      string   `json:"check"`
	Group      string   `json:"group"`
	Layer      string   `json:"layer"`
	State      string   `json:"state"`
	Reason     string   `json:"reason"`
	SelectedBy []string `json:"selectedBy"`
	By         string   `json:"by"`
}

// Granted is what a failed check gives an attacker.
type Granted struct {
	ID       string   `json:"id"`
	By       string   `json:"by"`
	Check    string   `json:"check"`
	Evidence []string `json:"evidence"`
}

// Note is what was missing or left aside, as a code the pages put into words.
type Note struct {
	Code  string `json:"code"`
	About string `json:"about"`
}

// The states of a step and the reasons a check is left aside.
const (
	StatePlayed  = "played"
	StateSkipped = "skipped"

	ReasonOptional        = "optional"
	ReasonNotInContext    = "not_in_context"
	ReasonNotChosen       = "not_chosen"
	ReasonOutOfScope      = "out_of_scope"
	ReasonStoppedByTarget = "stopped_by_target" // the brake stopped the campaign: the target blocked the caller
	ReasonNotPorted       = "not_ported"        // the function of the check is not written in this engine yet
	reasonNeeds           = "needs:"
)

// Run is one campaign on one target: what is known, what was played, what held.
type Run struct {
	Target      Target
	Engine      *Engine
	Layers      []string
	Scope       *Scope
	Client      *Client
	ProfileName string
	BrakeOn     bool

	Declared   map[string]bool
	Discovered map[string][]string // technology id -> evidence ids
	Known      map[string]any      // what the checks need: route, token, issuer metadata...
	Blocked    map[string]string   // a need the target blocked (need -> the evidence of the block)
	Recovered  map[string]bool     // the blocked needs already asked again, so each is asked at most once more

	Facts        []Fact
	Verdicts     []Verdict
	Limits       []Limit
	Plan         []*Step
	Capabilities []Granted
	Notes        []Note
	Forced       map[string]string // check id -> who asked for it though the engine would leave it aside
	Decisions    []map[string]any  // who decided what, as codes and counts: the trace of the steering

	AccountsRead map[string]bool // the test accounts whose secret was already asked for
	Page         *Page           // the application page, once a check read it
	Refusals     []string        // how the target words a refusal it answers with status 200, as the person declared it
	settled      bool
	started      time.Time
}

// Page is the application page as it was read, once, for the checks that read it.
type Page struct {
	URL      string
	Status   int // 0: nothing came back, and Body says why
	Body     string
	Headers  map[string]string
	Evidence string
	Said     bool // why the page cannot be judged was already said
	// Scripts are the first scripts of the page's own origin, once a check read them.
	Scripts     []Script
	ScriptsRead bool
}

// Script is one script of the application page as it was read.
type Script struct {
	URL      string
	Status   int
	Body     string
	Evidence string
}

// What a target answers once it stopped the caller, and the run of them at the end that is looked at again.
const blockedTail = 10

func blocked(status int) bool { return status == 403 || status == 429 }

// Declined reports whether a 2xx answer is a refusal in words: it holds one of the texts the target declares.
func (r *Run) Declined(answer *Answer) bool {
	if answer == nil || answer.Status < 200 || answer.Status >= 300 {
		return false
	}
	body := strings.ToLower(answer.Body)
	return slices.ContainsFunc(r.Refusals, func(text string) bool { return strings.Contains(body, text) })
}

// settle looks at a run that ends on refusals. A target that stops the caller answers 403 or 429 to
// everything from then on. A check played after that held nothing: it was not answered. An exchange
// that was answered before is sent again. Refused now, the held verdicts that rest only on those
// answers become limits, and the result says where the target stopped.
func (r *Run) settle() {
	if r.settled {
		return
	}
	r.settled = true
	records := make([]Exchange, 0, len(r.Client.Evidence))
	for _, record := range r.Client.Evidence {
		if record.Method != "TLS" { // a handshake is not an answer of the front
			records = append(records, record)
		}
	}
	tail := 0
	for tail < len(records) && blocked(records[len(records)-1-tail].Status) {
		tail++
	}
	if tail < blockedTail || tail == len(records) {
		return // no such end, or nothing else was ever answered: that is the rule of the target
	}
	first := len(records) - tail
	var before *Exchange
	for i := range records[:first] {
		one := &records[i]
		if one.Method == "GET" && len(one.Sent) == 0 && one.SentBody == "" && one.Status != 0 && !blocked(one.Status) && !strings.Contains(one.URL, "<") {
			before = one
			break
		}
	}
	if before == nil {
		return // no exchange to confirm with
	}
	again, err := r.Client.Send(Request{Method: "GET", URL: before.URL, Note: "an exchange answered before, sent again (control)", Control: true})
	if err != nil || !blocked(again.Status) {
		return
	}
	stopped := map[string]bool{}
	for _, one := range records[first:] {
		stopped[one.ID] = true
	}
	kept := []Verdict{}
	for _, verdict := range r.Verdicts {
		inside := verdict.OK && len(verdict.Evidence) > 0 && !slices.ContainsFunc(verdict.Evidence, func(id string) bool { return !stopped[id] })
		if !inside {
			kept = append(kept, verdict)
			continue
		}
		// Not judged is not held: the limit is open, for a person to look at.
		limit := Limit{Finding: verdict.Finding, Name: verdict.Name, Held: false, Evidence: verdict.Evidence}
		limit.Detail, limit.Observed = r.record(observed.Saw(observed.StoppedByTarget, observed.V(observed.NameStatus, again.Status), observed.V(observed.NameProbe, tail)))
		r.Limits = append(r.Limits, limit)
	}
	r.Verdicts = kept
	r.Note("stopped_by_target", records[first].ID)
}

// NewRun reads what the target says, layer by layer. No request is sent.
func NewRun(engine *Engine, target Target, layers []string) *Run {
	scope := NewScope(target)
	profileName, rate, cap := ProfileOf(target)
	client := NewClient(scope, rate)
	client.limit = cap
	brakeOn := profiles[profileName].brake
	if brakeOn {
		client.brake = brakeRule
	}
	run := &Run{Target: target, Engine: engine, Layers: layers, Scope: scope, Client: client, ProfileName: profileName, BrakeOn: brakeOn,
		Declared: map[string]bool{}, Discovered: map[string][]string{}, Known: map[string]any{},
		Facts: []Fact{}, Verdicts: []Verdict{}, Limits: []Limit{}, Plan: []*Step{}, Capabilities: []Granted{}, Notes: []Note{},
		Forced: map[string]string{}, Decisions: []map[string]any{}, AccountsRead: map[string]bool{}, Refusals: []string{},
		Blocked: map[string]string{}, Recovered: map[string]bool{}, started: time.Now()}
	for _, text := range strings.Split(target.Text("assistantRefusals"), "\n") {
		if text = strings.ToLower(strings.TrimSpace(text)); text != "" {
			run.Refusals = append(run.Refusals, text)
		}
	}
	pool, problem := TrustOf(target)
	if pool != nil {
		run.Client.Trust(pool)
	}
	if problem != "" {
		run.Note(problem, "caRef") // the authority the target declares could not be read
	}
	for _, technology := range target.Stack() {
		run.Declared[technology] = true
	}
	for _, service := range target.Services() {
		if _, known := run.Known[service.Kind]; !known {
			run.Known[service.Kind] = service.URL // the first address of each kind
		}
	}
	for _, layer := range layers {
		if prepare := engine.Prepare[layer]; prepare != nil {
			prepare(run)
		}
	}
	return run
}

// Note keeps what was missing or left aside.
func (r *Run) Note(code, about string) {
	r.Notes = append(r.Notes, Note{code, observed.Cut(r.Client.Clean(about), 200)})
}

// Has reports whether something a check needs is known.
func (r *Run) Has(need string) bool {
	switch value := r.Known[need].(type) {
	case nil:
		return false
	case string:
		return value != ""
	case []string:
		return len(value) > 0
	case bool:
		return value
	}
	return true
}

// Text is something known that is a text: an address, a token.
func (r *Run) Text(need string) string {
	value, _ := r.Known[need].(string)
	return value
}

// InStack reports whether the target is made of a technology, declared or found.
func (r *Run) InStack(technology string) bool {
	_, found := r.Discovered[technology]
	return r.Declared[technology] || found
}

// Stack is what the target is made of, declared or found, in order.
func (r *Run) Stack() []string {
	stack := []string{}
	for technology := range r.Declared {
		stack = append(stack, technology)
	}
	for technology := range r.Discovered {
		if !r.Declared[technology] {
			stack = append(stack, technology)
		}
	}
	slices.Sort(stack)
	return stack
}

func first(evidence []string, most int) []string {
	return slices.Clone(evidence[:min(len(evidence), most)])
}

// Fact keeps something learned about the target. With a technology of the closed lists, it joins the stack.
func (r *Run) Fact(kind, value string, evidence []string, technology string) {
	fact := Fact{Kind: kind, Value: observed.Cut(r.Client.Clean(value), 300), Evidence: append([]string{}, first(evidence, 3)...)}
	if technology != "" {
		declared := r.Declared[technology]
		fact.Technology, fact.Declared = &technology, &declared
		if _, found := r.Discovered[technology]; !declared && !found {
			r.Discovered[technology] = first(evidence, 3)
		}
	}
	r.Facts = append(r.Facts, fact)
}

func (r *Run) record(seen observed.Seen) (string, observed.Object) {
	if !seen.Said() {
		return "", nil
	}
	return observed.Cut(r.Client.Clean(seen.String()), 900), seen.Record(r.Client.Clean)
}

// Verdict keeps one check. ok: the defense held. grants: what an attacker gains when it did not. A
// capability is attached only when the failure is proven or a signal: a posture or a declared setting
// proves no foothold, so it grants nothing an attacker can use in a chain.
func (r *Run) Verdict(group, key string, ok bool, seen observed.Seen, evidence []string, grants string) {
	name := r.Engine.Catalogue.Name(group, key)
	verdict := Verdict{Finding: group, Name: name, OK: ok, Evidence: append([]string{}, first(evidence, 4)...)}
	if !ok {
		verdict.Detail, verdict.Observed = r.record(seen)
		verdict.Proof = observed.ProofOf(string(seen.Code))
		if grants != "" && (verdict.Proof == "proven" || verdict.Proof == "signal") {
			r.Capabilities = append(r.Capabilities, Granted{grants, group, name, append([]string{}, first(evidence, 4)...)})
		}
	}
	r.Verdicts = append(r.Verdicts, verdict)
}

// Limit keeps something to look at that is not counted.
func (r *Run) Limit(group, key string, held bool, seen observed.Seen, evidence []string) {
	limit := Limit{Finding: group, Name: r.Engine.Catalogue.Name(group, key), Held: held, Evidence: append([]string{}, first(evidence, 4)...)}
	limit.Detail, limit.Observed = r.record(seen)
	r.Limits = append(r.Limits, limit)
}

// Selected reports whether a technology of the target calls for a check. A check no technology
// selects is played on every target.
func (r *Run) Selected(check *catalogue.Check) bool {
	return len(check.SelectedBy) == 0 || slices.ContainsFunc(check.SelectedBy, r.InStack)
}

func (r *Run) inLayers(layer string) bool { return slices.Contains(r.Layers, layer) }

func (r *Run) calledBy(check *catalogue.Check) []string {
	by := []string{}
	for _, technology := range check.SelectedBy {
		if r.InStack(technology) && !slices.Contains(by, technology) {
			by = append(by, technology)
		}
	}
	slices.Sort(by)
	return by
}

// Missing lists what a check needs that is not known.
// recover asks the target once more for a missing need it blocked. A brake that has since let go then
// restores it; a target still blocking leaves it blocked, and the check will say the target stopped.
func (r *Run) recover(missing []string) {
	for _, need := range missing {
		if r.Blocked[need] == "" || r.Recovered[need] || r.Engine.Recover[need] == nil {
			continue
		}
		r.Recovered[need] = true
		r.Engine.Recover[need](r) // sends through the client: a block or a stop leaves the need as it was
	}
}

func (r *Run) anyBlocked(needs []string) bool {
	for _, need := range needs {
		if r.Blocked[need] != "" {
			return true
		}
	}
	return false
}

// FrontBlock says a read was stopped by a front that is blocking the caller, not answered by the
// application. A 403 or 429 is ambiguous on its own, because an application guards a route with a 403
// too; the brake tells them apart: a front penalising a burst returns a run of them, so the streak has
// reached the brake's first step, while an application that guards one route answers the others.
func (r *Run) FrontBlock(status int) bool {
	return blocked(status) && r.Client.streak >= brakeRule.Slow
}

// RecoverBlocked is a late pass, after the checks stage. The in-loop recover asks again the moment a
// dependent check is reached, which on a front that penalises a burst is still inside the penalty. This
// pass asks once more now, when the target has had the whole campaign to let a rate penalty go, and
// replays the checks a restored need was stopping. A need still blocked stays a stated stop that a
// resume replays; a need with no recoverer was already written as a stop and is left to the resume.
func (r *Run) RecoverBlocked(say func(string)) {
	restored := map[string]bool{}
	for need := range r.Blocked {
		if r.Engine.Recover[need] != nil {
			delete(r.Recovered, need)
			r.recover([]string{need})
			if r.Has(need) {
				restored[need] = true
			}
		}
	}
	if len(restored) == 0 {
		return
	}
	for _, entry := range r.Engine.Entries {
		if !r.inLayers(entry.Layer) || entry.Stage != "checks" || entry.Play == nil {
			continue
		}
		var step *Step
		for _, s := range r.Plan {
			if s.Check == entry.ID {
				step = s
				break
			}
		}
		if step == nil || step.State != StateSkipped {
			continue
		}
		touches := false
		for _, need := range entry.Needs {
			if restored[need] {
				touches = true
			}
		}
		if !touches || len(r.Missing(entry.Check)) > 0 {
			continue
		}
		say("   " + entry.ID + " (played after the target let go)")
		step.State, step.Reason = StatePlayed, ""
		if err := entry.Play(r); err != nil {
			var braked *ErrBraked
			if errors.As(err, &braked) {
				step.State, step.Reason = StateSkipped, ReasonStoppedByTarget
			} else {
				step.State, step.Reason = StateSkipped, ReasonOutOfScope
			}
		}
	}
}

func (r *Run) Missing(check *catalogue.Check) []string {
	missing := []string{}
	for _, need := range check.Needs {
		if !r.Has(need) {
			missing = append(missing, need)
		}
	}
	return missing
}

// PlayStage plays the checks of one stage. The engine leaves aside an optional check and one no
// technology calls for, unless it was asked for (Forced). only: what is kept of the rest, when
// someone chose; nil when nobody did.
func (r *Run) PlayStage(stage string, only map[string]bool, say func(string), chosenBy string) {
	for _, entry := range r.Engine.Entries {
		if !r.inLayers(entry.Layer) || entry.Stage != stage {
			continue
		}
		asked := r.Forced[entry.ID]
		step := &Step{Check: entry.ID, Group: entry.Group, Layer: entry.Layer, State: StatePlayed, SelectedBy: r.calledBy(entry.Check), By: "engine"}
		if asked != "" {
			step.By = asked
		}
		r.Plan = append(r.Plan, step)
		switch {
		case asked == "" && entry.Optional:
			step.State, step.Reason = StateSkipped, ReasonOptional
		case asked == "" && !r.Selected(entry.Check):
			step.State, step.Reason = StateSkipped, ReasonNotInContext
		case only != nil && !only[entry.ID]:
			step.State, step.Reason, step.By = StateSkipped, ReasonNotChosen, chosenBy
		default:
			missing := r.Missing(entry.Check)
			if len(missing) > 0 {
				r.recover(missing) // a need lost to a block may be read again now
				missing = r.Missing(entry.Check)
			}
			if len(missing) > 0 {
				// A need the target blocked is a stop to state, not a silent skip: resume replays it.
				if r.anyBlocked(missing) {
					step.State, step.Reason = StateSkipped, ReasonStoppedByTarget
				} else {
					step.State, step.Reason = StateSkipped, reasonNeeds+strings.Join(missing, ",")
				}
			} else if entry.Play == nil {
				step.State, step.Reason = StateSkipped, ReasonNotPorted
			}
		}
		if step.State == StateSkipped {
			continue
		}
		say("   " + entry.ID)
		if err := entry.Play(r); err != nil {
			var braked *ErrBraked
			if errors.As(err, &braked) {
				step.State, step.Reason = StateSkipped, ReasonStoppedByTarget
				say(fmt.Sprintf("   %s: not played, the target stopped the caller", entry.ID))
			} else {
				step.State, step.Reason = StateSkipped, ReasonOutOfScope
				say(fmt.Sprintf("   %s: not played, outside the declared addresses: %s", entry.ID, r.Client.Clean(err.Error())))
			}
		}
	}
}

// Result is the file a campaign writes.
type Result struct {
	Kind            string           `json:"kind"`
	Target          ResultTarget     `json:"target"`
	Steering        string           `json:"steering"`
	Layers          []string         `json:"layers"`
	Passed          int              `json:"passed"`
	Total           int              `json:"total"`
	Proof           map[string]int   `json:"proof"`
	Coverage        Coverage         `json:"coverage"`
	Verdicts        []Verdict        `json:"verdicts"`
	Limits          []Limit          `json:"limits"`
	Plan            []*Step          `json:"plan"`
	Stack           ResultStack      `json:"stack"`
	Facts           []Fact           `json:"facts"`
	Notes           []Note           `json:"notes"`
	Capabilities    []Granted        `json:"capabilities"`
	Chains          []Path           `json:"chains"`
	Decisions       []map[string]any `json:"decisions"`
	Profile         Profile          `json:"profile"`
	Journal         []JournalEvent   `json:"journal"`
	Requests        int              `json:"requests"`
	Evidence        []Exchange       `json:"evidence"`
	StartedAt       string           `json:"startedAt"`
	DurationSeconds int              `json:"durationSeconds"`
	RetestOf        string           `json:"retestOf,omitempty"`
	Retest          *Retest          `json:"retest,omitempty"`
	ResumeOf        string           `json:"resumeOf,omitempty"`
	Resume          *Resume          `json:"resume,omitempty"`
}

// ResultTarget names the target of a result.
type ResultTarget struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
}

// ResultStack is what the target is made of: what the person said, and what was found.
type ResultStack struct {
	Declared   []string `json:"declared"`
	Discovered []string `json:"discovered"`
}

// Coverage is what was played of what applied to the target: a check blocked by a missing input, left
// outside the scope, not chosen, or not ported to this engine, counts as applicable but not played.
type Coverage struct {
	Played     int `json:"played"`
	Applicable int `json:"applicable"`
}

// Result builds the file of the campaign.
func (r *Run) Result(steering string) *Result {
	r.settle()
	passed := 0
	proof := map[string]int{"proven": 0, "signal": 0, "declared": 0, "present": 0}
	for _, verdict := range r.Verdicts {
		if verdict.OK {
			passed++
		} else {
			proof[verdict.Proof]++
		}
	}
	played, applicable := 0, 0
	for _, step := range r.Plan {
		switch {
		case step.State == StatePlayed:
			played++
			applicable++
		case strings.HasPrefix(step.Reason, reasonNeeds), step.Reason == ReasonOutOfScope,
			step.Reason == ReasonNotChosen, step.Reason == ReasonNotPorted, step.Reason == ReasonStoppedByTarget:
			applicable++
		}
	}
	declared, discovered := []string{}, []string{}
	for technology := range r.Declared {
		declared = append(declared, technology)
	}
	for technology := range r.Discovered {
		discovered = append(discovered, technology)
	}
	slices.Sort(declared)
	slices.Sort(discovered)
	return &Result{Kind: "campaign",
		Target:   ResultTarget{r.Target.Text("id"), r.Target.Text("name"), r.Target.Text("environment")},
		Steering: steering, Layers: r.Layers, Passed: passed, Total: len(r.Verdicts),
		Proof: proof, Coverage: Coverage{played, applicable},
		Verdicts: r.Verdicts, Limits: r.Limits, Plan: r.Plan, Stack: ResultStack{declared, discovered},
		Facts: r.Facts, Notes: r.Notes, Capabilities: r.Capabilities, Chains: r.Chains(), Decisions: r.Decisions,
		Profile:  r.profile(),
		Journal:  r.journal(),
		Requests: len(r.Client.Evidence), Evidence: r.Client.Evidence,
		StartedAt:       r.started.UTC().Format("2006-01-02T15:04:05Z"),
		DurationSeconds: int(time.Since(r.started).Round(time.Second).Seconds())}
}
