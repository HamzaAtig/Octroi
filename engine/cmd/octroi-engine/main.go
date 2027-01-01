// Command octroi-engine plays the checks of the catalogue on one declared target and writes the result.
//
//	octroi-engine <targets.json> <target id> <results folder> [--layers identity] [--steering pseudo|human|llm]
//	                                                          [--retest <run id>] [--resume <run id>]
//
// It refuses to start unless the target names an address and the person confirmed the right to
// test it. Progress goes to stdout as "== step <name>" lines, so the console follows it.
//
// The port from the first engine goes on check by check. A check whose function is not written
// here yet is left aside and the plan says so (not_ported). The steering by a model is not here yet.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/catalogue"
	"github.com/HamzaAtig/Octroi/engine/internal/checks"
)

const usage = "Use: octroi-engine <targets.json> <target id> <results folder> [--layers a,b] [--steering pseudo|human|llm] [--retest <run id>] [--resume <run id>]"

var steps = []string{"scope", "discover", "checks", "report"}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func say(text string) { fmt.Println(text) }

func step(name string) { fmt.Println("== step " + name) }

// sources are the packs of the engine, then the folders named in LAB_PACKS: packs added without
// touching the engine.
func sources() []catalogue.Source {
	all := []catalogue.Source{catalogue.Shipped()}
	for _, folder := range filepath.SplitList(os.Getenv("LAB_PACKS")) {
		if folder != "" {
			all = append(all, catalogue.Source{Files: os.DirFS(folder), Dir: "."})
		}
	}
	return all
}

func load() (*campaign.Engine, error) {
	cat, err := catalogue.LoadFrom(catalogue.Shipped().Files, "frameworks.json", sources()...)
	if err != nil {
		return nil, err
	}
	return campaign.NewEngine(cat, checks.Functions(), checks.Prepare(), checks.Recover())
}

func run(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf(usage)
	}
	targetsPath, targetID, results := args[0], args[1], args[2]
	options := map[string]string{}
	for i := 3; i+1 < len(args); i += 2 {
		options[args[i]] = args[i+1]
	}
	engine, err := load()
	if err != nil {
		return err
	}
	cat := engine.Catalogue
	written, always := cat.Written(), cat.Always()
	layers := []string{}
	for _, layer := range written { // the campaign plays every written layer by default
		chosen := true
		if asked, ok := options["--layers"]; ok {
			chosen = slices.Contains(strings.Split(asked, ","), layer)
		}
		if chosen || slices.Contains(always, layer) {
			layers = append(layers, layer)
		}
	}
	steering := options["--steering"]
	if !slices.Contains(campaign.Steerings, steering) {
		steering = "pseudo"
	}
	target, err := readTarget(targetsPath, targetID)
	if err != nil {
		return err
	}

	say("== steps " + strings.Join(steps, ","))
	step("scope")
	if reason := campaign.Blocked(target); reason != "" {
		return fmt.Errorf("The campaign does not start: %s", reason)
	}
	retest, retesting := options["--retest"]
	var before []campaign.Failed
	if retesting {
		if before, err = campaign.FailedBefore(results, retest, targetID); err != nil {
			return fmt.Errorf("The campaign does not start: %w", err)
		}
	}
	resume, resuming := options["--resume"]
	var stopped map[string]bool
	if resuming {
		if stopped, err = campaign.StoppedBefore(results, resume, targetID); err != nil {
			return fmt.Errorf("The campaign does not start: %w", err)
		}
	}
	one := campaign.NewRun(engine, target, layers)
	say(fmt.Sprintf("Target: %s (%s). Layers: %s. Rate: %.1f requests a second at most.",
		target.Text("name"), target.Text("environment"), strings.Join(layers, ", "), one.Client.Rate()))
	for _, note := range one.Notes {
		say(fmt.Sprintf("   note: %s %s", note.Code, note.About))
	}

	step("discover")
	one.PlayStage("discover", nil, say, "human")
	if len(one.Discovered) > 0 {
		say("   found, not declared: " + strings.Join(one.Result(steering).Stack.Discovered, ", "))
	}
	var only map[string]bool
	chosenBy := "human"
	switch {
	case retesting:
		// A retest plays again the groups that failed, and nothing else: it answers one question.
		steering, chosenBy = "pseudo", "engine"
		groups := map[string]bool{}
		for _, check := range before {
			groups[check.Finding] = true
		}
		only = map[string]bool{}
		for _, entry := range engine.Entries {
			if groups[entry.Group] {
				only[entry.ID] = true
			}
		}
		one.Decisions = append(one.Decisions, map[string]any{"actor": "engine", "action": "retest", "of": retest, "offered": len(before)})
		say(fmt.Sprintf("   retest of %s: %d failed checks, in %d groups", retest, len(before), len(groups)))
	case resuming:
		// A resume plays again the groups the target stopped last time, and nothing already concluded.
		steering, chosenBy = "pseudo", "engine"
		only = map[string]bool{}
		for _, entry := range engine.Entries {
			if stopped[entry.Group] {
				only[entry.ID] = true
			}
		}
		one.Decisions = append(one.Decisions, map[string]any{"actor": "engine", "action": "resume", "of": resume, "offered": len(stopped)})
		say(fmt.Sprintf("   resume of %s: %d groups the target stopped last time", resume, len(stopped)))
	case steering == "human":
		if only, err = waitForPlan(one, results); err != nil {
			return err
		}
	case steering == "llm":
		// The model may only add to what the engine plays. Until its advisor is written here, the
		// campaign goes on as the engine alone plays it, and the trace says why.
		one.Decisions = append(one.Decisions, map[string]any{"actor": "llm", "action": "fallback", "offered": len(one.Offer()), "model": "", "reason": campaign.ReasonNotPorted})
		say("   the model added nothing (not_ported): the campaign goes on as the engine plays it")
	}

	step("checks")
	one.PlayStage("checks", only, say, chosenBy)
	one.RecoverBlocked(say) // a read a rate penalty blocked early is asked once more, now the penalty is past

	step("report")
	result := one.Result(steering)
	if retesting {
		result.RetestOf, result.Retest = retest, campaign.RetestOf(before, result.Verdicts)
	}
	if resuming {
		result.ResumeOf, result.Resume = resume, campaign.ResumeOf(stopped, result.Verdicts, result.Plan)
	}
	stamp := time.Now().Format("20060102-150405")
	if err := write(filepath.Join(results, stamp+"-campaign.json"), result); err != nil {
		return err
	}
	say(fmt.Sprintf("%d of %d checks held, %d requests sent.", result.Passed, result.Total, result.Requests))
	if left := engine.NotPorted(); len(left) > 0 {
		say(fmt.Sprintf("   %d checks of the catalogue are not played by this engine yet.", len(left)))
	}
	say("Written: results/" + stamp + "-campaign.json")
	say("== done 1")
	return nil
}

func readTarget(path, id string) (campaign.Target, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var targets []campaign.Target
	if err := json.Unmarshal(raw, &targets); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, target := range targets {
		if target.Text("id") == id {
			return target, nil
		}
	}
	return nil, fmt.Errorf("No target %s in %s", id, path)
}

// waitForPlan writes the plan, waits for the person to choose, and returns the checks to play.
// The console reads the plan file, shows it, and writes the decision to this process on one line.
func waitForPlan(one *campaign.Run, results string) (map[string]bool, error) {
	candidates, more := one.Candidates(), one.Offer()
	result := one.Result("human")
	plan := map[string]any{"target": one.Target.Text("id"), "layers": one.Layers,
		"technologies": map[string]any{"declared": result.Stack.Declared, "discovered": result.Stack.Discovered},
		"checks":       candidates, "offer": more}
	path := filepath.Join(results, "pending-plan.json")
	if err := write(path, plan); err != nil {
		return nil, err
	}
	say("== wait plan " + path)
	line, _ := bufio.NewReaderSize(os.Stdin, 1<<20).ReadString('\n') // blocks until the console sends the decision
	_ = os.Remove(path)
	if strings.TrimSpace(line) == "" { // no answer: play all
		return nil, nil
	}
	var decision struct {
		Checks []string `json:"checks"`
	}
	if err := json.Unmarshal([]byte(line), &decision); err != nil {
		return nil, fmt.Errorf("the decision is not JSON: %w", err)
	}
	only, kept, added := one.Choose(candidates, more, decision.Checks)
	text := fmt.Sprintf("   the operator chose %d of %d checks", kept, len(candidates))
	if added > 0 {
		text += fmt.Sprintf(", and added %d", added)
	}
	say(text)
	return only, nil
}

// write puts a value in a file as JSON, whole or not at all.
func write(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	file, err := os.Create(path + ".tmp")
	if err != nil {
		return err
	}
	enc := json.NewEncoder(file)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(value); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
