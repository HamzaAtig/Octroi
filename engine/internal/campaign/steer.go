package campaign

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Who decides what is played. The engine plays its own selection in the three modes. A person may
// narrow it or add to it (human), a model may add to it (llm). Nobody adds a check the packs lack.
var Steerings = []string{"pseudo", "human", "llm"}

// Candidate is a check of the plan a person confirms.
type Candidate struct {
	Check      string   `json:"check"`
	Group      string   `json:"group"`
	Layer      string   `json:"layer"`
	SelectedBy []string `json:"selectedBy"`
}

// Aside is a check the engine leaves aside and could still play, and why it is aside.
type Aside struct {
	Check      string   `json:"check"`
	Group      string   `json:"group"`
	Layer      string   `json:"layer"`
	Aside      string   `json:"aside"`
	Candidates []string `json:"candidates"`
}

// Candidates are the checks of the second stage that would play now: in context, and with their
// needs known. This is the plan a person confirms in the human mode.
func (r *Run) Candidates() []Candidate {
	rows := []Candidate{}
	for _, entry := range r.Engine.Entries {
		if !r.inLayers(entry.Layer) || entry.Stage != "checks" || entry.Optional || !r.Selected(entry.Check) || len(r.Missing(entry.Check)) > 0 {
			continue
		}
		if entry.Play == nil {
			continue // not ported: a person is not asked to choose a check this engine cannot play
		}
		rows = append(rows, Candidate{entry.ID, entry.Group, entry.Layer, r.calledBy(entry.Check)})
	}
	return rows
}

// Offer is what the engine leaves aside and could still play: the optional checks, and those no
// technology of the target calls for. A person or a model may ask for them. Their needs must be known.
func (r *Run) Offer() []Aside {
	rows := []Aside{}
	for _, entry := range r.Engine.Entries {
		if !r.inLayers(entry.Layer) || entry.Stage != "checks" {
			continue
		}
		aside := ""
		if entry.Optional {
			aside = ReasonOptional
		} else if !r.Selected(entry.Check) {
			aside = ReasonNotInContext
		}
		if aside == "" || len(r.Missing(entry.Check)) > 0 || entry.Play == nil {
			continue
		}
		rows = append(rows, Aside{entry.ID, entry.Group, entry.Layer, aside, append([]string{}, entry.SelectedBy...)})
	}
	return rows
}

// Choose applies the choice of a person to the plan they were shown, and returns the checks to play.
// A check that was not shown could not be chosen: it waits for what another check finds. It follows
// the rule of the engine, and is not written as left aside by the person.
func (r *Run) Choose(plan []Candidate, more []Aside, chosen []string) (only map[string]bool, kept, added int) {
	shown, offered, extra := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, row := range plan {
		shown[row.Check], offered[row.Check] = true, true
	}
	for _, row := range more {
		shown[row.Check], extra[row.Check] = true, true
	}
	only = map[string]bool{}
	for _, check := range chosen {
		if only[check] {
			continue
		}
		only[check] = true
		if extra[check] {
			r.Forced[check] = "human"
			added++
		}
		if offered[check] {
			kept++
		}
	}
	r.Decisions = append(r.Decisions, map[string]any{"actor": "human", "action": "choose", "offered": len(plan), "chosen": kept, "added": added})
	for _, entry := range r.Engine.Entries {
		if !shown[entry.ID] {
			only[entry.ID] = true
		}
	}
	return only, kept, added
}

// Failed names a check that failed in an earlier campaign.
type Failed struct {
	Finding string `json:"finding"`
	Name    string `json:"name"`
}

// Retest is what became of each check that had failed: fixed, still open, or not played this time.
type Retest struct {
	Fixed       []Failed `json:"fixed"`
	Open        []Failed `json:"open"`
	NotReplayed []Failed `json:"notReplayed"`
}

var runID = regexp.MustCompile(`^\d{8}-\d{6}$`)

// FailedBefore reads the checks that failed in an earlier campaign on the same target.
func FailedBefore(results, id, target string) ([]Failed, error) {
	if !runID.MatchString(id) {
		return nil, fmt.Errorf("retest names a run by its id")
	}
	raw, err := os.ReadFile(filepath.Join(results, id+"-campaign.json"))
	var old struct {
		Target   struct{ ID string }
		Verdicts []struct {
			Failed
			OK bool `json:"ok"`
		}
	}
	if err != nil || json.Unmarshal(raw, &old) != nil {
		return nil, fmt.Errorf("no campaign %s", id)
	}
	if old.Target.ID != target {
		return nil, fmt.Errorf("%s was played on another target", id)
	}
	failed := []Failed{}
	for _, verdict := range old.Verdicts {
		if !verdict.OK {
			failed = append(failed, verdict.Failed)
		}
	}
	return failed, nil
}

// RetestOf compares what had failed with the verdicts of this campaign.
func RetestOf(before []Failed, verdicts []Verdict) *Retest {
	now := map[Failed]bool{}
	for _, verdict := range verdicts {
		now[Failed{verdict.Finding, verdict.Name}] = verdict.OK
	}
	out := &Retest{[]Failed{}, []Failed{}, []Failed{}}
	for _, check := range before {
		switch ok, played := now[check]; {
		case !played:
			out.NotReplayed = append(out.NotReplayed, check)
		case ok:
			out.Fixed = append(out.Fixed, check)
		default:
			out.Open = append(out.Open, check)
		}
	}
	return out
}
