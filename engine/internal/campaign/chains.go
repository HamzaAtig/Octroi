package campaign

import (
	"slices"
	"strings"
)

// A chain is an attack path: a sequence of links, each a capability a failed check granted. A link
// is reached only when the link before it was granted, so a chain goes exactly as far as the
// failures let it, and stops at the first defense that held.
//
// Nothing is sent here. The checks already ran and wrote their capabilities; a chain reads that
// ledger and composes the paths. A model is never needed for this.

// The states of a link.
const (
	LinkReached  = "reached"  // the capability was granted (a check failed): the path goes on
	LinkHeld     = "held"     // the capability was not granted, and its check ran: the chain stops
	LinkUntested = "untested" // the check that would grant it was not played: the chain stops, the path is open
	LinkLater    = "later"    // beyond the stop: not looked at
)

// PathLink is one link of a path, with how far the campaign went on it.
type PathLink struct {
	Cap   string `json:"cap"`
	By    string `json:"by"`
	State string `json:"state"`
}

// Path is an attack path as one campaign read it.
type Path struct {
	ID        string     `json:"id"`
	Techs     []string   `json:"techs"`
	Links     []PathLink `json:"links"`
	Reached   int        `json:"reached"`
	Of        int        `json:"of"`
	Open      bool       `json:"open"`
	StoppedAt *int       `json:"stoppedAt"`
}

// Chains reads the paths from the ledger of the run. Each says how far it went and which link held.
func (r *Run) Chains() []Path {
	granted, judged := map[string]bool{}, []string{}
	for _, capability := range r.Capabilities {
		granted[capability.ID] = true
	}
	// A capability's check "ran" when its group produced any verdict in this campaign.
	for _, verdict := range r.Verdicts {
		judged = append(judged, verdict.Finding)
	}
	paths := []Path{}
	for _, chain := range r.Engine.Catalogue.Chains {
		if len(chain.Techs) > 0 && !slices.ContainsFunc(chain.Techs, r.InStack) {
			continue // not a path for this target
		}
		path := Path{ID: chain.ID, Techs: slices.Clone(chain.Techs), Links: []PathLink{}, Of: len(chain.Links)}
		advancing := true
		for index, link := range chain.Links {
			state := LinkLater
			switch {
			case !advancing:
			case granted[link.Cap]:
				state = LinkReached
				path.Reached++
			case slices.ContainsFunc(judged, func(group string) bool { return strings.HasPrefix(group, link.By) }):
				state, advancing, path.StoppedAt = LinkHeld, false, &index
			default:
				state, advancing, path.StoppedAt = LinkUntested, false, &index
			}
			path.Links = append(path.Links, PathLink{link.Cap, link.By, state})
		}
		path.Open = path.Reached == len(chain.Links)
		paths = append(paths, path)
	}
	return paths
}
