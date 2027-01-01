package campaign

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// A named launch profile. It is not a set of knobs: it is how hard a campaign may push one kind of
// target. prudent: a production-like bank environment, slow and capped low. standard: a
// pre-production. lab: the practice target, where speed is free. A target may override the rate
// (maxRate) or the cap (maxRequests); left empty, they come from the profile.
type profileBase struct {
	rate  float64
	cap   int
	brake bool
}

var profiles = map[string]profileBase{
	"prudent":  {1.0, 400, true},
	"standard": {3.0, 1500, true},
	"lab":      {20.0, 5000, false},
}

// Brake is the automatic brake. On a profile that enables it, a target that answers 403 or 429 again
// and again is not pushed: at Slow in a row the engine widens the gap, at Pause it waits once, at Stop
// it stops the campaign cleanly. It never insists. A run on the lab profile has no brake: the lab measures.
type Brake struct {
	Slow, Pause, Stop int
	SlowBy            float64
	PauseFor          time.Duration
}

var brakeRule = &Brake{Slow: 4, Pause: 7, Stop: blockedTail, SlowBy: 3.0, PauseFor: 2 * time.Second}

// JournalEvent is one line of what the campaign did, for a SOC to read alongside its own alerts.
type JournalEvent struct {
	At       string `json:"at"`
	Code     string `json:"code"`
	Streak   int    `json:"streak,omitempty"`
	Requests int    `json:"requests,omitempty"`
}

// ProfileOf is the profile a campaign runs under, and the rate and cap it resolves to. The name is
// the one the target declares, or the default for its environment (lab in test, standard otherwise).
func ProfileOf(target Target) (name string, rate float64, cap int) {
	name = strings.TrimSpace(target.Text("profile"))
	if _, ok := profiles[name]; !ok {
		if target.Text("environment") == "test" {
			name = "lab"
		} else {
			name = "standard"
		}
	}
	base := profiles[name]
	rate, cap = base.rate, base.cap
	if raw := strings.TrimSpace(target.Text("maxRate")); raw != "" {
		if value, err := strconv.ParseFloat(raw, 64); err == nil {
			rate = value
		}
	}
	if raw := strings.TrimSpace(target.Text("maxRequests")); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil {
			cap = max(1, min(100000, value))
		}
	}
	return name, math.Max(0.2, math.Min(50.0, rate)), cap
}

// instantLayouts are the shapes of an instant of the window, widest first. A value the console did
// not validate is read as no gate.
var instantLayouts = []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02 15:04"}

func instantOf(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(strings.Replace(raw, "Z", "+00:00", 1))
	for _, layout := range instantLayouts {
		if moment, err := time.Parse(layout, raw); err == nil {
			return moment, true
		}
		if moment, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
			return moment, true
		}
	}
	return time.Time{}, false
}

// WindowClosed says whether the declared window is closed now: "before" it opens, "after" it closes,
// or "" (open, or no window). The window is two instants, windowOpens and windowCloses, in ISO 8601.
func WindowClosed(target Target, now time.Time) string {
	for _, gate := range []struct{ field, side string }{{"windowOpens", "before"}, {"windowCloses", "after"}} {
		raw := strings.TrimSpace(target.Text(gate.field))
		if raw == "" {
			continue
		}
		moment, ok := instantOf(raw)
		if !ok {
			continue
		}
		if (gate.side == "before" && now.Before(moment)) || (gate.side == "after" && now.After(moment)) {
			return gate.side
		}
	}
	return ""
}

// Profile is the declared launch profile, as the report and the plan show it. rate and cap are what
// the engine applied; the rest is declared and never enforced on the target.
type Profile struct {
	Name          string           `json:"name"`
	Rate          float64          `json:"rate"`
	Cap           int              `json:"cap"`
	Window        ProfileWindow    `json:"window"`
	Source        string           `json:"source"`
	Authorization string           `json:"authorization"`
	Contact       string           `json:"contact"`
	Origin        string           `json:"origin"`
	Destructive   bool             `json:"destructive"`
	UserAgent     string           `json:"userAgent"`
	Brake         ProfileBrake     `json:"brake"`
	Accounts      []ProfileAccount `json:"accounts"`
}

type ProfileBrake struct {
	On     bool `json:"on"`
	StopAt int  `json:"stopAt"`
}

type ProfileWindow struct {
	Text   string `json:"text"`
	Opens  string `json:"opens"`
	Closes string `json:"closes"`
}

type ProfileAccount struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

// journal is a timestamped line of what the campaign did: when it started, each time the brake acted,
// when it ended. Engine actions, not the target's answers.
func (r *Run) journal() []JournalEvent {
	events := []JournalEvent{{At: r.started.UTC().Format("2006-01-02T15:04:05Z"), Code: "started"}}
	events = append(events, r.Client.brakeLog...)
	events = append(events, JournalEvent{At: time.Now().UTC().Format("2006-01-02T15:04:05Z"), Code: "finished", Requests: len(r.Client.Evidence)})
	return events
}

func (r *Run) profile() Profile {
	target := r.Target
	destructive, _ := target["destructive"].(bool)
	accounts := []ProfileAccount{}
	for _, account := range target.Accounts() {
		accounts = append(accounts, ProfileAccount{account.Name, account.Role})
	}
	return Profile{
		Name: r.ProfileName, Rate: math.Round(r.Client.Rate()*100) / 100, Cap: r.Client.limit,
		Window:        ProfileWindow{target.Text("window"), target.Text("windowOpens"), target.Text("windowCloses")},
		Source:        target.Text("testSource"),
		Authorization: target.Text("authorizationRef"), Contact: target.Text("contact"),
		Origin: target.Text("origin"), Destructive: destructive, UserAgent: userAgent,
		Brake:    ProfileBrake{On: r.BrakeOn, StopAt: brakeRule.Stop},
		Accounts: accounts,
	}
}
