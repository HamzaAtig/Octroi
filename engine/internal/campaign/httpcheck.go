package campaign

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/HamzaAtig/Octroi/engine/internal/catalogue"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
	"github.com/HamzaAtig/Octroi/engine/internal/secrets"
)

type pathAnswer struct {
	path   string
	answer *Answer
}

func headerHolds(answer *Answer, header string, contains, lacks *string) bool {
	value := strings.ToLower(answer.Header(header))
	if lacks != nil {
		return !strings.Contains(value, strings.ToLower(*lacks))
	}
	if value == "" {
		return false
	}
	return contains == nil || strings.Contains(value, strings.ToLower(*contains))
}

// counts reports whether an answer is the thing looked for: it holds the expected word and not
// the excluded one. A page that answers 200 to everything does not count.
func counts(body string, spot catalogue.Spot) bool {
	body = strings.ToLower(body)
	return strings.Contains(body, strings.ToLower(spot.Has)) && !(spot.Not != "" && strings.Contains(body, strings.ToLower(spot.Not)))
}

func joinPath(base, path string) string {
	if path == "" {
		return base
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}

// httpPlay is the function the engine plays for one check described as data.
func httpPlay(check *catalogue.Check) Play {
	request, group := check.Request, check.Group
	headers := []Header{}
	for name, value := range request.Headers {
		headers = append(headers, Header{name, value})
	}
	slices.SortFunc(headers, func(a, b Header) int { return strings.Compare(a.Name, b.Name) })
	return func(run *Run) error {
		base := run.Text(request.At)
		secure := strings.HasPrefix(strings.ToLower(base), "https")
		send := func(path string) (*Answer, error) {
			return run.Client.Send(Request{Method: request.Method, URL: joinPath(base, path), Headers: headers, Note: request.Note})
		}
		var answer *Answer
		answers, words := []pathAnswer{}, map[string]catalogue.Spot{}
		if request.Several() {
			// A check played on request, out of its context, tries every technology it knows.
			techs := []string{}
			_, forced := run.Forced[check.ID]
			for _, tech := range request.PathsBy.Keys {
				if run.InStack(tech) {
					techs = append(techs, tech)
				}
			}
			if len(techs) == 0 && forced {
				techs = slices.Clone(request.PathsBy.Keys)
			}
			slices.Sort(techs)
			spots := []catalogue.Spot{}
			if request.Paths != nil {
				spots = append(spots, *request.Paths...)
			}
			for _, tech := range techs {
				spots = append(spots, request.PathsBy.At[tech]...)
			}
			// A decoy answers on purpose and tells its owner who opened it: it is neither opened nor judged.
			decoys := []string{}
			for _, path := range run.Target.Lines("decoyPaths") {
				decoys = append(decoys, joinPath(base, path))
			}
			for _, spot := range spots {
				if _, read := words[spot.Path]; read {
					continue // two technologies may name the same path: it is read once
				}
				if slices.Contains(decoys, joinPath(base, spot.Path)) {
					continue
				}
				got, err := send(spot.Path)
				if err != nil {
					continue
				}
				answers = append(answers, pathAnswer{spot.Path, got})
				words[spot.Path] = spot
			}
			if len(answers) == 0 {
				return nil // no path for what this target is made of: nothing was read, nothing is said
			}
			if check.Unreachable != nil && !slices.ContainsFunc(answers, func(a pathAnswer) bool { return a.answer.Status != 0 }) {
				run.Limit(group, *check.Unreachable, false,
					observed.Saw(observed.Unreachable, observed.V(observed.NameError, answers[0].answer.Body)), []string{answers[0].answer.Evidence})
				return nil
			}
		} else {
			path := ""
			if request.Path != nil {
				path = *request.Path
			}
			got, err := send(path)
			if err != nil {
				return err
			}
			answer, answers = got, []pathAnswer{{"", got}}
			if got.Status == 0 && check.Unreachable != nil {
				run.Limit(group, *check.Unreachable, false,
					observed.Saw(observed.Unreachable, observed.V(observed.NameError, got.Body)), []string{got.Evidence})
				return nil
			}
		}
		var absent *Answer // the answer to an address that does not exist, asked when needed
		asked := false
		for i := range check.Rules {
			rule := &check.Rules[i]
			if rule.When != nil && (*rule.When == "https") != secure {
				continue
			}
			shown := []string{}
			for _, one := range answers {
				shown = append(shown, one.answer.Evidence)
			}
			var (
				ok       bool
				values   []observed.Pair
				fallback observed.Code
				hits     []any // the answers that made a rule on several paths fail
				kinds    []any // the kinds of secret the files that answered hold, when the rule screens them
			)
			switch {
			case rule.Header != nil:
				ok = headerHolds(answer, *rule.Header, rule.Contains, rule.Lacks)
				value := answer.Header(*rule.Header)
				if value == "" {
					value = "absent"
				}
				values = []observed.Pair{observed.V(observed.NameHeader, *rule.Header), observed.V(observed.NameValue, value)}
				fallback = observed.HeaderSeen
			case rule.Any != nil:
				ok = slices.ContainsFunc(rule.Any, func(c catalogue.Condition) bool { return headerHolds(answer, c.Header, c.Contains, c.Lacks) })
			case rule.StatusIs != nil || rule.StatusNot != nil:
				status := 0
				if answer != nil {
					status = answer.Status
				}
				// A 2xx that holds a refusal the target declares is a refusal, whatever its status says.
				read := status
				if run.Declined(answer) {
					read = 403
				}
				if rule.StatusIs != nil {
					ok = rule.StatusIs.Holds(read)
				} else {
					ok = !rule.StatusNot.Holds(read)
				}
				values = []observed.Pair{observed.V(observed.NameStatus, status), observed.V(observed.NameMethod, request.Method)}
				fallback = observed.StatusReceived
			case rule.BodyLacks != nil:
				body := ""
				if answer != nil {
					body = answer.Body
				}
				ok = !strings.Contains(strings.ToLower(body), strings.ToLower(*rule.BodyLacks))
				fallback = observed.WordFound
			case rule.NoKey != nil:
				// A refusal reads as nothing listed, whatever its status says.
				listed := []string{}
				if answer != nil && answer.Status/100 == 2 && !run.Declined(answer) {
					listed = listedKeys(answer.Body, *rule.Under, rule.NoKey)
				}
				ok = len(listed) == 0
				if !ok {
					values = []observed.Pair{observed.V(observed.NameListed, listed)}
				}
				fallback = observed.KeysListed
			case rule.NoAnswer != nil:
				found := []pathAnswer{}
				wordless := false
				for _, one := range answers {
					if rule.NoAnswer.Holds(one.answer.Status) && counts(one.answer.Body, words[one.path]) {
						found = append(found, one)
						wordless = wordless || words[one.path].Has == ""
					}
				}
				// A path with no word to look for proves nothing on a server that answers any address. One
				// address that does not exist is asked, once, when such a path answered.
				if wordless && !asked {
					asked = true
					got, err := run.Client.Send(Request{Method: request.Method, URL: joinPath(base, "/"+randomHex(8)), Headers: headers,
						Note: "an address that does not exist (control)"})
					if err == nil {
						absent = got
					}
				}
				if wordless && absent != nil && rule.NoAnswer.Holds(absent.Status) {
					name := rule.Key
					if name == nil {
						name = rule.Limit
					}
					run.Limit(group, *name, false, observed.Saw(observed.CatchAllServer, observed.V(observed.NameStatus, absent.Status)), []string{absent.Evidence})
					found = slices.DeleteFunc(found, func(one pathAnswer) bool { return words[one.path].Has == "" })
					if len(found) == 0 {
						continue // nothing left to judge: the limit says why
					}
				}
				answered := observed.Counted{}
				// What answered, or what was read when nothing did: a held verdict shows what it rests on.
				if len(found) > 0 {
					shown = []string{}
				}
				for _, one := range found {
					answered = append(answered, observed.Entry{Key: one.path, Value: one.answer.Status})
					shown = append(shown, one.answer.Evidence)
					if len(hits) < 4 {
						hits = append(hits, Shot(one.answer))
					}
				}
				ok = len(answered) == 0
				if !ok {
					values = []observed.Pair{observed.V(observed.NamePaths, answered)}
				}
				fallback = observed.PathsAnswer
				if !ok && rule.Secret != "" {
					// What a served file holds, by kind. The value is read here and kept nowhere.
					held := map[string]bool{}
					for _, one := range found {
						for _, kind := range secrets.KindsIn(one.answer.Body) {
							held[kind] = true
						}
					}
					for _, kind := range secrets.Kinds() {
						if held[kind] {
							kinds = append(kinds, observed.L(observed.Label("SECRET_"+strings.ToUpper(strings.ReplaceAll(kind, "-", "_")))))
						}
					}
				}
			}
			code := observed.Code(rule.Held)
			if !ok {
				code = observed.Code(rule.Failed)
			}
			if code == "" {
				code = fallback
			}
			if len(kinds) > 0 {
				code = observed.Code(rule.Secret)
				values = append(values, observed.V(observed.NameSecrets, kinds))
			}
			if !ok && observed.Replayable(string(code)) {
				// What was read, so it can be read again: each answer that made the rule fail.
				if rule.NoAnswer != nil {
					values = append(values, observed.V(observed.NameAttack, hits))
				} else if answer != nil {
					values = append(values, observed.V(observed.NameAttack, Shot(answer)))
				}
			}
			seen := observed.Seen{}
			if code != "" {
				seen = observed.Saw(code, values...)
			}
			if rule.Limit != nil {
				run.Limit(group, *rule.Limit, ok, seen, shown)
			} else {
				run.Verdict(group, *rule.Key, ok, seen, shown, rule.Grants)
			}
		}
		return nil
	}
}

// IsOutOfScope reports whether an error is a request the scope refused.
func IsOutOfScope(err error) bool {
	var out *ErrOutOfScope
	return errors.As(err, &out)
}

// randomHex is a random name for an address that does not exist.
func randomHex(bytes int) string {
	raw := make([]byte, bytes)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// listedKeys gives the keys of the list that a JSON answer holds in its object `under`, in the order of the list.
func listedKeys(body, under string, keys []string) []string {
	found := []string{}
	var index map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &index) != nil {
		return found
	}
	var inside map[string]json.RawMessage
	if json.Unmarshal(index[under], &inside) != nil {
		return found
	}
	for _, key := range keys {
		if _, ok := inside[key]; ok {
			found = append(found, key)
		}
	}
	return found
}
