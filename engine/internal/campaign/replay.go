package campaign

import "github.com/HamzaAtig/Octroi/engine/internal/observed"

// Shot names one exchange as a verdict does: its id in the record, and the status, the size and the
// digest of what came back. With the request the record keeps, it is what an auditor needs to play it
// again and compare.
func Shot(answer *Answer) observed.Tag {
	return observed.L(observed.LabelExchange, observed.V("id", answer.Evidence), observed.V("status", answer.Status),
		observed.V("bytes", answer.Size), observed.V("sha256", answer.Digest))
}

// Played are the values that make a failure replayable: the control, the attack, and the variant that
// was played. Each is an answer, a name already built, or nil when the check has none.
func Played(control, attack, variant any) []observed.Pair {
	out := []observed.Pair{}
	for _, one := range []struct {
		name  observed.Name
		value any
	}{{observed.NameControl, control}, {observed.NameAttack, attack}} {
		switch v := one.value.(type) {
		case *Answer:
			if v != nil {
				out = append(out, observed.V(one.name, Shot(v)))
			}
		case observed.Tag:
			out = append(out, observed.V(one.name, v))
		}
	}
	if variant != nil {
		out = append(out, observed.V(observed.NameVariant, variant))
	}
	return out
}
