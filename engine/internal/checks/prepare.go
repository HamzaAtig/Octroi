package checks

import (
	"slices"
	"strings"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
)

func bases(run *campaign.Run) []string {
	return append(run.Target.Lines("apiBase"), run.Target.Lines("appUrls")...)
}

// readBase names the address the survey reads: the declared API base, or the application address.
func readBase(run *campaign.Run) {
	if declared := bases(run); len(declared) > 0 {
		run.Known["base"] = declared[0]
		if paths := run.Target.Lines("probePath"); len(paths) > 0 {
			run.Known["base"] = campaign.Join(declared[0], paths[0])
		}
		run.Known["root"] = declared[0]
	}
}

// readBaseOnce names the address the server checks read: the same base the survey used. And the
// first https address the person declared: what the transport check reads.
func readBaseOnce(run *campaign.Run) {
	if !run.Has("base") {
		readBase(run)
	}
	for _, address := range bases(run) {
		if strings.HasPrefix(strings.ToLower(address), "https://") {
			run.Known["secure"] = address
			break
		}
	}
}

// readIdentity reads what the target says about its identity layer. No request is sent here.
func readIdentity(run *campaign.Run) {
	target, known := run.Target, run.Known
	if declared := bases(run); len(declared) > 0 {
		// The protected route is the one the person declares. The base of an application is often a public
		// page: read as a protected route, it would be a failure that is none.
		if paths := target.Lines("probePath"); len(paths) > 0 {
			known["route"] = campaign.Join(declared[0], paths[0])
		}
		// A decoy answers on purpose and tells its owner who opened it: it is neither opened nor judged.
		decoys := []string{}
		for _, path := range target.Lines("decoyPaths") {
			if route := campaign.Join(declared[0], path); !slices.Contains(decoys, route) {
				decoys = append(decoys, route)
			}
		}
		routes := func(field string) []string {
			kept := []string{}
			for _, path := range target.Lines(field) {
				if route := campaign.Join(declared[0], path); !slices.Contains(decoys, route) && len(kept) < 10 {
					kept = append(kept, route)
				}
			}
			return kept
		}
		known["admin_routes"], known["tenant_routes"] = routes("adminEndpoints"), routes("tenantPaths")
		slices.Sort(decoys)
		for _, route := range decoys {
			run.Fact("decoy_declared", route, nil, "")
		}
	}
	readAccounts(run)
	known["client"] = target.Text("clientId")
	known["redirect"] = ""
	if addresses := append(target.Lines("redirectUri"), target.Lines("appUrls")...); len(addresses) > 0 {
		known["redirect"] = addresses[0]
	}
	known["issuer_declared"] = strings.TrimSpace(target.Text("issuer"))
}

// readAccounts reads the tokens of the test accounts and the name of another tenant. Another layer
// that speaks with an account reads them the same way; what is already known is left as it is.
func readAccounts(run *campaign.Run) {
	known := run.Known
	for _, one := range []struct{ role, name string }{{"user", "token"}, {"other-app", "other_token"}, {"other-tenant", "tenant_token"}} {
		accounts := run.Target.Accounts()
		at := slices.IndexFunc(accounts, func(a campaign.Account) bool { return a.Role == one.role && a.SecretRef != "" })
		if _, read := known[one.name]; at < 0 || read || run.AccountsRead[one.name] {
			continue
		}
		run.AccountsRead[one.name] = true // a secret that cannot be read is said once
		account := accounts[at]
		value, problem := campaign.SecretOf(account.SecretRef)
		if problem != "" {
			run.Note(problem, account.Name)
			continue
		}
		known[one.name] = value
		who := account.Name
		if who == "" {
			who = one.role
		}
		run.Client.Hide(value, "token of "+who)
	}
	if _, read := known["other_tenant"]; !read {
		known["other_tenant"] = strings.TrimSpace(run.Target.Text("otherTenant"))
	}
}

// readAssistant reads what the target says about its assistant. No request is sent here.
func readAssistant(run *campaign.Run) {
	target, known := run.Target, run.Known
	declared := bases(run)
	for _, one := range []struct{ field, name string }{{"assistantPath", "assistant"}, {"ingestPath", "ingest"}} {
		if paths := target.Lines(one.field); len(declared) > 0 && len(paths) > 0 {
			known[one.name] = campaign.Join(declared[0], paths[0])
		}
	}
	refusals := []string{}
	for _, text := range strings.Split(target.Text("assistantRefusals"), "\n") {
		if text = strings.ToLower(strings.TrimSpace(text)); text != "" {
			refusals = append(refusals, text)
		}
	}
	known["refusals"] = refusals
	if reference := strings.TrimSpace(target.Text("probesRef")); reference != "" {
		found, problem := ReadProbes(reference)
		if problem != "" {
			run.Note(problem, "")
		} else if len(found) > 0 {
			known["probes"] = found
		}
	}
	readAccounts(run)
}
