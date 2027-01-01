package catalogue

import (
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	data "github.com/HamzaAtig/Octroi/engine/engine"
)

func shipped(t *testing.T) *Catalogue {
	t.Helper()
	cat, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// The order the first engine plays the layers and the checks in. A campaign of this engine is
// compared with one of the first check by check (parity.py): the order is part of it.
func TestTheShippedPacksLoadInTheOrderTheyArePlayed(t *testing.T) {
	cat := shipped(t)
	if got := strings.Join(cat.Written(), " "); got != "survey identity server hosting application ai model front database" {
		t.Errorf("layers: %s", got)
	}
	if got := cat.Always(); !slices.Equal(got, []string{"survey"}) {
		t.Errorf("always: %v", got)
	}
	ordered := cat.Ordered()
	ids := make([]string, len(ordered))
	for i, check := range ordered {
		ids[i] = check.ID
	}
	if len(ids) != 44 || ids[0] != "survey.banner" || ids[2] != "identity.entry" || ids[19] != "server.headers" || ids[43] != "database.store" {
		t.Errorf("checks: %v", ids)
	}
	if len(cat.Groups.Keys) != 40 || len(cat.Technologies) != 55 || len(cat.Capabilities.Keys) != 21 || len(cat.Chains) != 10 {
		t.Errorf("%d groups, %d technologies, %d capabilities, %d chains", len(cat.Groups.Keys), len(cat.Technologies), len(cat.Capabilities.Keys), len(cat.Chains))
	}
	if cat.Name("srv.headers", "nosniff") == "" || cat.Name("srv.headers", "nobody") != "" || cat.Name("survey.banner", "reachable") == "" {
		t.Error("the name of a verdict comes from its group")
	}
}

// A check written as data reads: no method that writes, no credential, in any shipped pack.
func TestADataCheckOnlyReads(t *testing.T) {
	for _, check := range shipped(t).Checks {
		if check.Kind != "http" {
			continue
		}
		if !slices.Contains(Methods, check.Request.Method) {
			t.Errorf("%s: %s", check.ID, check.Request.Method)
		}
		for name := range check.Request.Headers {
			if slices.Contains(noHeader, name) {
				t.Errorf("%s sends %s", check.ID, name)
			}
		}
	}
}

// change returns the shipped packs with one of them rewritten.
func change(t *testing.T, name string, rewrite func(pack map[string]any)) fs.FS {
	t.Helper()
	files := fstest.MapFS{}
	entries, _ := fs.ReadDir(data.Files, "packs")
	for _, entry := range entries {
		raw, _ := fs.ReadFile(data.Files, "packs/"+entry.Name())
		if entry.Name() == name {
			var pack map[string]any
			if err := json.Unmarshal(raw, &pack); err != nil {
				t.Fatal(err)
			}
			rewrite(pack)
			raw, _ = json.Marshal(pack)
		}
		files["packs/"+entry.Name()] = &fstest.MapFile{Data: raw}
	}
	return files
}

func check(pack map[string]any, id string) map[string]any {
	for _, one := range pack["checks"].([]any) {
		if one.(map[string]any)["id"] == id {
			return one.(map[string]any)
		}
	}
	panic("no check " + id)
}

func rule(pack map[string]any, id string, index int) map[string]any {
	return check(pack, id)["rules"].([]any)[index].(map[string]any)
}

// A pack that breaks the shape stops the load, with the place of the fault. Nothing is guessed.
func TestABrokenPackStopsTheLoad(t *testing.T) {
	cases := []struct {
		name, file, says string
		rewrite          func(pack map[string]any)
	}{
		{"a key the engine does not know", "02-server.json", "unknown field", func(p map[string]any) { p["extra"] = 1 }},
		{"a key a check does not know", "02-server.json", "unknown field", func(p map[string]any) { check(p, "server.methods")["retries"] = 3 }},
		{"a method that writes", "02-server.json", "method must be one of", func(p map[string]any) {
			check(p, "server.methods")["request"].(map[string]any)["method"] = "POST"
		}},
		{"a credential in a data check", "03-front.json", "sends no credential", func(p map[string]any) {
			check(p, "front.host")["request"].(map[string]any)["headers"] = map[string]any{"authorization": "Bearer x"}
		}},
		{"a header not in lower case", "03-front.json", "lower case", func(p map[string]any) {
			check(p, "front.host")["request"].(map[string]any)["headers"] = map[string]any{"X-Forwarded-Host": "a.invalid"}
		}},
		{"an observation that is not of the closed list", "02-server.json", "closed list of observations", func(p map[string]any) {
			rule(p, "server.headers", 3)["failed"] = "The frame rule is missing"
		}},
		{"two conditions in one rule", "02-server.json", "one condition among", func(p map[string]any) {
			rule(p, "server.headers", 0)["statusIs"] = "2xx"
		}},
		{"a verdict with no text in its group", "02-server.json", "has its text in the group", func(p map[string]any) {
			rule(p, "server.headers", 0)["key"] = "unnamed"
		}},
		{"a status that is not one", "02-server.json", "a status is a class", func(p map[string]any) {
			rule(p, "server.methods", 0)["statusNot"] = "6xx"
		}},
		{"a path that does not start at the root", "01-hosting.json", "a path starts with /", func(p map[string]any) {
			check(p, "hosting.files.env")["request"].(map[string]any)["paths"] = []any{".env"}
		}},
		{"a request to an address the check does not need", "02-server.json", "one of the needs", func(p map[string]any) {
			check(p, "server.methods")["request"].(map[string]any)["at"] = "issuer"
		}},
		{"a request in a check of kind code", "00-survey.json", "belong to the http kind", func(p map[string]any) {
			check(p, "survey.banner")["unreachable"] = "reachable"
		}},
		{"a check written twice", "02-server.json", "written twice", func(p map[string]any) {
			p["checks"] = append(p["checks"].([]any), check(p, "server.methods"))
		}},
		{"a group of another layer", "02-server.json", "a group of its layer", func(p map[string]any) {
			check(p, "server.methods")["group"] = "survey.banner"
		}},
		{"a technology nobody wrote", "02-server.json", "unknown technology", func(p map[string]any) {
			check(p, "server.methods")["selectedBy"] = []any{"cobol"}
		}},
		{"a text in one language", "02-server.json", "a text in en and fr", func(p map[string]any) {
			p["groups"].(map[string]any)["srv.methods"].(map[string]any)["fix"] = map[string]any{"en": "Refuse TRACE."}
		}},
		{"a severity that is not one", "02-server.json", "a severity among", func(p map[string]any) {
			p["groups"].(map[string]any)["srv.methods"].(map[string]any)["severity"] = "urgent"
		}},
		{"a framework entry nobody checked", "02-server.json", "only entries of frameworks.json", func(p map[string]any) {
			p["groups"].(map[string]any)["srv.methods"].(map[string]any)["maps"] = map[string]any{"cwe": []any{"CWE-0"}}
		}},
		{"a source that is not cited", "02-server.json", "among the references", func(p map[string]any) {
			p["groups"].(map[string]any)["srv.methods"].(map[string]any)["read"] = []any{"nowhere"}
		}},
		{"a group with no check", "02-server.json", "a text and no check", func(p map[string]any) {
			checks := p["checks"].([]any)
			p["checks"] = slices.DeleteFunc(checks, func(c any) bool { return c.(map[string]any)["id"] == "server.methods" })
		}},
		{"a chain that names no capability of the packs", "04-identity.json", "unknown capability", func(p map[string]any) {
			p["chains"].([]any)[0].(map[string]any)["links"].([]any)[0].(map[string]any)["cap"] = "fly"
		}},
		{"a pack read twice", "02-server.json", "is read twice", func(p map[string]any) { p["pack"] = "survey" }},
	}
	for _, one := range cases {
		t.Run(one.name, func(t *testing.T) {
			_, err := LoadFrom(data.Files, "frameworks.json", Source{change(t, one.file, one.rewrite), "packs"})
			var fault *Error
			if !errors.As(err, &fault) || !strings.Contains(err.Error(), one.says) {
				t.Fatalf("want a fault that says %q, got %v", one.says, err)
			}
		})
	}
}

// A pack added beside those of the engine joins the catalogue, and cannot rewrite what is there.
func TestAPackIsAddedWithoutTouchingTheEngine(t *testing.T) {
	added := fstest.MapFS{"90-more.json": &fstest.MapFile{Data: []byte(`{"pack": "more", "layer": {"id": "server"},
	 "technologies": [{"id": "caddy", "label": "Caddy", "adds": {"en": "Its admin API.", "fr": "Son API d'administration."}}],
	 "references": {"MORE": {"title": "A source", "url": "https://example.org/"}},
	 "groups": {"srv.caddy": {"severity": "medium", "family": "platform", "read": ["MORE"],
	   "title": {"en": "Admin API", "fr": "API d'administration"}, "goal": {"en": "g", "fr": "g"}, "how": {"en": "h", "fr": "h"},
	   "attack": {"en": "a", "fr": "a"}, "control": {"en": "c", "fr": "c"}, "fix": {"en": "f", "fr": "f"},
	   "checks": {"closed": {"en": "the admin API does not answer", "fr": "l'API d'administration ne répond pas"}}}},
	 "checks": [{"id": "server.caddy", "group": "srv.caddy", "needs": ["root"], "selectedBy": ["caddy"], "kind": "http",
	   "request": {"method": "GET", "at": "root", "paths": ["/config/"]},
	   "rules": [{"key": "closed", "noAnswer": "2xx", "held": "NOTHING_ANSWERS", "failed": "PATHS_ANSWER"}]}]}`)}}
	cat, err := LoadFrom(data.Files, "frameworks.json", Shipped(), Source{added, "."})
	if err != nil {
		t.Fatal(err)
	}
	ordered := cat.Ordered()
	at := slices.IndexFunc(ordered, func(c *Check) bool { return c.ID == "server.caddy" })
	if len(ordered) != 45 || at < 0 || ordered[at-1].ID != "server.manage" {
		t.Errorf("the added check is played with its layer, after the checks of the engine: %d", at)
	}
	if _, err := LoadFrom(data.Files, "frameworks.json", Shipped(), Source{change(t, "02-server.json", func(map[string]any) {}), "packs"}); err == nil {
		t.Error("the same pack twice must stop the load")
	}
}
