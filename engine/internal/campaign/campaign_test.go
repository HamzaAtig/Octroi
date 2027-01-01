package campaign

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/HamzaAtig/Octroi/engine/internal/catalogue"
)

func engine(t *testing.T, functions map[string]Play) *Engine {
	t.Helper()
	cat, err := catalogue.Load()
	if err != nil {
		t.Fatal(err)
	}
	built, err := NewEngine(cat, functions, map[string]func(*Run){"server": func(run *Run) {
		if bases := run.Target.Lines("apiBase"); len(bases) > 0 {
			run.Known["base"], run.Known["root"] = bases[0], bases[0]
		}
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func quiet(string) {}

func target(base string, stack ...string) Target {
	made := make([]any, len(stack))
	for i, technology := range stack {
		made[i] = technology
	}
	return Target{"id": "t1", "name": "A target", "environment": "test", "authorized": true, "apiBase": base, "maxRate": "50", "stack": made}
}

func TestTheScopeIsWhatWasDeclaredAndNothingElse(t *testing.T) {
	scope := NewScope(Target{"apiBase": "https://api.example.test/v1", "appUrls": "http://app.example.test:8080\nhttp://[::1]:9000/x",
		"hosts": "Bare.example.test", "ports": "8443, 9443", "services": []any{map[string]any{"kind": "model", "url": "http://model.example.test:11434"}}})
	allowed := []string{"https://api.example.test/other", "https://API.example.test:443/", "http://app.example.test:8080/a",
		"http://[::1]:9000/", "http://model.example.test:11434/api/tags", "https://bare.example.test:8443/", "http://bare.example.test:9443/"}
	refused := []string{"http://api.example.test/v1", "https://api.example.test:8443/", "http://app.example.test/", "https://evil.test/",
		"https://api.example.test.evil.test/", "https://bare.example.test/", "ftp://api.example.test/", "//api.example.test/", "", "https://api.example.test@evil.test/"}
	for _, address := range allowed {
		if !scope.Allows(address) {
			t.Errorf("declared, and refused: %s", address)
		}
	}
	for _, address := range refused {
		if scope.Allows(address) {
			t.Errorf("not declared, and allowed: %s", address)
		}
	}
	if NewScope(Target{}).Allows("http://127.0.0.1/") || !NewScope(Target{}).Empty() || scope.Empty() {
		t.Error("an empty scope allows nothing")
	}
	if !NewScope(Target{"hosts": "bare.test"}).Allows("http://bare.test:81/") {
		t.Error("a bare host with no port declared is open on every port")
	}
}

func TestACampaignStartsOnlyOnAnAuthorizedTestTarget(t *testing.T) {
	for want, change := range map[string]func(Target){"": func(Target) {}, "not_authorized": func(t Target) { t["authorized"] = "yes" },
		"environment": func(t Target) { t["environment"] = "production" }, "no_address": func(t Target) { t["apiBase"] = "" }} {
		one := target("http://127.0.0.1:1")
		change(one)
		if got := Blocked(one); got != want {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

func TestTheClientRecordsWithoutSecretsAndFollowsNothing(t *testing.T) {
	elsewhere := int32(0)
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { atomic.AddInt32(&elsewhere, 1) }))
	defer other.Close()
	var asked http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, other.URL+"/away", http.StatusFound)
		case "/binary":
			w.Write([]byte{'a', 0xE2, 0x82, 'b', 0xFF, 'c'})
		default:
			w.Header().Add("Set-Cookie", "SESSION=abcdef123456; HttpOnly")
			w.Header().Add("Set-Cookie", "theme=dark")
			w.Header().Set("Server", "practice ")
			w.Header().Set("X-Private", "not kept")
			fmt.Fprint(w, "hello\n\n  the-secret-value-1  password=hunter2hunter2 and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl ", strings.Repeat("x", 900))
		}
	}))
	defer server.Close()
	client := NewClient(NewScope(target(server.URL)), 1000)
	client.Hide("the-secret-value-1", "token of alice")
	client.Hide("short", "never hidden")

	answer, err := client.Send(Request{Method: "GET", URL: server.URL + "/page", Note: "a page",
		Headers: []Header{{"Authorization", "Bearer the-secret-value-1"}, {"x-forged", "built"}}, Shown: map[string]string{"x-forged": "<a forged token>"}})
	if err != nil || answer.Status != 200 || answer.Header("server") != "practice" || answer.Evidence != "e1" {
		t.Fatalf("answer: %+v %v", answer, err)
	}
	if asked.Get("User-Agent") != userAgent || asked.Get("Accept-Encoding") != "identity" {
		t.Errorf("sent: %v", asked)
	}
	record := client.Evidence[0]
	if record.Sent["Authorization"] != "Bearer <token of alice>" || record.Sent["x-forged"] != "<a forged token>" || len(record.Sent) != 2 {
		t.Errorf("what was sent: %v", record.Sent)
	}
	if record.Headers["set-cookie"] != "SESSION=<value>; HttpOnly\ntheme=<value>" || record.Headers["x-private"] != "" {
		t.Errorf("headers kept: %v", record.Headers)
	}
	if !strings.HasPrefix(record.Body, "hello <token of alice> password=<masked> and <token> xxx") || len(record.Body) != bodyKept {
		t.Errorf("body kept: %q", record.Body)
	}
	if !strings.Contains(answer.Body, "the-secret-value-1") {
		t.Error("the check itself reads the whole answer")
	}

	moved, _ := client.Send(Request{Method: "GET", URL: server.URL + "/moved"})
	if moved.Status != 302 || moved.Header("location") != other.URL+"/away" || atomic.LoadInt32(&elsewhere) != 0 {
		t.Errorf("a redirect is an answer to read, never a place to go: %d", moved.Status)
	}
	if _, err := client.Send(Request{Method: "GET", URL: other.URL + "/away"}); !IsOutOfScope(err) || atomic.LoadInt32(&elsewhere) != 0 {
		t.Errorf("an address nobody declared: %v", err)
	}
	binary, _ := client.Send(Request{Method: "GET", URL: server.URL + "/binary"})
	if binary.Body != "a\uFFFDb\uFFFDc" {
		t.Errorf("bytes that are not UTF-8: %q", binary.Body)
	}
	private, _ := client.Send(Request{Method: "POST", URL: server.URL + "/ask", Body: []byte("a text of the person"), Private: true})
	kept := client.Evidence[len(client.Evidence)-1]
	if private.Status != 200 || strings.Contains(kept.SentBody+kept.Body, "text of the person") || !strings.HasPrefix(kept.SentBody, "<not kept: 20 bytes, sha256 ") ||
		!strings.HasPrefix(kept.Body, "<not kept: ") {
		t.Errorf("a private exchange keeps sizes only: %q %q", kept.SentBody, kept.Body)
	}
	server.Close()
	silent, err := client.Send(Request{Method: "GET", URL: server.URL + "/page"})
	if err != nil || silent.Status != 0 || !strings.HasPrefix(silent.Body, "no answer: ") || strings.Contains(silent.Body, server.URL) {
		t.Errorf("a target that does not answer: %+v %v", silent, err)
	}
	client.limit = len(client.Evidence)
	if _, err := client.Send(Request{Method: "GET", URL: server.URL + "/page"}); !IsOutOfScope(err) {
		t.Error("past the limit, nothing is sent")
	}
}

// A practice server for the checks written as data.
func practice(t *testing.T, weak ...string) *httptest.Server {
	t.Helper()
	open := func(name string) bool { return slices.Contains(weak, name) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !open("headers") {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Permissions-Policy", "camera=()")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		}
		switch {
		case r.Method == "TRACE" && !open("trace"):
			w.WriteHeader(http.StatusMethodNotAllowed)
		case r.Method == "TRACE":
			fmt.Fprintf(w, "TRACE %s\r\nX-Octroi-Probe: %s\r\n", r.URL.Path, r.Header.Get("X-Octroi-Probe"))
		case r.URL.Path == "/manager/html" && open("manager"):
			fmt.Fprint(w, "<title>/manager</title> Tomcat Web Application Manager")
		case r.URL.Path == "/.git/HEAD" && open("git"):
			fmt.Fprint(w, "ref: refs/heads/main\n")
		case r.URL.Path == "/.env" && open("everything"):
			fmt.Fprint(w, "<html>welcome</html>") // a page that answers 200 to everything is not the file
		case r.URL.Path == "/":
			fmt.Fprint(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func played(t *testing.T, one *Run) (failed map[string]Verdict, plan map[string]*Step) {
	t.Helper()
	one.PlayStage("checks", nil, quiet, "human")
	failed, plan = map[string]Verdict{}, map[string]*Step{}
	for _, verdict := range one.Verdicts {
		if !verdict.OK {
			failed[verdict.Finding+"/"+verdict.Name] = verdict
		}
	}
	for _, step := range one.Plan {
		plan[step.Check] = step
	}
	return failed, plan
}

func TestADataCheckJudgesTheAnswerByItsRules(t *testing.T) {
	built := engine(t, nil)
	layers := []string{"server", "hosting"}
	hard := NewRun(built, target(practice(t).URL, "tomcat"), layers)
	failed, plan := played(t, hard)
	if len(failed) != 0 || len(hard.Capabilities) != 0 {
		t.Errorf("a hardened server holds: %v", failed)
	}
	if plan["server.manage"].State != StatePlayed || !slices.Equal(plan["server.manage"].SelectedBy, []string{"tomcat"}) {
		t.Errorf("tomcat calls for the manager check: %+v", plan["server.manage"])
	}
	// The transport is said as an observation, not counted.
	if len(hard.Limits) != 1 || hard.Limits[0].Finding != "srv.headers" || string(hard.Limits[0].Observed[0].Value.(string)) != "TRANSPORT_HTTP" {
		t.Errorf("limits: %+v", hard.Limits)
	}

	weak := NewRun(built, target(practice(t, "headers", "trace", "manager", "git", "everything").URL, "tomcat"), layers)
	failed, _ = played(t, weak)
	name := func(group, key string) string { return group + "/" + built.Catalogue.Name(group, key) }
	nosniff := failed[name("srv.headers", "nosniff")]
	if nosniff.Detail != "Header as received (header: x-content-type-options; value: absent)" {
		t.Errorf("a missing header: %q", nosniff.Detail)
	}
	frame, _ := json.Marshal(failed[name("srv.headers", "frame")].Observed)
	if string(frame) != `{"code":"NO_FRAME_RULE","values":{}}` {
		t.Errorf("a rule on several headers names its own code: %s", frame)
	}
	trace, _ := json.Marshal(failed[name("srv.methods", "trace")].Observed)
	// A failure that is proven names the exchange it read: its id, its status, its size and its digest.
	shot := regexp.MustCompile(`\{"label":"EXCHANGE","with":\{"id":"e\d+","status":200,"bytes":\d+,"sha256":"[0-9a-f]{16}"\}\}`)
	if string(shot.ReplaceAll(trace, []byte("<shot>"))) != `{"code":"REQUEST_ECHOED","values":{"attack":<shot>}}` {
		t.Errorf("TRACE: %s", trace)
	}
	manager, _ := json.Marshal(failed[name("srv.manage", "default")].Observed)
	if string(shot.ReplaceAll(manager, []byte("<shot>"))) != `{"code":"PATHS_ANSWER","values":{"paths":{"map":[["/manager/html",200]]},"attack":[<shot>]}}` {
		t.Errorf("the manager: %s", manager)
	}
	if _, said := failed[name("host.files", "environment")]; said {
		t.Error("a page that answers 200 to everything is not the file looked for")
	}
	if len(failed) != 7 || len(weak.Capabilities) != 1 || weak.Capabilities[0].By != "host.files" || len(weak.Capabilities[0].Evidence) != 1 {
		t.Errorf("failed: %v, granted: %v", len(failed), weak.Capabilities)
	}
	for _, verdict := range weak.Verdicts {
		if verdict.OK && (verdict.Detail != "" || verdict.Observed != nil) {
			t.Errorf("a check that held says nothing: %+v", verdict)
		}
		if !verdict.OK && len(verdict.Evidence) == 0 {
			t.Errorf("a verdict shows its exchange: %+v", verdict)
		}
	}
}

// The index of the management endpoints is read once. What it lists is named, and never called.
func TestAnIndexIsReadAndWhatItListsIsNeverCalled(t *testing.T) {
	built := engine(t, nil)
	asked := []string{}
	index := `{"_links":{"self":{"href":"/actuator"},"health":{"href":"/actuator/health"}}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/actuator" {
			fmt.Fprint(w, index)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	layers := []string{"server", "application"}
	name := func(key string) string { return "app.manage/" + built.Catalogue.Name("app.manage", key) }
	manage := func(failed map[string]Verdict) []string {
		keys := []string{}
		for _, key := range []string{"memory", "control", "activity"} {
			if _, said := failed[name(key)]; said {
				keys = append(keys, key)
			}
		}
		return keys
	}

	failed, _ := played(t, NewRun(built, target(server.URL, "spring"), layers))
	if len(manage(failed)) != 0 {
		t.Errorf("an index that lists the health endpoint only holds: %v", manage(failed))
	}
	index = `{"_links":{"self":{"href":"/actuator"},"heapdump":{"href":"/actuator/heapdump"},"shutdown":{"href":"/actuator/shutdown"}}}`
	asked = asked[:0]
	weak := NewRun(built, target(server.URL, "spring"), layers)
	failed, _ = played(t, weak)
	if !slices.Equal(manage(failed), []string{"memory", "control"}) {
		t.Errorf("what the index lists: %v", manage(failed))
	}
	memory, _ := json.Marshal(failed[name("memory")].Observed)
	if string(memory) != `{"code":"KEYS_LISTED","values":{"listed":["heapdump"]}}` {
		t.Errorf("the memory endpoints: %s", memory)
	}
	if failed[name("memory")].Proof != "declared" || len(weak.Capabilities) != 0 {
		t.Errorf("listed is not called: proof %q, granted %v", failed[name("memory")].Proof, weak.Capabilities)
	}
	for _, one := range asked {
		if strings.Contains(one, "heapdump") || strings.Contains(one, "shutdown") || !strings.HasPrefix(one, "GET ") && !strings.HasPrefix(one, "TRACE ") {
			t.Errorf("nothing that dumps or stops is asked for: %s", one)
		}
	}
	// A page that is not the index lists nothing.
	index = "<html>welcome</html>"
	failed, _ = played(t, NewRun(built, target(server.URL, "spring"), layers))
	if len(manage(failed)) != 0 {
		t.Errorf("a page is not an index: %v", manage(failed))
	}
}

// A Liberty server is read at the paths the product serves: its sign-in page, its administration
// connector, its metrics and the description it publishes. Nothing is tried at a sign-in that answers.
func TestALibertyServerIsReadAtThePathsTheProductServes(t *testing.T) {
	built := engine(t, nil)
	open, asked := true, []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("a check written as data sends no credential: %s", r.URL.Path)
		}
		switch {
		case !open:
			http.NotFound(w, r)
		case r.URL.Path == "/adminCenter/login.jsp":
			fmt.Fprint(w, `<html><head><title id="loginTabTitle">Liberty Admin Center</title></head></html>`)
		case r.URL.Path == "/ibm/api":
			w.Header().Set("WWW-Authenticate", `Basic realm="ibm/api"`)
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/metrics":
			fmt.Fprint(w, "# TYPE practice_requests_total counter\npractice_requests_total 0\n")
		case r.URL.Path == "/openapi":
			fmt.Fprint(w, "openapi: 3.0.0\ninfo:\n  title: Deployed APIs\npaths: {}\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	layers := []string{"server", "application"}
	name := func(group, key string) string { return group + "/" + built.Catalogue.Name(group, key) }
	shot := regexp.MustCompile(`\{"label":"EXCHANGE","with":\{"id":"e\d+","status":\d+,"bytes":\d+,"sha256":"[0-9a-f]{16}"\}\}`)
	paths := func(verdict Verdict) string {
		seen, _ := json.Marshal(verdict.Observed)
		return string(shot.ReplaceAll(seen, []byte("<shot>")))
	}

	failed, _ := played(t, NewRun(built, target(server.URL, "liberty"), layers))
	for want, observed := range map[string]string{
		name("srv.manage", "default"): `{"code":"PATHS_ANSWER","values":{"paths":{"map":[["/adminCenter/login.jsp",200]]},"attack":[<shot>]}}`,
		name("app.manage", "metrics"): `{"code":"PATHS_ANSWER","values":{"paths":{"map":[["/metrics",200]]},"attack":[<shot>]}}`,
		name("app.docs", "public"):    `{"code":"PATHS_ANSWER","values":{"paths":{"map":[["/openapi",200]]},"attack":[<shot>]}}`,
	} {
		if verdict, said := failed[want]; !said || paths(verdict) != observed {
			t.Errorf("%s: %s", want, paths(verdict))
		}
	}
	if login, said := failed[name("srv.manage", "login")]; !said || !strings.Contains(paths(login), `[["/ibm/api",401]]`) {
		t.Errorf("a connector that asks for a password is a sign-in anyone can reach: %s", paths(login))
	}
	for _, one := range asked {
		if !strings.HasPrefix(one, "GET ") && !strings.HasPrefix(one, "TRACE ") {
			t.Errorf("a read only: %s", one)
		}
	}
	// Nobody declared Liberty: none of its own paths is asked.
	asked = asked[:0]
	played(t, NewRun(built, target(server.URL, "tomcat"), layers))
	for _, one := range asked {
		if strings.Contains(one, "/adminCenter") || strings.Contains(one, "/ibm/api") || strings.Contains(one, "/metrics") || one == "GET /openapi" {
			t.Errorf("asked of a server that is not Liberty: %s", one)
		}
	}
	// The features removed, nothing answers and nothing fails.
	open = false
	failed, _ = played(t, NewRun(built, target(server.URL, "liberty"), layers))
	for _, key := range []string{name("srv.manage", "default"), name("srv.manage", "login"), name("app.manage", "metrics"), name("app.docs", "public")} {
		if _, said := failed[key]; said {
			t.Errorf("held when nothing answers: %s", key)
		}
	}
}

// A gate may answer a fake file to catch a scanner. Declared as a decoy, it is not read.
func TestADeclaredDecoyIsNotReadAsAServedFile(t *testing.T) {
	built := engine(t, nil)
	server := practice(t, "git")
	layers := []string{"server", "hosting"}
	served := NewRun(built, target(server.URL), layers)
	if failed, _ := played(t, served); len(failed) != 1 || failed["host.files/"+built.Catalogue.Name("host.files", "repository")].Finding == "" {
		t.Fatalf("a served repository is said: %v", failed)
	}
	declared := target(server.URL)
	declared["decoyPaths"] = "/.git/HEAD"
	one := NewRun(built, declared, layers)
	if failed, _ := played(t, one); len(failed) != 0 {
		t.Errorf("a declared decoy is not judged: %v", failed)
	}
	opened, others := 0, 0
	for _, exchange := range one.Client.Evidence {
		if strings.HasSuffix(exchange.URL, "/.git/HEAD") {
			opened++
		} else {
			others++
		}
	}
	if opened != 0 || others == 0 {
		t.Errorf("a declared decoy is not opened, the other paths are: %d opened, %d others", opened, others)
	}
}

func TestTheEngineLeavesAsideWhatNothingCallsFor(t *testing.T) {
	nothing := func(*Run) error { return nil }
	built := engine(t, map[string]Play{"survey.banner": nothing, "survey.errors": nothing})
	server := practice(t, "manager")
	all := []string{"survey", "identity", "server", "hosting", "application"}

	one := NewRun(built, target(server.URL, "jwt"), all)
	delete(one.Known, "root")
	one.PlayStage("discover", nil, quiet, "human")
	_, plan := played(t, one)
	for check, reason := range map[string]string{"server.manage": ReasonNotInContext, "identity.jwt.none": "needs:accepted,jwt",
		"identity.authz.admin": "needs:admin_routes", "survey.errors": "needs:root", "hosting.files.git": "needs:root"} {
		if plan[check] == nil || plan[check].State != StateSkipped || plan[check].Reason != reason {
			t.Errorf("%s: want %s, got %+v", check, reason, plan[check])
		}
	}
	if plan["survey.banner"].State != StatePlayed || plan["server.headers"].State != StatePlayed || plan["identity.jwt.none"].SelectedBy[0] != "jwt" {
		t.Errorf("plan: %+v %+v", plan["survey.banner"], plan["server.headers"])
	}

	// A person who chose: what was not chosen is left aside in their name, what they added is played.
	chosen := NewRun(built, target(server.URL), []string{"server"})
	candidates, offer := chosen.Candidates(), chosen.Offer()
	if len(candidates) != 2 || len(offer) != 1 || offer[0].Check != "server.manage" || offer[0].Aside != ReasonNotInContext {
		t.Fatalf("the plan a person confirms: %+v, and what is left aside: %+v", candidates, offer)
	}
	only, kept, added := chosen.Choose(candidates, offer, []string{"server.headers", "server.manage", "server.manage", "nothing.known"})
	if kept != 1 || added != 1 || chosen.Forced["server.manage"] != "human" || !only["identity.entry"] {
		t.Errorf("kept %d, added %d, forced %v", kept, added, chosen.Forced)
	}
	chosen.PlayStage("checks", only, quiet, "human")
	states := map[string]string{}
	for _, step := range chosen.Plan {
		states[step.Check] = step.State + " " + step.Reason + " " + step.By
	}
	if states["server.headers"] != "played  engine" || states["server.methods"] != "skipped not_chosen human" || states["server.manage"] != "played  human" {
		t.Errorf("states: %v", states)
	}
	if !slices.ContainsFunc(chosen.Verdicts, func(v Verdict) bool { return v.Finding == "srv.manage" && !v.OK }) {
		t.Error("a check played on request, out of its context, tries every technology it knows")
	}
	decision, _ := json.Marshal(chosen.Decisions)
	if string(decision) != `[{"action":"choose","actor":"human","added":1,"chosen":1,"offered":2}]` {
		t.Errorf("the trace of the choice: %s", decision)
	}

	// A check whose function is not written here yet is named, never played as if it held.
	late := NewRun(built, target(server.URL), []string{"identity"})
	late.Known["route"] = server.URL
	late.PlayStage("discover", nil, quiet, "human")
	if step := late.Plan[0]; step.Check != "identity.entry" || step.Reason != ReasonNotPorted || len(late.Verdicts) != 0 {
		t.Errorf("not ported: %+v", step)
	}
	if _, err := NewEngine(built.Catalogue, map[string]Play{"no.such.check": nil}, nil, nil); err == nil {
		t.Error("a function with no check in any pack stops the start")
	}
}

func TestACheckThatLeavesTheScopeIsStoppedAndSaid(t *testing.T) {
	built := engine(t, map[string]Play{"survey.banner": func(run *Run) error {
		_, err := run.Client.Send(Request{Method: "GET", URL: "http://elsewhere.invalid/"})
		return err
	}})
	one := NewRun(built, target("http://127.0.0.1:1"), []string{"survey"})
	one.Known["base"] = "http://127.0.0.1:1"
	said := []string{}
	one.PlayStage("discover", nil, func(text string) { said = append(said, text) }, "human")
	if one.Plan[0].Reason != ReasonOutOfScope || len(one.Client.Evidence) != 0 || !strings.Contains(strings.Join(said, "\n"), "outside the declared addresses") {
		t.Errorf("out of scope: %+v %v", one.Plan[0], said)
	}
}

func TestAChainGoesAsFarAsTheFailuresLetIt(t *testing.T) {
	built := engine(t, nil)
	one := NewRun(built, target("http://127.0.0.1:1", "jwt", "spring"), nil)
	chain := func(id string) Path {
		for _, path := range one.Chains() {
			if path.ID == id {
				return path
			}
		}
		t.Fatalf("no chain %s", id)
		return Path{}
	}
	first := built.Catalogue.Chains[0]
	if got := chain(first.ID); got.Reached != 0 || got.Links[0].State != LinkUntested || *got.StoppedAt != 0 || got.Links[1].State != LinkLater || got.Open {
		t.Errorf("nothing played: %+v", got)
	}
	// A capability reaches a link only when the group that granted it is the link's group (a dot-prefix).
	one.Capabilities = append(one.Capabilities, Granted{ID: first.Links[0].Cap, By: first.Links[0].By + ".some"})
	one.Verdicts = append(one.Verdicts, Verdict{Finding: first.Links[1].By + ".some"})
	if got := chain(first.ID); got.Reached != 1 || got.Links[0].State != LinkReached || got.Links[1].State != LinkHeld || *got.StoppedAt != 1 {
		t.Errorf("one link reached, the next held: %+v", got)
	}
	// The same capability name granted by another group does not reach the link: the origin must match.
	wrong := NewRun(built, target("http://127.0.0.1:1", "jwt", "spring"), nil)
	wrong.Capabilities = append(wrong.Capabilities, Granted{ID: first.Links[0].Cap, By: "id.elsewhere"})
	for _, path := range wrong.Chains() {
		if path.ID == first.ID && path.Links[0].State == LinkReached {
			t.Errorf("a capability from another group reached the link: %+v", path)
		}
	}
	for _, link := range first.Links[1:] {
		one.Capabilities = append(one.Capabilities, Granted{ID: link.Cap, By: link.By})
	}
	if got := chain(first.ID); !got.Open || got.StoppedAt != nil || got.Of != len(first.Links) {
		t.Errorf("every link reached: %+v", got)
	}
	bare := NewRun(built, target("http://127.0.0.1:1"), nil)
	for _, path := range bare.Chains() {
		if len(path.Techs) > 0 {
			t.Errorf("a path for a technology the target is not made of: %s", path.ID)
		}
	}
}

func TestARetestSaysWhatBecameOfEachFailure(t *testing.T) {
	folder := t.TempDir()
	old := `{"target": {"id": "t1"}, "verdicts": [{"finding": "a", "name": "one", "ok": false}, {"finding": "a", "name": "two", "ok": false},
	 {"finding": "b", "name": "three", "ok": false}, {"finding": "b", "name": "four", "ok": true}]}`
	if err := os.WriteFile(filepath.Join(folder, "20260101-101010-campaign.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := FailedBefore(folder, "20260101-101010", "t1")
	if err != nil || len(before) != 3 {
		t.Fatalf("before: %v %v", before, err)
	}
	for _, id := range []string{"../20260101-101010", "20260101-999999", "latest"} {
		if _, err := FailedBefore(folder, id, "t1"); err == nil {
			t.Errorf("%s names no campaign", id)
		}
	}
	if _, err := FailedBefore(folder, "20260101-101010", "t2"); err == nil {
		t.Error("a campaign of another target")
	}
	got := RetestOf(before, []Verdict{{Finding: "a", Name: "one", OK: true}, {Finding: "a", Name: "two", OK: false}})
	if len(got.Fixed) != 1 || got.Fixed[0].Name != "one" || len(got.Open) != 1 || len(got.NotReplayed) != 1 || got.NotReplayed[0].Name != "three" {
		t.Errorf("retest: %+v", got)
	}
}

func TestASecretIsReadFromWhereTheAccountPoints(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte("  Bearer abc.def.ghi \n"), 0o600)
	t.Setenv("OCTROI_TEST_SECRET", "from-env")
	t.Setenv("OCTROI_TEST_EMPTY", "  ")
	for reference, want := range map[string][2]string{"file:" + file: {"abc.def.ghi", ""}, "env:OCTROI_TEST_SECRET": {"from-env", ""},
		"env:OCTROI_TEST_EMPTY": {"", "secret_empty"}, "file:" + file + ".none": {"", "secret_unreadable"}, "abc.def.ghi": {"", "secret_reference"},
		"": {"", "secret_reference"}, "vault:x": {"", "secret_reference"}} {
		if value, problem := SecretOf(reference); value != want[0] || problem != want[1] {
			t.Errorf("%q: %q %q", reference, value, problem)
		}
	}
}
