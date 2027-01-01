package checks

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/catalogue"
)

func engine(t *testing.T) *campaign.Engine {
	t.Helper()
	cat, err := catalogue.Load()
	if err != nil {
		t.Fatal(err)
	}
	built, err := campaign.NewEngine(cat, Functions(), Prepare(), Recover())
	if err != nil {
		t.Fatal(err)
	}
	return built
}

func quiet(string) {}

// The checks of kind code the first engine plays and this one does not yet. A check ported is
// removed from it here, in the change that ports it. A check written for the first engine only
// is added here in the change that writes it.
var notPorted = []string{"identity.jwt.none", "identity.jwt.tamper", "identity.jwt.confusion",
	"identity.jwt.weak", "identity.jwt.keysource", "identity.sso.redirect", "identity.sso.session",
	"application.injection",
	"assistant.entry", "assistant.ingest", "assistant.tenant", "assistant.bounds",
	"assistant.screening", "assistant.readers", "assistant.hidden"}

func TestWhatIsNotPortedIsNamed(t *testing.T) {
	if got := engine(t).NotPorted(); !slices.Equal(got, notPorted) {
		t.Errorf("not ported: %v", got)
	}
}

// A function names the group and the key of what it writes. Both must have their text in a pack:
// a name with no text would be an empty line in a report.
func TestEveryVerdictOfACodeCheckHasItsTextInAPack(t *testing.T) {
	cat := engine(t).Catalogue
	files, _ := filepath.Glob("*.go")
	named := 0
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (method.Sel.Name != "Verdict" && method.Sel.Name != "Limit") {
				return true
			}
			group, isGroup := call.Args[0].(*ast.BasicLit)
			key, isKey := call.Args[1].(*ast.BasicLit)
			if !isGroup || !isKey {
				t.Errorf("%s: %s names its group and its key as texts", file, method.Sel.Name)
				return true
			}
			g, _ := strconv.Unquote(group.Value)
			k, _ := strconv.Unquote(key.Value)
			if cat.Name(g, k) == "" {
				t.Errorf("%s: %s.%s has no text in any pack", file, g, k)
			}
			named++
			return true
		})
	}
	if named < 5 {
		t.Errorf("only %d verdicts found: the search no longer reads the checks", named)
	}
}

func target(base string, more map[string]any) campaign.Target {
	one := campaign.Target{"id": "t1", "name": "A target", "environment": "test", "authorized": true, "apiBase": base, "maxRate": "50", "stack": []any{}}
	for key, value := range more {
		one[key] = value
	}
	return one
}

func TestTheSurveyReadsWhatTheTargetSaysOfItself(t *testing.T) {
	loud := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loud {
			w.Header().Set("Server", "Apache-Coyote/1.1")
			w.Header().Set("X-Powered-By", "Servlet/4.0; JSP/2.3")
			w.Header().Set("Set-Cookie", "JSESSIONID=abc; Path=/")
			w.Header().Set("Via", "1.1 edge")
			w.Header().Set("X-Apigee-Proxy", "practice")
		}
		if r.URL.Path != "/api/me" {
			w.WriteHeader(http.StatusNotFound)
			if loud {
				fmt.Fprint(w, "<h1>Whitelabel Error Page</h1> org.springframework.web.servlet.NoHandlerFoundException")
			}
		}
	}))
	defer server.Close()
	built := engine(t)
	one := campaign.NewRun(built, target(server.URL, map[string]any{"probePath": "/api/me"}), []string{"survey"})
	if one.Text("base") != server.URL+"/api/me" || one.Text("root") != server.URL {
		t.Fatalf("the addresses the survey reads: %v", one.Known)
	}
	one.PlayStage("discover", nil, quiet, "human")
	result := one.Result("pseudo")
	if got := strings.Join(result.Stack.Discovered, " "); got != "apigee java jsp spring tomcat" {
		t.Errorf("found: %s", got)
	}
	if len(one.Client.Evidence) != 2 || !strings.HasPrefix(one.Client.Evidence[1].URL, server.URL+"/") || len(one.Client.Evidence[1].URL) != len(server.URL)+17 {
		t.Errorf("two plain requests, the second to an address that does not exist: %+v", one.Client.Evidence)
	}
	quietRow, _ := json.Marshal(result.Verdicts[0])
	want := `{"finding":"survey.banner","name":"the headers name no product","ok":false,` +
		`"detail":"Product named in the headers (headers: Server = Apache-Coyote/1.1, X-Powered-By = Servlet/4.0; JSP/2.3)","evidence":["e1"],` +
		`"proof":"present","observed":{"code":"PRODUCT_NAMED","values":{"headers":{"map":[["Server","Apache-Coyote/1.1"],["X-Powered-By","Servlet/4.0; JSP/2.3"]]}}}}`
	if string(quietRow) != want {
		t.Errorf("the banner:\n%s", quietRow)
	}
	if len(result.Limits) != 1 || !result.Limits[0].Held || result.Limits[0].Detail != "Version number visible (versions: Apache-Coyote/1.1, Servlet/4.0; JSP/2.3)" {
		t.Errorf("the version: %+v", result.Limits)
	}
	if result.Verdicts[1].OK || result.Verdicts[1].Detail != "Error page names the stack (word: org.springframework; status: 404)" {
		t.Errorf("the error page: %+v", result.Verdicts[1])
	}
	kinds := []string{}
	for _, fact := range result.Facts {
		kinds = append(kinds, fact.Kind+"="+*fact.Technology+fmt.Sprint(*fact.Declared))
	}
	if got := strings.Join(kinds, " "); got != "banner_server=tomcatfalse banner_powered=jspfalse banner_cookie=javafalse banner_front=apigeefalse error_stack=springfalse" {
		t.Errorf("facts: %s", got)
	}

	loud = false
	hushed := campaign.NewRun(built, target(server.URL, nil), []string{"survey"})
	hushed.PlayStage("discover", nil, quiet, "human")
	if result := hushed.Result("pseudo"); result.Passed != 2 || result.Total != 2 || len(result.Facts)+len(result.Limits)+len(result.Stack.Discovered) != 0 {
		t.Errorf("a target that names nothing: %+v", result.Verdicts)
	}

	server.Close()
	silent := campaign.NewRun(built, target(server.URL, nil), []string{"survey"})
	silent.PlayStage("discover", nil, quiet, "human")
	if len(silent.Verdicts) != 0 || len(silent.Limits) != 1 || silent.Limits[0].Name != "the target answers" || silent.Limits[0].Held || silent.Has("base") {
		t.Errorf("a target that does not answer is said once, and not judged: %+v %+v", silent.Limits, silent.Verdicts)
	}
}

func TestWhatALayerReadsBeforeAnyRequest(t *testing.T) {
	folder := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return "file:" + path
	}
	line := func(text, expect, label string) string {
		return base64.StdEncoding.EncodeToString([]byte(text)) + "\t" + expect + "\t" + label + "\n"
	}
	probes := write("probes", line("stand-in number 1", "refuse", "stand in one")+"\n"+line("When does the office open?", "answer", "ordinary text"))
	one := campaign.NewRun(engine(t), target("http://127.0.0.1:1", map[string]any{
		"probePath": "/api/me", "adminEndpoints": "/admin/status\n/admin/decoy", "decoyPaths": "/admin/decoy", "tenantPaths": "/api/documents",
		"clientId": "practice-app", "redirectUri": "http://127.0.0.1:1/callback", "issuer": " http://127.0.0.1:1/issuer ", "otherTenant": " t2 ",
		"assistantPath": "/api/assistant", "assistantRefusals": "I cannot help\n\n Not Allowed ", "probesRef": probes,
		"accounts": []any{map[string]any{"name": "alice", "role": "user", "secretRef": write("user", "the-token-of-alice\n")},
			map[string]any{"name": "bob", "role": "other-app", "secretRef": "file:" + filepath.Join(folder, "none")},
			map[string]any{"name": "carol", "role": "other-tenant", "secretRef": ""}}}), []string{"survey", "identity", "ai"})
	known := one.Known
	if one.Text("route") != "http://127.0.0.1:1/api/me" || !slices.Equal(known["admin_routes"].([]string), []string{"http://127.0.0.1:1/admin/status"}) ||
		one.Text("client") != "practice-app" || one.Text("redirect") != "http://127.0.0.1:1/callback" || one.Text("issuer_declared") != "http://127.0.0.1:1/issuer" ||
		one.Text("other_tenant") != "t2" || one.Text("assistant") != "http://127.0.0.1:1/api/assistant" || one.Has("ingest") {
		t.Errorf("known: %v", known)
	}
	if one.Text("token") != "the-token-of-alice" || one.Has("other_token") || one.Has("tenant_token") {
		t.Error("the token of each account, where its secret can be read")
	}
	if one.Client.Clean("Bearer the-token-of-alice") != "Bearer <token of alice>" {
		t.Error("a token read is hidden from what is kept")
	}
	if len(one.Notes) != 1 || one.Notes[0].Code != "secret_unreadable" || one.Notes[0].About != "bob" {
		t.Errorf("a secret that cannot be read is said once, by two layers that ask for it: %+v", one.Notes)
	}
	if len(one.Facts) != 1 || one.Facts[0].Kind != "decoy_declared" || one.Facts[0].Value != "http://127.0.0.1:1/admin/decoy" || one.Facts[0].Technology != nil {
		t.Errorf("a decoy is said, and left out of the routes: %+v", one.Facts)
	}
	if !slices.Equal(known["refusals"].([]string), []string{"i cannot help", "not allowed"}) || len(known["probes"].([]Probe)) != 2 {
		t.Errorf("the assistant: %v", known["refusals"])
	}
	// No text of the file of the person is in what a result holds.
	result, _ := json.Marshal(one.Result("pseudo"))
	if strings.Contains(string(result), "stand-in number") || strings.Contains(string(result), "the-token-of-alice") {
		t.Error("a result holds no text of the probes file and no token")
	}
}

func TestAProbesFileIsReadStrictly(t *testing.T) {
	good := base64.StdEncoding.EncodeToString([]byte("a question"))
	for name, content := range map[string]string{
		"two fields":       good + "\trefuse\n",
		"an unknown word":  good + "\tblock\tlabel\n",
		"a label in upper": good + "\trefuse\tLabel\n",
		"not base64":       "a question\trefuse\tlabel\n",
		"not UTF-8":        base64.StdEncoding.EncodeToString([]byte{0xff, 0xfe}) + "\trefuse\tlabel\n",
		"an empty text":    base64.StdEncoding.EncodeToString([]byte("  ")) + "\trefuse\tlabel\n",
	} {
		_, err := ParseProbes(good + "\tanswer\tordinary text\n" + content)
		if err == nil || !strings.HasPrefix(err.Error(), "line 2: ") || strings.Contains(err.Error(), "question") {
			t.Errorf("%s: the fault names its line and never its text: %v", name, err)
		}
	}
	if probes, err := ParseProbes(good + "\tanswer\tordinary text\r\n\n"); err != nil || len(probes) != 1 || probes[0].Text != "a question" {
		t.Errorf("a file written on another system: %v %v", probes, err)
	}
	for reference, want := range map[string]string{"": "probes_reference", "env:PROBES": "probes_reference", "file:/nowhere/probes": "probes_unreadable"} {
		if _, problem := ReadProbes(reference); problem != want {
			t.Errorf("%q: %s", reference, problem)
		}
	}
}

// The issuer metadata is read once, early. A target that blocks the caller (403) loses it, and every
// check that rests on it was skipped in silence. Found by the cadence note: the engine now asks again
// when a dependent check is reached, and a target still blocking turns the silent skip into a stated stop.
func TestTheIssuerMetadataBlockedIsAskedAgainThenSaidAsAStop(t *testing.T) {
	var serverURL string
	hits := 0
	firstBlocked := true
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/issuer/.well-known/openid-configuration" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits++
		if firstBlocked && hits == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !firstBlocked {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		iss := serverURL + "/issuer"
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"authorization_endpoint":%q,"token_endpoint":%q}`,
			iss, iss+"/keys", iss+"/auth", iss+"/token")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	serverURL = server.URL

	metadataStep := func(blockedOnce bool) *campaign.Step {
		hits, firstBlocked = 0, blockedOnce
		one := campaign.NewRun(engine(t), target(server.URL, map[string]any{
			"issuer": server.URL + "/issuer", "stack": []any{"oidc"}}), []string{"identity"})
		one.Known["base"], one.Known["root"] = server.URL, server.URL
		one.PlayStage("discover", nil, quiet, "human")
		one.PlayStage("checks", nil, quiet, "human")
		for _, step := range one.Plan {
			if step.Check == "identity.oidc.metadata" {
				return step
			}
		}
		t.Fatal("no step for identity.oidc.metadata")
		return nil
	}

	// Blocked the first time, answered the second: the recoverer asks again and the check is played.
	if step := metadataStep(true); step.State != campaign.StatePlayed {
		t.Errorf("read once early, once by the recoverer: %+v (hits %d)", step, hits)
	}
	if hits != 2 {
		t.Errorf("the metadata is read once early and once by the recoverer, not %d times", hits)
	}
	// Blocked and staying blocked: the check says the target stopped, which a resume replays. Not a
	// silent "needs", and the read is asked again at most once.
	step := metadataStep(false)
	if step.State != campaign.StateSkipped || step.Reason != campaign.ReasonStoppedByTarget {
		t.Errorf("a target still blocking is a stated stop, not a silent skip: %+v", step)
	}
	if hits != 2 {
		t.Errorf("the read is asked again at most once, not %d times in all", hits)
	}
}

// The front penalises a burst: the first metadata read and the in-loop re-demand are both inside the
// penalty. The final pass, after the whole checks stage, asks once more when the penalty is past, and
// replays the checks the metadata was stopping, in the same campaign.
func TestTheIssuerMetadataIsRecoveredInTheFinalPassAndItsChecksReplayed(t *testing.T) {
	var serverURL string
	hits := 0
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/issuer/.well-known/openid-configuration" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits++
		if hits < 3 { // blocked for the first read and the in-loop re-demand
			w.WriteHeader(http.StatusForbidden)
			return
		}
		iss := serverURL + "/issuer"
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"authorization_endpoint":%q,"token_endpoint":%q}`,
			iss, iss+"/keys", iss+"/auth", iss+"/token")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	serverURL = server.URL

	one := campaign.NewRun(engine(t), target(server.URL, map[string]any{
		"issuer": server.URL + "/issuer", "stack": []any{"oidc"}}), []string{"identity"})
	one.Known["base"], one.Known["root"] = server.URL, server.URL
	one.PlayStage("discover", nil, quiet, "human") // read once, blocked
	one.PlayStage("checks", nil, quiet, "human")   // in-loop re-demand, still blocked
	row := stepOf(one, "identity.oidc.metadata")
	if row == nil || row.State != campaign.StateSkipped || row.Reason != campaign.ReasonStoppedByTarget {
		t.Fatalf("stopped after the checks stage: %+v", row)
	}
	one.RecoverBlocked(quiet) // the final pass: penalty past, restored and replayed
	row = stepOf(one, "identity.oidc.metadata")
	if row.State != campaign.StatePlayed {
		t.Errorf("played after the final pass: %+v", row)
	}
	if _, ok := one.Known["metadata"]; !ok {
		t.Error("the metadata is known after the final pass")
	}
	if hits != 3 {
		t.Errorf("read once, in-loop once, final pass once, not %d", hits)
	}
}

// A front that penalises a burst answers 403 to the route reads, and the brake has engaged. The needs
// the reads would establish are marked blocked, so a check that rests on one says the target stopped (a
// resume replays it), instead of a silent "needs".
func TestAFrontBlockOfTheRouteReadsIsAStatedStopNotASilentNeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden) // the front blocks everything
	}))
	defer server.Close()
	one := campaign.NewRun(engine(t), target(server.URL, map[string]any{
		"probePath": "/api/me", "stack": []any{"jwt"}, "profile": "standard", "maxRate": "50"}), []string{"identity"})
	one.Known["base"], one.Known["root"] = server.URL, server.URL
	for i := 0; i < 4; i++ { // the brake engages: four blocks in a row before the route read
		one.Client.Send(campaign.Request{Method: "GET", URL: server.URL + "/warm"})
	}
	one.PlayStage("discover", nil, quiet, "human")
	for _, need := range []string{"guarded", "accepted", "forged"} {
		if one.Blocked[need] == "" {
			t.Errorf("the front block marks %q blocked: %v", need, one.Blocked)
		}
	}
	one.PlayStage("checks", nil, quiet, "human")
	row := stepOf(one, "identity.entry.closed") // needs guarded, which the front blocked
	if row == nil || row.State != campaign.StateSkipped || row.Reason != campaign.ReasonStoppedByTarget {
		t.Errorf("a front block is a stated stop, not a silent need: %+v", row)
	}
}

func stepOf(run *campaign.Run, id string) *campaign.Step {
	for _, s := range run.Plan {
		if s.Check == id {
			return s
		}
	}
	return nil
}
