package checks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
)

// The two checks of the application page, played on written answers: what each one reads, and what
// it leaves alone. The same cases as FrontPageTest of the first engine, with the same answers.

const frontPage = "https://app.test"

// onPage plays one of the two checks on a page already read: nothing is sent.
func onPage(t *testing.T, play campaign.Play, status int, policy, body string) *campaign.Run {
	t.Helper()
	run := campaign.NewRun(engine(t), target("https://api.test", map[string]any{"appUrls": frontPage}), []string{"application"})
	headers := map[string]string{}
	if policy != "" {
		headers["content-security-policy"] = policy
	}
	run.Page = &campaign.Page{URL: frontPage, Status: status, Body: body, Headers: headers, Evidence: "e1"}
	if err := play(run); err != nil {
		t.Fatal(err)
	}
	return run
}

// said is one verdict as a line: whether it held, then what was seen when it did not.
func said(t *testing.T, run *campaign.Run, group string) string {
	t.Helper()
	for _, verdict := range run.Verdicts {
		if verdict.Finding == group {
			seen, _ := json.Marshal(verdict.Observed)
			if verdict.OK {
				return "held"
			}
			return string(seen)
		}
	}
	return "nothing"
}

func weakSaid(allows ...string) string {
	return `{"code":"CSP_SCRIPT_SRC_WEAK","values":{"allows":["` + strings.Join(allows, `","`) + `"]}}`
}

func TestTheScriptSideOfAPolicyIsReadAsTheBrowserReadsIt(t *testing.T) {
	const meta = `<meta http-equiv="Content-Security-Policy" content="script-src &#39;self&#39; &#39;unsafe-inline&#39;">`
	const weak, strict = "script-src 'self' 'unsafe-inline' 'unsafe-eval'", "script-src 'self' 'unsafe-eval'"
	for _, one := range []struct{ policy, body, want string }{
		{"default-src 'self'", "", "held"},
		{"script-src 'self' 'unsafe-inline' 'UNSAFE-EVAL'", "", weakSaid("'unsafe-inline'", "'unsafe-eval'")},
		// script-src is read before default-src, and a directive written twice counts the first time.
		{"default-src 'unsafe-inline'; script-src 'self'", "", "held"},
		{"script-src 'self'; script-src 'unsafe-inline'", "", "held"},
		{"script-src\t'self' https:", "", weakSaid("*")},
		// A nonce, a hash or 'strict-dynamic' makes the browser ignore 'unsafe-inline'; 'strict-dynamic' also the wide sources.
		{"script-src 'nonce-abc' 'unsafe-inline'", "", "held"},
		{"script-src 'sha256-abc=' 'unsafe-inline'", "", "held"},
		{"script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'", "", "held"},
		{"script-src 'nonce-abc' 'strict-dynamic' 'unsafe-eval'", "", weakSaid("'unsafe-eval'")},
		// A policy that names no source for scripts restricts none of them.
		{"frame-ancestors 'none'; object-src 'none'", "", `{"code":"CSP_SCRIPTS_UNRESTRICTED","values":{}}`},
		// No policy at all is the verdict of the presence check, not of this one.
		{"", "", "nothing"},
		// Two headers come on two lines, two policies in one header after a comma: a script must pass each of them.
		{weak + "\n" + strict, "", weakSaid("'unsafe-eval'")},
		{strict + ", " + weak, "", weakSaid("'unsafe-eval'")},
		{weak + ", default-src 'self'", "", "held"},
		// A policy that says nothing of scripts takes nothing away from the other.
		{weak + ", frame-ancestors 'none'", "", weakSaid("'unsafe-inline'", "'unsafe-eval'")},
		// A meta tag is one more policy, read with its entities; one written in a comment is not a policy.
		{"", meta, weakSaid("'unsafe-inline'")},
		{"script-src 'self'", meta, "held"},
		{"", "<!-- " + meta + " -->", "nothing"},
	} {
		if got := said(t, onPage(t, applicationWebCsp, 200, one.policy, one.body), "app.web.csp"); got != one.want {
			t.Errorf("%q %q: %s, want %s", one.policy, one.body, got, one.want)
		}
	}
}

func TestOnlyWhatLoadsFromAnotherOriginNeedsAnIntegrity(t *testing.T) {
	const held = `<script src="https://cdn.test/a.js" integrity="sha384-abc" crossorigin="anonymous"></script>`
	for _, one := range []struct{ body, want string }{
		{`<script src="/main.js"></script><script src="https://app.test:443/a.js"></script><script src="//app.test/b.js"></script>` +
			`<script>inline()</script><script src="data:text/javascript,1"></script><link rel="stylesheet" href="styles.css">`, "held"},
		{held, "held"},
		{held + `<SCRIPT SRC='//cdn.test/b.js'></SCRIPT><script src=http://app.test/c.js></script>` +
			`<script src="https://app.test:8443/d.js" integrity=" "></script>` +
			`<link href="https://cdn.test/a.css" rel="alternate stylesheet">` +
			`<link rel="preload" as="script" href="https://cdn.test/p.js"><link rel=modulepreload href="https://cdn.test/m.js"/>`,
			`{"code":"SCRIPT_WITHOUT_INTEGRITY","values":{"scripts":["//cdn.test/b.js","http://app.test/c.js","https://app.test:8443/d.js",` +
				`"https://cdn.test/a.css","https://cdn.test/p.js","https://cdn.test/m.js"]}}`},
		// A font or an image preloaded, an icon, a tag in a comment, an address that cannot be read: none is a script to check.
		{`<link rel="preload" as="font" href="https://cdn.test/f.woff2"><link rel="icon" href="https://cdn.test/i.png">` +
			`<link rel="preconnect" href="https://cdn.test"><!-- <script src="https://cdn.test/old.js"></script> -->` +
			`<script src="https://cdn.test:port/x.js"></script>`, "held"},
	} {
		if got := said(t, onPage(t, applicationWebSri, 200, "", one.body), "app.web.sri"); got != one.want {
			t.Errorf("%s:\n%s, want\n%s", one.body, got, one.want)
		}
	}
}

func TestAnAddressIsReadTheSameWayByBothEngines(t *testing.T) {
	for address, want := range map[string]string{
		"https://App.Test": "https app.test 443", "https://app.test:443/x": "https app.test 443", "http://app.test": "http app.test 80",
		"https://user@cdn.test:8443/a?b": "https cdn.test 8443", "//cdn.test/x": "", "/a.js": "", "data:text/javascript,1": "",
		"https://[::1]:9000/x": "https [::1] 9000", "https://[::1]/x": "https [::1] 443", "https://cdn.test:port/x": "",
		`HTTPS://cdn.test\x.js`: "https cdn.test 443", " https://cdn.\ttest/x ": "https cdn.test 443", "https:///x": "", "ftp://cdn.test/x": "",
	} {
		got := ""
		if found, ok := originOf(address); ok {
			got = fmt.Sprintf("%s %s %d", found.scheme, found.host, found.port)
		}
		if got != want {
			t.Errorf("%q: %q, want %q", address, got, want)
		}
	}
}

func TestAnAnswerThatIsNotThePageIsALimitSaidOnce(t *testing.T) {
	const body = `<script src="https://cdn.test/a.js"></script>`
	for status, code := range map[int]string{302: "STATUS_RECEIVED", 403: "STATUS_RECEIVED", 500: "STATUS_RECEIVED", 0: "UNREACHABLE"} {
		run := onPage(t, applicationWebCsp, status, "script-src 'unsafe-inline'", body)
		if err := applicationWebSri(run); err != nil {
			t.Fatal(err)
		}
		seen, _ := json.Marshal(run.Limits)
		if len(run.Verdicts) != 0 || len(run.Limits) != 1 || run.Limits[0].Finding != "app.web.csp" || !strings.Contains(string(seen), `"code":"`+code+`"`) {
			t.Errorf("%d: %+v %s", status, run.Verdicts, seen)
		}
	}
}

func TestThePageIsReadOnceForBothChecksAndNotWithoutADeclaredAddress(t *testing.T) {
	asked := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
		fmt.Fprint(w, `<html><script src="https://cdn.test/a.js"></script></html>`)
	}))
	defer server.Close()
	only := map[string]bool{"application.web.csp": true, "application.web.sri": true}
	run := campaign.NewRun(engine(t), target(server.URL, map[string]any{"appUrls": server.URL + "/app/"}), []string{"application"})
	run.PlayStage("checks", only, quiet, "human")
	if got := strings.Join(asked, ", "); got != "GET /app/" {
		t.Errorf("one GET of the page for both checks: %s", got)
	}
	if said(t, run, "app.web.csp") != weakSaid("'unsafe-inline'") ||
		said(t, run, "app.web.sri") != `{"code":"SCRIPT_WITHOUT_INTEGRITY","values":{"scripts":["https://cdn.test/a.js"]}}` {
		t.Errorf("what was read on the page: %+v", run.Verdicts)
	}
	for _, verdict := range run.Verdicts {
		if verdict.Proof != "present" {
			t.Errorf("a policy or a tag read on a page is a posture, not a proof: %+v", verdict)
		}
	}

	asked = asked[:0]
	bare := campaign.NewRun(engine(t), target(server.URL, nil), []string{"application"})
	bare.PlayStage("checks", only, quiet, "human")
	for _, id := range []string{"application.web.csp", "application.web.sri"} {
		if step := stepOf(bare, id); step == nil || step.State != "skipped" || step.Reason != "needs:page" {
			t.Errorf("%s with no declared page: %+v", id, step)
		}
	}
	if len(asked) != 0 {
		t.Errorf("nothing is asked of a target with no declared page: %v", asked)
	}
}
