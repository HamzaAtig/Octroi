package checks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
)

// What is read beside the application page: the same tables as the first engine (test_engine.py,
// RESOLVED, VERSIONS, KNOWN, MAPS), then each check on a written server.

// The Version class of Angular as a minifier leaves it, then the version of the build.
const ngBuild = `this.patch=t.slice(2).join(".")}}},Ng=new Xr("%s");`

func TestAnAddressOfThePageIsResolvedByHand(t *testing.T) {
	const page = "https://app.test/app/index.html"
	for _, one := range []struct{ base, ref, want string }{
		{page, "main.js", "https://app.test/app/main.js"},
		{page, "./a/../b.js?v=1", "https://app.test/app/b.js?v=1"},
		{page, "../../x.js", "https://app.test/x.js"},
		{page, "/assets/./a.js", "https://app.test/assets/a.js"},
		{page, "//cdn.test/a.js", "https://cdn.test/a.js"},
		{"http://app.test/app/", "//cdn.test/a.js", "http://cdn.test/a.js"},
		{page, "HTTPS://cdn.test/a.js", "HTTPS://cdn.test/a.js"},
		{page, "data:text/javascript,1", ""},
		{page, "javascript:void(0)", ""},
		{page, "#top", ""},
		{page, "", ""},
		{page, " a b.js\n", "https://app.test/app/a%20b.js"},
		{page, "?v=2", "https://app.test/app/index.html?v=2"},
		{page, "a/./b/", "https://app.test/app/a/b/"},
		{page, "a/..", "https://app.test/app/"},
		{page, "x/a:b.js", "https://app.test/app/x/a:b.js"},
		{page, "main.js#/route", "https://app.test/app/main.js"},
		{"https://app.test", "main.js", "https://app.test/main.js"},
		{"https://app.test/app?next=/y/", "main.js", "https://app.test/main.js"},
	} {
		if got := resolve(one.base, one.ref); got != one.want {
			t.Errorf("%q from %q: %q, want %q", one.ref, one.base, got, one.want)
		}
	}
}

func TestAVersionIsReadWhereTheLibraryWritesIt(t *testing.T) {
	const angular = `.slice(2).join(".")`
	for _, one := range []struct {
		text string
		gap  int
		body string
		want []string
	}{
		{"jQuery v", 0, "/*! jQuery v3.7.1 | (c) OpenJS Foundation */", []string{"3.7.1"}},
		{"jQuery v", 0, "jQuery v1.12.4-pre more", []string{"1.12.4-pre"}},
		{"jQuery v", 0, "jQuery v3.7 and jQuery vX and jQuery v1234567.1.1 and jQuery v", []string{}},
		{"jQuery v", 0, "jQuery v3.4.1 jQuery v3.4.1 jQuery v1.9.0", []string{"3.4.1", "1.9.0"}},
		{"jQuery JavaScript Library v", 0, " * jQuery JavaScript Library v3.7.1\n", []string{"3.7.1"}},
		{"AngularJS v", 0, "/*\n AngularJS v1.8.3\n (c) 2010-2020 Google LLC.", []string{"1.8.3"}},
		{`ng-version="`, 0, `<app-root ng-version="19.2.1"></app-root>`, []string{"19.2.1"}},
		{angular, 80, fmt.Sprintf(ngBuild, "17.3.0"), []string{"17.3.0"}},
		{angular, 80, `p.slice(2).join(".")};x("a");y('18.2.0-rc.1')`, []string{"18.2.0-rc.1"}},
		// The placeholder of the source, a version past the gap, a quote that does not close: none is a version.
		{angular, 80, fmt.Sprintf(ngBuild, "0.0.0-PLACEHOLDER"), []string{}},
		{angular, 80, `p.slice(2).join(".")` + strings.Repeat(" ", 80) + `"17.3.0"`, []string{}},
		{angular, 80, `p.slice(2).join(".")} "17.3.0'`, []string{}},
		{angular, 80, `p.slice(2).join(".")} "17.3.0.1"`, []string{}},
	} {
		got := []string{}
		for _, found := range versionsIn(one.body, frontMark{Text: one.text, Gap: one.gap}) {
			got = append(got, found.shown)
		}
		if !slices.Equal(got, one.want) {
			t.Errorf("%q: %v, want %v", one.body, got, one.want)
		}
	}

	libraries := map[string]frontLibrary{}
	for _, library := range front().Libraries {
		libraries[library.ID] = library
	}
	all := []string{"CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358", "CVE-2015-9251"}
	for _, one := range []struct {
		library, version string
		supported        bool
		flaws            []string
	}{
		{"jquery", "3.4.1", true, all[:2]},
		{"jquery", "3.5.0", true, nil},
		{"jquery", "3.3.9", true, all[:3]},
		{"jquery", "1.12.2", false, all[:3]},
		{"jquery", "1.12.4", false, all},
		{"jquery", "1.0.2", false, all[3:]},
		{"jquery", "2.2.4", false, all},
		{"jquery", "4.1.0", true, nil},
		{"jquery", "5.0.0", true, nil}, // a branch newer than the table is not called old
		{"angularjs", "1.8.3", false, nil},
		{"angular", "17.3.0", false, nil},
		{"angular", "20.9.9", false, nil},
		{"angular", "21.0.0", true, nil},
		{"angular", "22.1.0", true, nil},
		{"angular", "23.0.0", true, nil},
	} {
		numbers := numberOf(one.version)
		if got := supportedBranch(libraries[one.library], numbers); got != one.supported {
			t.Errorf("%s %s supported: %v", one.library, one.version, got)
		}
		if got := flawsOf(libraries[one.library], numbers); !slices.Equal(got, one.flaws) {
			t.Errorf("%s %s flaws: %v, want %v", one.library, one.version, got, one.flaws)
		}
	}

	for body, want := range map[string]bool{
		`{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`: true,
		" \n" + `{"version":3,"names":[]}`:                   true,
		"\ufeff" + `{"version":3,"sources":[]}`:              true,
		`<html>{"version":3,"sources":[]}</html>`:            false,
		`{"error":"not_found"}`:                              false,
		`{"version":"1.0","name":"x"}`:                       false,
		`["version","sources"]`:                              false,
		"":                                                   false,
	} {
		if got := isMap(body); got != want {
			t.Errorf("%q a map: %v", body, got)
		}
	}
}

// beside is a written server: the page at one path, and what is served beside it. It says what was asked.
func beside(t *testing.T, page, body string, files map[string]string, status map[string]int) (*httptest.Server, *[]string) {
	t.Helper()
	asked := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.RequestURI())
		text, found := files[r.URL.RequestURI()]
		switch {
		case r.URL.Path == page:
			fmt.Fprint(w, body)
		case found:
			if code := status[r.URL.RequestURI()]; code != 0 {
				w.WriteHeader(code)
			}
			fmt.Fprint(w, text)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server, &asked
}

// playedOn plays some checks of the application layer on a written server, the survey stage first.
func playedOn(t *testing.T, server *httptest.Server, page string, stack []any, only ...string) *campaign.Run {
	t.Helper()
	chosen := map[string]bool{}
	for _, id := range only {
		chosen[id] = true
	}
	run := campaign.NewRun(engine(t), target(server.URL, map[string]any{"appUrls": server.URL + page, "stack": stack}), []string{"application"})
	run.PlayStage("discover", chosen, quiet, "human")
	run.PlayStage("checks", chosen, quiet, "human")
	return run
}

// lines are the verdicts of a group: whether each held, then what was seen when it did not.
func lines(run *campaign.Run, group string) string {
	out := []string{}
	for _, verdict := range run.Verdicts {
		if verdict.Finding != group {
			continue
		}
		if verdict.OK {
			out = append(out, "held")
			continue
		}
		seen, _ := json.Marshal(verdict.Observed)
		out = append(out, verdict.Proof+" "+string(seen))
	}
	return strings.Join(out, "\n")
}

func granted(run *campaign.Run) string {
	out := []string{}
	for _, one := range run.Capabilities {
		out = append(out, one.ID)
	}
	return strings.Join(out, " ")
}

func limited(run *campaign.Run) string {
	out := []string{}
	for _, one := range run.Limits {
		seen, _ := json.Marshal(one.Observed)
		out = append(out, one.Finding+" "+string(seen))
	}
	return strings.Join(out, "\n")
}

func TestTheLibrariesAreReadOnThePageAndInItsOwnScriptsOnly(t *testing.T) {
	body := `<base href="/app/"><script src="main.js"></script><script src="/vendor.js?v=3"></script>` +
		`<script src="https://cdn.test/x.js"></script><script src="gone.js"></script><app-root ng-version="21.0.3"></app-root>`
	server, asked := beside(t, "/", body, map[string]string{
		"/app/main.js":   fmt.Sprintf(ngBuild, "21.0.3"),
		"/vendor.js?v=3": "/*! jQuery v2.2.4 | (c) jQuery Foundation */",
		"/app/gone.js":   "/*! jQuery v1.1.0 */",
	}, map[string]int{"/app/gone.js": 404})
	run := playedOn(t, server, "/", []any{}, "application.web.libraries")
	// The script of another origin is never asked for, and a script that did not answer 2xx is not read.
	if got := strings.Join(*asked, ", "); got != "GET /, GET /app/main.js, GET /vendor.js?v=3, GET /app/gone.js" {
		t.Errorf("asked: %s", got)
	}
	want := `present {"code":"LIBRARY_UNSUPPORTED","values":{"libraries":["jQuery 2.2.4"]}}` + "\n" +
		`present {"code":"LIBRARY_KNOWN_FLAWS","values":{"flaws":{"map":[["jQuery 2.2.4",["CVE-2020-11022","CVE-2020-11023","CVE-2019-11358","CVE-2015-9251"]]]}}}`
	if got := lines(run, "app.web.libraries"); got != want {
		t.Errorf("verdicts:\n%s, want\n%s", got, want)
	}
	// One line by library and version, wherever it was read; what was found joins the stack.
	facts := []string{}
	for _, fact := range run.Facts {
		if fact.Technology != nil {
			facts = append(facts, fact.Value+" "+*fact.Technology)
		}
	}
	if got := strings.Join(facts, ", "); got != "jQuery 2.2.4 jquery, Angular 21.0.3 angular" || len(run.Discovered) != 2 {
		t.Errorf("facts: %s, discovered: %v", got, run.Discovered)
	}

	// A page that names no known library is said as a limit: no verdict is written on nothing.
	server, _ = beside(t, "/", `<script src="/main.js"></script>`, map[string]string{"/main.js": "console.log(1)"}, nil)
	bare := playedOn(t, server, "/", []any{}, "application.web.libraries")
	if lines(bare, "app.web.libraries") != "" || limited(bare) != `app.web.libraries {"code":"LIBRARY_NOT_READ","values":{}}` {
		t.Errorf("nothing read: %q %q", lines(bare, "app.web.libraries"), limited(bare))
	}
}

func TestASourceMapCountsOnlyWhenItIsOne(t *testing.T) {
	body := `<script src="/assets/main.js?v=1"></script><script src="assets/vendor.js"></script><script src="https://cdn.test/x.js"></script>`
	full := `{"version":3,"sources":["src/main.ts"],"sourcesContent":["x"],"mappings":"AAAA"}`
	server, asked := beside(t, "/", body, map[string]string{"/assets/main.js.map": full}, nil)
	run := playedOn(t, server, "/", []any{}, "application.web.maps")
	if got := strings.Join(*asked, ", "); got != "GET /, GET /assets/main.js.map, GET /assets/vendor.js.map" {
		t.Errorf("asked: %s", got)
	}
	got := lines(run, "app.web.maps")
	if !strings.HasPrefix(got, `proven {"code":"SOURCE_MAP_SERVED","values":{"paths":["/assets/main.js.map"],"attack":{"label":"EXCHANGE"`) || granted(run) != "read_source" {
		t.Errorf("a map with its source: %s, grants %q", got, granted(run))
	}
	// The source of the application is not copied into the record.
	for _, kept := range run.Client.Evidence {
		if strings.Contains(kept.Body, "src/main.ts") {
			t.Errorf("the body of a map is kept: %s", kept.Body)
		}
	}
	// A map with no source text gives names, not the source: it fails and grants nothing.
	server, _ = beside(t, "/", body, map[string]string{"/assets/vendor.js.map": `{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`}, nil)
	run = playedOn(t, server, "/", []any{}, "application.web.maps")
	if got := lines(run, "app.web.maps"); !strings.Contains(got, `"paths":["/assets/vendor.js.map"]`) || granted(run) != "" {
		t.Errorf("a map with no source: %s, grants %q", got, granted(run))
	}
	// A front that answers 200 with its own page to any address serves no map.
	server, _ = beside(t, "/", body, map[string]string{"/assets/main.js.map": "<html>app</html>", "/assets/vendor.js.map": body}, nil)
	if got := lines(playedOn(t, server, "/", []any{}, "application.web.maps"), "app.web.maps"); got != "held" {
		t.Errorf("a page in place of a map: %s", got)
	}
	// A page with no script of its own origin: nothing to ask for, said as a limit.
	server, asked = beside(t, "/", `<script src="https://cdn.test/x.js"></script><script>inline()</script>`, nil, nil)
	none := playedOn(t, server, "/", []any{}, "application.web.maps")
	if strings.Join(*asked, ", ") != "GET /" || lines(none, "app.web.maps") != "" || limited(none) != `app.web.maps {"code":"NO_PAGE_SCRIPT","values":{}}` {
		t.Errorf("no script: %v %q %q", *asked, lines(none, "app.web.maps"), limited(none))
	}
}

func TestADirectoryIsListedWhenTheServerWroteTheList(t *testing.T) {
	body := `<script src="/app/js/main.js"></script><link rel="stylesheet" href="/app/css/site.css">` +
		`<link rel="icon" href="/app/img/i.png"><script src="https://cdn.test/lib/x.js"></script><script src="top.js"></script>`
	server, asked := beside(t, "/app/index.html", body, map[string]string{
		"/app/js/":     "<html><head><title>Index of /app/js/</title></head></html>",
		"/app/css/":    "Index of /app/css/",
		"/app/assets/": "<html>the application</html>",
	}, map[string]int{"/app/css/": 403})
	run := playedOn(t, server, "/app/index.html", []any{}, "application.web.listing")
	// The directories the page names come first, then the usual ones beside the page. The directory of the page is not asked for.
	if got := strings.Join(*asked, ", "); got != "GET /app/index.html, GET /app/js/, GET /app/css/, GET /app/img/, GET /app/assets/, GET /app/static/, GET /app/images/" {
		t.Errorf("asked: %s", got)
	}
	got := lines(run, "app.web.listing")
	if !strings.HasPrefix(got, `signal {"code":"DIRECTORY_LISTED","values":{"paths":["/app/js/"],"attack":`) || granted(run) != "" {
		t.Errorf("a listing: %s, grants %q", got, granted(run))
	}
	server, _ = beside(t, "/app/index.html", body, nil, nil)
	if got := lines(playedOn(t, server, "/app/index.html", []any{}, "application.web.listing"), "app.web.listing"); got != "held" {
		t.Errorf("no listing: %s", got)
	}
}

func TestTheDescriptorIsAskedForBesideThePageOfAJavaApplication(t *testing.T) {
	served := map[string]string{"/shop/WEB-INF/web.xml": `<?xml version="1.0"?><web-app version="5.0"></web-app>`}
	server, _ := beside(t, "/shop/", "<html></html>", served, nil)
	run := playedOn(t, server, "/shop/", []any{"tomcat"}, "application.web.descriptor")
	if got := lines(run, "app.web.descriptor"); !strings.HasPrefix(got, `proven {"code":"FILES_SERVED"`) || granted(run) != "read_settings" {
		t.Errorf("the descriptor served: %s, grants %q", got, granted(run))
	}
	// The page that answers in its place is not the descriptor, and a front that is not Java is not asked.
	server, _ = beside(t, "/shop/", "<html></html>", map[string]string{"/shop/WEB-INF/web.xml": "<html>the application</html>"}, nil)
	if got := lines(playedOn(t, server, "/shop/", []any{"jboss"}, "application.web.descriptor"), "app.web.descriptor"); got != "held" {
		t.Errorf("a page in place of the descriptor: %s", got)
	}
	server, asked := beside(t, "/shop/", "<html></html>", served, nil)
	playedOn(t, server, "/shop/", []any{"nginx"}, "application.web.descriptor")
	if strings.Contains(strings.Join(*asked, " "), "WEB-INF") {
		t.Errorf("a front that is not Java was asked for its descriptor: %v", *asked)
	}
}

func TestAPageThatDoesNotAnswerStopsEveryCheckBesideIt(t *testing.T) {
	for _, status := range []int{302, 403, 500} {
		run := onPage(t, applicationWebLibraries, status, "", `<script src="/main.js"></script>`)
		for _, play := range []campaign.Play{applicationWebMaps, applicationWebListing} {
			if err := play(run); err != nil {
				t.Fatal(err)
			}
		}
		if len(run.Verdicts) != 0 || len(run.Limits) != 1 || run.Limits[0].Finding != "app.web.csp" {
			t.Errorf("%d: %+v %+v", status, run.Verdicts, run.Limits)
		}
	}
}
