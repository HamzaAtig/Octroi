package checks

import (
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
	"unicode"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// Survey layer: read-only fingerprinting. It reads what the target already tells any caller, a
// banner header, a session cookie, the shape of an error page, and fills the stack with it.
//
// Two uses in one. What it finds chooses the checks of the other layers (a server named tomcat
// selects the tomcat checks). And naming a product or a version in the open is itself a thing to
// fix, so the same reading raises a low finding and its correction.
//
// No request here attacks. Every request is a plain GET: the base route, then one address that
// does not exist. The engine learns from the answers, it does not force them.

// hint is a word that names a technology.
type hint struct{ word, technology string }

// A banner header names a product. Substring on the value, case ignored, first match wins.
// The order matters: "apache-coyote" is Tomcat, not Apache, so it comes first.
var banners = []hint{
	{"apache-coyote", "tomcat"},
	{"tomcat", "tomcat"},
	{"websphere", "websphere"},
	{"wildfly", "jboss"},
	{"jboss", "jboss"},
	{"undertow", "jboss"},
	{"openresty", "nginx"},
	{"nginx", "nginx"},
	{"apache", "apache"},
}

// X-Powered-By and alike: a weaker hint, the application code more than the server.
var powered = []hint{
	{"jsp", "jsp"},
	{"servlet", "java"},
	{"jboss", "jboss"},
	{"websphere", "websphere"},
}

// A session cookie by name. JSESSIONID is any Java servlet, so it names java, not a server.
var cookies = []hint{
	{"ltpatoken", "websphere"},
	{"jsessionid", "java"},
}

// A proxy in front adds this header. Apigee names itself; a bare Via only says "a proxy is there".
var fronts = []hint{
	{"apigee", "apigee"},
}

// A word in an error page body that names the stack. A normal 404 or 500 should name nothing.
var errorWords = []hint{
	{"org.springframework", "spring"},
	{"whitelabel error page", "spring"},
	{"org.apache.struts", "struts"},
	{"apache tomcat", "tomcat"},
	{"websphere application server", "websphere"},
	{"jakarta.servlet", "java"},
	{"javax.servlet", "java"},
}

// hit is the first technology whose word is in the text.
func hit(text string, table []hint) (hint, bool) {
	text = strings.ToLower(text)
	for _, one := range table {
		if strings.Contains(text, one.word) {
			return one, true
		}
	}
	return hint{}, false
}

// banner reads what the server and the front say about themselves in their headers.
func banner(run *campaign.Run) error {
	answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: run.Text("base"), Note: "reading the banners"})
	if err != nil {
		return err
	}
	shown := []string{answer.Evidence}
	if answer.Status == 0 {
		run.Limit("survey.banner", "reachable", false, observed.Saw(observed.Unreachable, observed.V(observed.NameError, answer.Body)), shown)
		run.Known["base"] = nil
		return nil
	}
	server, by := answer.Header("server"), answer.Header("x-powered-by")
	named := observed.Counted{}
	if found, ok := hit(server, banners); ok {
		run.Fact("banner_server", server, shown, found.technology)
		named = append(named, observed.Entry{Key: "Server", Value: server})
	}
	if found, ok := hit(by, powered); ok {
		run.Fact("banner_powered", by, shown, found.technology)
		named = append(named, observed.Entry{Key: "X-Powered-By", Value: by})
	}
	if found, ok := hit(answer.Header("set-cookie"), cookies); ok {
		run.Fact("banner_cookie", strings.ToUpper(found.word), shown, found.technology)
	}
	extra := []string{}
	for name, value := range answer.Headers {
		if strings.HasPrefix(name, "x-") {
			extra = append(extra, name+":"+value)
		}
	}
	sort.Strings(extra)
	if found, ok := hit(answer.Header("via")+" "+strings.Join(extra, " "), fronts); ok {
		run.Fact("banner_front", found.word, shown, found.technology)
	} else if via := answer.Header("via"); via != "" {
		run.Note("proxy_unnamed", via)
	}
	// A version is a digit in a banner. Naming the product is a hint; naming the version is worse,
	// it points a reader straight at the known flaws of that build.
	version := strings.ContainsFunc(server+by, unicode.IsDigit)
	seen := observed.Saw(observed.NoProductNamed)
	if len(named) > 0 {
		seen = observed.Saw(observed.ProductNamed, observed.V(observed.NameHeaders, named))
	}
	run.Verdict("survey.banner", "quiet", len(named) == 0, seen, shown, "")
	if len(named) > 0 && version {
		versions := []string{}
		for _, entry := range named {
			versions = append(versions, entry.Value.(string))
		}
		run.Limit("survey.banner", "version", true, observed.Saw(observed.VersionVisible, observed.V(observed.NameVersions, versions)), shown)
	}
	return nil
}

// errorPage reads what an error page gives away. A page for an address that does not exist should
// name nothing.
func errorPage(run *campaign.Run) error {
	random := make([]byte, 8)
	_, _ = rand.Read(random)
	answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: campaign.Join(run.Text("root"), "/"+hex.EncodeToString(random)),
		Note: "an address that does not exist"})
	if err != nil {
		return err
	}
	if answer.Status == 0 {
		return nil
	}
	shown := []string{answer.Evidence}
	if found, ok := hit(answer.Body, errorWords); ok {
		run.Fact("error_stack", found.word, shown, found.technology)
		run.Verdict("survey.errors", "generic", false,
			observed.Saw(observed.ErrorPageNamesStack, observed.V(observed.NameWord, found.word), observed.V(observed.NameStatus, answer.Status)), shown, "")
		return nil
	}
	run.Verdict("survey.errors", "generic", true, observed.Saw(observed.ErrorPageGeneric, observed.V(observed.NameStatus, answer.Status)), shown, "")
	return nil
}
