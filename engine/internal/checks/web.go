package checks

import (
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// The application front, read without a payload.
//
// One GET of the application page (the first declared appUrls). From that one answer, two checks:
// the script side of its content security policy, and whether each script or stylesheet the page
// loads from another origin carries an integrity attribute. Nothing on another origin is
// contacted: a cross-origin tag is read, never fetched. No script is run and nothing is injected.
//
// The page is fetched once and kept on the run: whichever of the two checks runs first reads it,
// the other reuses it. A page that does not answer 2xx (a redirect to a login, a block of a front)
// is not the application page: both checks say so as a limit, and judge nothing.
//
// Everything here is ASCII and written by hand, an address included: the first engine reads the
// same page the same way, and no library of either language decides a verdict.

var (
	pageComment = regexp.MustCompile(`(?s)<!--.*?-->`)
	pageTag     = regexp.MustCompile(`<([sS][cC][rR][iI][pP][tT]|[lL][iI][nN][kK])\b([^>]*?)/?>`)
	pageMeta    = regexp.MustCompile(`<[mM][eE][tT][aA]\b([^>]*?)/?>`)
	pageAttr    = regexp.MustCompile(`([\w:-]+)(?:[ \t\n\v\f\r]*=[ \t\n\v\f\r]*("[^"]*"|'[^']*'|[^ \t\n\v\f\r"'>]+))?`)
	// Several headers come on several lines; a comma separates two policies in one.
	policyBreak = regexp.MustCompile(`[\n,]`)
	addressEnd  = regexp.MustCompile(`[/?#\\]`)
)

var (
	nonceOrHash = []string{"'nonce-", "'sha256-", "'sha384-", "'sha512-"}
	wideSources = []string{"*", "http:", "https:", "http://*", "https://*"}
	// What is reported, in this order.
	weakTokens = []string{"'unsafe-inline'", "'unsafe-eval'", "*"}
	// What a preload must load for an integrity attribute to apply.
	preloads    = []string{"script", "style"}
	schemePorts = map[string]int{"http": 80, "https": 443}
)

// readPage names the address of the application page: the first declared appUrls. No request is sent here.
func readPage(run *campaign.Run) {
	if pages := run.Target.Lines("appUrls"); len(pages) > 0 {
		run.Known["page"] = pages[0]
	}
}

// pageOf is the application page, read once and kept on the run, so both checks read the same answer.
func pageOf(run *campaign.Run) (*campaign.Page, error) {
	if run.Page == nil {
		address := run.Text("page")
		answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: address, Note: "reading the application page"})
		if err != nil {
			return nil, err
		}
		run.Page = &campaign.Page{URL: address, Status: answer.Status, Body: answer.Body, Headers: answer.Headers, Evidence: answer.Evidence}
	}
	return run.Page, nil
}

// unread says why the page cannot be judged, once, and reports whether it can. Nothing came back,
// or what came back is not the page: a redirect, an error, a block.
func unread(run *campaign.Run, page *campaign.Page) bool {
	if page.Status >= 200 && page.Status < 300 {
		return false
	}
	if !page.Said {
		page.Said = true
		said := observed.Saw(observed.StatusReceived, observed.V(observed.NameStatus, page.Status))
		if page.Status == 0 {
			said = observed.Saw(observed.Unreachable, observed.V(observed.NameError, page.Body))
		}
		run.Limit("app.web.csp", "reachable", false, said, []string{page.Evidence})
	}
	return true
}

func asciiSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r'
}

// pageWords are the words of a text, cut at the ASCII spaces.
func pageWords(text string) []string { return strings.FieldsFunc(text, asciiSpace) }

// asciiLower is a text with its ASCII capitals in lower case, and nothing else changed.
func asciiLower(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, text)
}

// attributes are the attributes of a tag, by name in lower case, each value without its quotes.
func attributes(text string) map[string]string {
	out := map[string]string{}
	for _, match := range pageAttr.FindAllStringSubmatch(text, -1) {
		value := match[2]
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') {
			value = value[1 : len(value)-1]
		}
		out[asciiLower(match[1])] = value
	}
	return out
}

// origin is the scheme, host and port of an http or https address, the port of the scheme when none
// is written. Not ok for anything else: a relative path, a data: address, a port that is not a number.
type origin struct {
	scheme, host string
	port         int
}

func originOf(address string) (origin, bool) {
	scheme, rest, found := strings.Cut(strings.Join(pageWords(address), ""), "://")
	scheme = asciiLower(scheme)
	standard, known := schemePorts[scheme]
	if !found || !known {
		return origin{}, false
	}
	authority := addressEnd.Split(rest, 2)[0]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	var host, port string
	if strings.HasPrefix(authority, "[") {
		inside, after, closed := strings.Cut(authority, "]")
		host, port = inside, after
		if closed {
			host += "]"
		}
		port = strings.TrimPrefix(port, ":")
	} else {
		host, port, _ = strings.Cut(authority, ":")
	}
	if host == "" {
		return origin{}, false
	}
	if port == "" {
		return origin{scheme, asciiLower(host), standard}, true
	}
	if len(port) > 5 || strings.IndexFunc(port, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return origin{}, false
	}
	number, _ := strconv.Atoi(port)
	return origin{scheme, asciiLower(host), number}, true
}

// crossOrigin reports whether a subresource address is on another origin than the page. A relative
// path is the same origin. An address that starts with two slashes takes the scheme of the page.
func crossOrigin(page, source string) bool {
	if strings.HasPrefix(source, "//") {
		scheme, _, _ := strings.Cut(page, "://")
		source = scheme + ":" + source
	}
	there, ok := originOf(source)
	if !ok {
		return false
	}
	here, ok := originOf(page)
	return !ok || there != here
}

// policiesOf are the content security policies the page is under: those of its header, then those
// of its meta tags. The browser applies them all together.
func policiesOf(page *campaign.Page) []string {
	found := policyBreak.Split(page.Headers["content-security-policy"], -1)
	for _, match := range pageMeta.FindAllStringSubmatch(pageComment.ReplaceAllString(page.Body, ""), -1) {
		attrs := attributes(match[1])
		if asciiLower(attrs["http-equiv"]) == "content-security-policy" {
			found = append(found, html.UnescapeString(attrs["content"]))
		}
	}
	return slices.DeleteFunc(found, func(policy string) bool { return len(pageWords(policy)) == 0 })
}

// scriptSources are the sources one policy gives for scripts: those of its script-src, or of its
// default-src when it has no script-src. Not ok when it has neither: that policy sets no rule for
// scripts. A directive written twice counts once, the first time, as the browser reads it.
func scriptSources(policy string) ([]string, bool) {
	directives := map[string][]string{}
	for _, part := range strings.Split(policy, ";") {
		words := pageWords(asciiLower(part))
		if len(words) == 0 {
			continue
		}
		if _, written := directives[words[0]]; !written {
			directives[words[0]] = words[1:]
		}
	}
	if sources, ok := directives["script-src"]; ok {
		return sources, true
	}
	sources, ok := directives["default-src"]
	return sources, ok
}

// weakSources is what a list of script sources allows that a strict one does not. The browser
// ignores 'unsafe-inline' when a nonce, a hash or 'strict-dynamic' is there, and ignores the sources
// that stand for any origin when 'strict-dynamic' is there: they are not counted then.
func weakSources(sources []string) []string {
	dynamic := slices.Contains(sources, "'strict-dynamic'")
	guarded := dynamic || slices.ContainsFunc(sources, func(source string) bool {
		return slices.ContainsFunc(nonceOrHash, func(start string) bool { return strings.HasPrefix(source, start) })
	})
	found := []string{}
	if slices.Contains(sources, "'unsafe-inline'") && !guarded {
		found = append(found, "'unsafe-inline'")
	}
	if slices.Contains(sources, "'unsafe-eval'") {
		found = append(found, "'unsafe-eval'")
	}
	if !dynamic && slices.ContainsFunc(sources, func(source string) bool { return slices.Contains(wideSources, source) }) {
		found = append(found, "*")
	}
	return found
}

// applicationWebCsp reads the application page once, and judges the script side of its content security policy.
func applicationWebCsp(run *campaign.Run) error {
	page, err := pageOf(run)
	if err != nil {
		return err
	}
	if unread(run, page) {
		return nil
	}
	policies := policiesOf(page)
	if len(policies) == 0 {
		return nil // no policy here: whether one is present is the verdict of app.csp, not of this check
	}
	var weak [][]string
	for _, policy := range policies {
		if sources, ok := scriptSources(policy); ok {
			weak = append(weak, weakSources(sources))
		}
	}
	shown := []string{page.Evidence}
	if len(weak) == 0 {
		run.Verdict("app.web.csp", "strict", false, observed.Saw(observed.CspScriptsUnrestricted), shown, "")
		return nil
	}
	// Several policies apply together: a script must pass each one, so only what all of them allow is open.
	allows := []string{}
	for _, token := range weakTokens {
		if !slices.ContainsFunc(weak, func(found []string) bool { return !slices.Contains(found, token) }) {
			allows = append(allows, token)
		}
	}
	if len(allows) > 0 {
		run.Verdict("app.web.csp", "strict", false, observed.Saw(observed.CspScriptSrcWeak, observed.V(observed.NameAllows, allows)), shown, "")
		return nil
	}
	run.Verdict("app.web.csp", "strict", true, observed.Saw(observed.CspScriptSrcStrict), shown, "")
	return nil
}

// loads is the address a tag loads a script or a stylesheet from, or nothing. A link counts when it
// is a stylesheet, a modulepreload, or a preload of a script or a style.
func loads(kind string, attrs map[string]string) string {
	if asciiLower(kind) == "script" {
		return attrs["src"]
	}
	rel := pageWords(asciiLower(attrs["rel"]))
	if slices.Contains(rel, "stylesheet") || slices.Contains(rel, "modulepreload") ||
		(slices.Contains(rel, "preload") && slices.Contains(preloads, asciiLower(attrs["as"]))) {
		return attrs["href"]
	}
	return ""
}

// applicationWebSri reads the script and stylesheet tags of the page already fetched, and says which
// cross-origin ones carry no integrity attribute. Nothing on another origin is contacted.
func applicationWebSri(run *campaign.Run) error {
	page, err := pageOf(run)
	if err != nil {
		return err
	}
	if unread(run, page) {
		return nil
	}
	missing, crossed, body := []string{}, 0, pageComment.ReplaceAllString(page.Body, "")
	base := baseOf(page, body)
	for _, match := range pageTag.FindAllStringSubmatch(body, -1) {
		attrs := attributes(match[2])
		source := loads(match[1], attrs)
		if source != "" && crossOrigin(page.URL, resolve(base, source)) {
			crossed++
			if len(pageWords(attrs["integrity"])) == 0 {
				missing = append(missing, source)
			}
		}
	}
	shown := []string{page.Evidence}
	switch {
	case crossed == 0:
		run.Verdict("app.web.sri", "integrity", true, observed.Saw(observed.NoCrossOriginScript), shown, "")
	case len(missing) > 0:
		run.Verdict("app.web.sri", "integrity", false, observed.Saw(observed.ScriptWithoutIntegrity, observed.V(observed.NameScripts, missing)), shown, "")
	default:
		run.Verdict("app.web.sri", "integrity", true, observed.Saw(observed.ScriptsIntegritySeen), shown, "")
	}
	return nil
}
