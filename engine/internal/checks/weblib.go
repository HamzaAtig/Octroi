package checks

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	data "github.com/HamzaAtig/Octroi/engine/engine"
	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// What the front checks read beside the page: the version each known library writes of itself, the
// source map beside a script, the listing of a directory. What they look for is data (front.json),
// shared with the first engine. An address is resolved by hand, the same steps in both engines.

type frontMark struct {
	In   string
	Text string
	Gap  int
}

type frontFlaw struct {
	ID     string
	Ranges []struct{ From, Below string }
}

type frontLibrary struct {
	ID, Label, Technology string
	Marks                 []frontMark
	Supported             []int
	Flaws                 []frontFlaw
}

type frontRules struct {
	Scripts   int
	Libraries []frontLibrary
	Maps      struct {
		Suffix string
		Holds  []string
		Any    []string
		Source string
	}
	Listing struct {
		Most        int
		Directories []string
		Signs       []string
	}
}

// front is what the checks look for, read once from front.json.
var front = sync.OnceValue(func() frontRules {
	var rules frontRules
	raw, err := data.Files.ReadFile("front.json")
	if err == nil {
		err = json.Unmarshal(raw, &rules)
	}
	if err != nil {
		panic("front.json: " + err.Error())
	}
	return rules
})

var (
	pageBase  = regexp.MustCompile(`<[bB][aA][sS][eE]\b([^>]*?)/?>`)
	tidyDrops = strings.NewReplacer("\t", "", "\n", "", "\r", "")
)

// What a version holds after a dash.
const versionSuffix = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-"

// tidy is an address as a browser takes it from an attribute: no tab or line break, no space around
// it, a space inside written %20.
func tidy(ref string) string {
	return strings.ReplaceAll(strings.Trim(tidyDrops.Replace(ref), " \f\v"), " ", "%20")
}

// normal is a path with its . and .. steps taken, its query kept.
func normal(full string) string {
	path, query, asked := strings.Cut(full, "?")
	steps := []string{}
	for _, step := range strings.Split(path, "/")[1:] {
		switch step {
		case "..":
			if len(steps) > 0 {
				steps = steps[:len(steps)-1]
			}
		case ".":
		default:
			steps = append(steps, step)
		}
	}
	out := "/" + strings.Join(steps, "/")
	if (strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..")) && !strings.HasSuffix(out, "/") {
		out += "/"
	}
	if asked {
		out += "?" + query
	}
	return out
}

// splitAddress is an http or https address as its root (scheme and authority) and its path, which
// starts with a slash.
func splitAddress(address string) (root, path string) {
	scheme, rest, _ := strings.Cut(address, "://")
	authority, path, slash := strings.Cut(rest, "/")
	if !slash {
		return scheme + "://" + authority, "/"
	}
	return scheme + "://" + authority, "/" + path
}

// resolve is the address a reference of the page leads to, or nothing: an empty reference, a
// fragment, or an address that is not http or https (data:, javascript:). base is an http or https
// address.
func resolve(base, ref string) string {
	ref, _, _ = strings.Cut(tidy(ref), "#")
	if ref == "" {
		return ""
	}
	if low := asciiLower(ref); strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return ref
	}
	root, path := splitAddress(base)
	if strings.HasPrefix(ref, "//") {
		scheme, _, _ := strings.Cut(base, "://")
		return scheme + ":" + ref
	}
	first := ref
	if at := strings.IndexAny(ref, "/?"); at >= 0 {
		first = ref[:at]
	}
	if strings.Contains(first, ":") {
		return ""
	}
	path, _, _ = strings.Cut(path, "?")
	switch {
	case strings.HasPrefix(ref, "/"):
		return root + normal(ref)
	case strings.HasPrefix(ref, "?"):
		return root + path + ref
	}
	return root + normal(path[:strings.LastIndex(path, "/")+1]+ref)
}

// baseOf is the address the references of the page are resolved against: its base tag, or its own address.
func baseOf(page *campaign.Page, body string) string {
	if found := pageBase.FindStringSubmatch(body); found != nil {
		if base := resolve(page.URL, attributes(found[1])["href"]); base != "" {
			return base
		}
	}
	return page.URL
}

// own are the addresses of the scripts the page loads from its own origin, in the order of the page,
// each once. With stylesheets: every script and every link of its own origin.
func own(page *campaign.Page, stylesheets bool) []string {
	body, found := pageComment.ReplaceAllString(page.Body, ""), []string{}
	base := baseOf(page, body)
	here, known := originOf(page.URL)
	for _, match := range pageTag.FindAllStringSubmatch(body, -1) {
		attrs := attributes(match[2])
		source := ""
		if asciiLower(match[1]) == "script" {
			source = attrs["src"]
		} else {
			rel := pageWords(asciiLower(attrs["rel"]))
			script := slices.Contains(rel, "modulepreload") || (slices.Contains(rel, "preload") && asciiLower(attrs["as"]) == "script")
			if script || stylesheets {
				source = attrs["href"]
			}
		}
		if source == "" {
			continue
		}
		address := resolve(base, source)
		there, ok := originOf(address)
		if address != "" && ok == known && there == here && !slices.Contains(found, address) {
			found = append(found, address)
		}
	}
	return found
}

// scriptsOf are the first scripts of the page's own origin, read once and kept with the page.
func scriptsOf(run *campaign.Run, page *campaign.Page) ([]campaign.Script, error) {
	if !page.ScriptsRead {
		scripts := []campaign.Script{}
		addresses := own(page, false)
		for _, address := range addresses[:min(len(addresses), front().Scripts)] {
			answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: address, Note: "reading a script of the page"})
			if err != nil {
				return nil, err
			}
			scripts = append(scripts, campaign.Script{URL: address, Status: answer.Status, Body: answer.Body, Evidence: answer.Evidence})
		}
		page.Scripts, page.ScriptsRead = scripts, true
	}
	return page.Scripts, nil
}

// version is a version as a library writes it: its three numbers, and the text as written.
type version struct {
	numbers [3]int
	shown   string
}

// versionAt is the version written at a place of a text: three numbers with dots, and what follows
// a dash. It gives where the version ends. Not ok when there is none there.
func versionAt(text string, at int) (version, int, bool) {
	var numbers [3]int
	here := at
	for index := range 3 {
		end := here
		for end < len(text) && end-here < 6 && text[end] >= '0' && text[end] <= '9' {
			end++
		}
		if end == here {
			return version{}, 0, false
		}
		numbers[index], _ = strconv.Atoi(text[here:end])
		here = end
		if index < 2 {
			if here >= len(text) || text[here] != '.' {
				return version{}, 0, false
			}
			here++
		}
	}
	end := here
	if here < len(text) && text[here] == '-' {
		end = here + 1
		for end < len(text) && end-here < 24 && strings.IndexByte(versionSuffix, text[end]) >= 0 {
			end++
		}
	}
	return version{numbers, text[at:end]}, end, true
}

// versionsIn are the versions a text holds after a mark. With a gap: the version is between quotes,
// within that many characters of the mark. A version of zeros is a placeholder, not a version.
func versionsIn(text string, mark frontMark) []version {
	found, start := []version{}, 0
	for range 50 {
		at := strings.Index(text[start:], mark.Text)
		if at < 0 || len(found) == 8 {
			break
		}
		start += at + len(mark.Text)
		var read version
		ok := false
		if mark.Gap == 0 {
			read, _, ok = versionAt(text, start)
		}
		for quote := start; quote < min(start+mark.Gap, len(text)); quote++ {
			if text[quote] != '"' && text[quote] != '\'' {
				continue
			}
			var end int
			read, end, ok = versionAt(text, quote+1)
			if ok && end < len(text) && text[end] == text[quote] {
				break
			}
			ok = false
		}
		if ok && read.numbers != [3]int{} && !slices.Contains(found, read) {
			found = append(found, read)
		}
	}
	return found
}

func numberOf(text string) [3]int {
	var numbers [3]int
	for index, part := range strings.SplitN(text, ".", 3) {
		numbers[index], _ = strconv.Atoi(part)
	}
	return numbers
}

// before reports whether a version comes before another.
func before(one, other [3]int) bool { return slices.Compare(one[:], other[:]) < 0 }

// supportedBranch reports whether a version is of a branch still supported. A branch newer than the
// table is one the table does not know yet: it is not called old.
func supportedBranch(library frontLibrary, numbers [3]int) bool {
	return slices.Contains(library.Supported, numbers[0]) || (len(library.Supported) > 0 && numbers[0] > slices.Max(library.Supported))
}

// flawsOf are the known flaws of a version: those whose range holds it.
func flawsOf(library frontLibrary, numbers [3]int) []string {
	found := []string{}
	for _, flaw := range library.Flaws {
		for _, one := range flaw.Ranges {
			if (one.From == "" || !before(numbers, numberOf(one.From))) && before(numbers, numberOf(one.Below)) {
				found = append(found, flaw.ID)
				break
			}
		}
	}
	return found
}

// applicationWebLibraries reads the version each known library writes of itself, on the page and in
// its own scripts, and compares it with what is supported and with the known flaws. Nothing is run.
func applicationWebLibraries(run *campaign.Run) error {
	page, err := pageOf(run)
	if err != nil {
		return err
	}
	if unread(run, page) {
		return nil
	}
	scripts, err := scriptsOf(run, page)
	if err != nil {
		return err
	}
	type source struct{ text, evidence string }
	type line struct {
		name, technology, evidence string
		flaws                      []string
		old                        bool
	}
	read := []line{} // one line by library and version
	for _, library := range front().Libraries {
		seenHere := [][3]int{}
		for _, mark := range library.Marks {
			sources := []source{}
			if mark.In == "page" {
				sources = append(sources, source{page.Body, page.Evidence})
			} else {
				for _, script := range scripts {
					if script.Status >= 200 && script.Status < 300 {
						sources = append(sources, source{script.Body, script.Evidence})
					}
				}
			}
			for _, from := range sources {
				for _, found := range versionsIn(from.text, mark) {
					if !slices.Contains(seenHere, found.numbers) {
						seenHere = append(seenHere, found.numbers)
						read = append(read, line{library.Label + " " + found.shown, library.Technology, from.evidence,
							flawsOf(library, found.numbers), !supportedBranch(library, found.numbers)})
					}
				}
			}
		}
	}
	if len(read) == 0 {
		run.Limit("app.web.libraries", "read", true, observed.Saw(observed.LibraryNotRead), []string{page.Evidence})
		return nil
	}
	shown, names, old, flaws := []string{}, []string{}, []string{}, observed.Counted{}
	for _, one := range read {
		run.Fact("library_version", one.name, []string{one.evidence}, one.technology)
		if !slices.Contains(shown, one.evidence) {
			shown = append(shown, one.evidence)
		}
		names = append(names, one.name)
		if one.old {
			old = append(old, one.name)
		}
		if len(one.flaws) > 0 {
			flaws = append(flaws, observed.Entry{Key: one.name, Value: one.flaws})
		}
	}
	if len(old) > 0 {
		run.Verdict("app.web.libraries", "supported", false, observed.Saw(observed.LibraryUnsupported, observed.V(observed.NameLibraries, old)), shown, "")
	} else {
		run.Verdict("app.web.libraries", "supported", true, observed.Saw(observed.LibrariesSupported, observed.V(observed.NameLibraries, names)), shown, "")
	}
	if len(flaws) > 0 {
		run.Verdict("app.web.libraries", "patched", false, observed.Saw(observed.LibraryKnownFlaws, observed.V(observed.NameFlaws, flaws)), shown, "")
	} else {
		run.Verdict("app.web.libraries", "patched", true, observed.Saw(observed.LibrariesPatched, observed.V(observed.NameLibraries, names)), shown, "")
	}
	return nil
}

// isMap reports whether a body is a source map: a JSON object that holds the keys of one.
func isMap(body string) bool {
	rule := front().Maps
	holds := func(word string) bool { return strings.Contains(body, word) }
	start := strings.TrimLeftFunc(strings.TrimPrefix(body, "\ufeff"), asciiSpace)
	return strings.HasPrefix(start, "{") && !slices.ContainsFunc(rule.Holds, func(word string) bool { return !holds(word) }) &&
		slices.ContainsFunc(rule.Any, holds)
}

// applicationWebMaps asks for the source map beside each script of the page's own origin. A map
// that is served gives the names and often the source of the application. What comes back is
// not kept in the record, only its size and its digest: the source of an application is not copied.
func applicationWebMaps(run *campaign.Run) error {
	page, err := pageOf(run)
	if err != nil {
		return err
	}
	if unread(run, page) {
		return nil
	}
	rule, addresses := front().Maps, own(page, false)
	addresses = addresses[:min(len(addresses), front().Scripts)]
	if len(addresses) == 0 {
		run.Limit("app.web.maps", "scripts", true, observed.Saw(observed.NoPageScript), []string{page.Evidence})
		return nil
	}
	served, shown, asked := []string{}, []string{}, []string{}
	var first *campaign.Answer
	source := false
	for _, address := range addresses {
		address, _, _ = strings.Cut(address, "?")
		address += rule.Suffix
		answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: address, Note: "the source map beside a script of the page", Private: true})
		if err != nil {
			return err
		}
		asked = append(asked, answer.Evidence)
		if answer.Status >= 200 && answer.Status < 300 && isMap(answer.Body) {
			_, path := splitAddress(address)
			served, shown = append(served, path), append(shown, answer.Evidence)
			if first == nil {
				first = answer
			}
			source = source || strings.Contains(answer.Body, rule.Source)
		}
	}
	if len(served) == 0 {
		run.Verdict("app.web.maps", "hidden", true, observed.Saw(observed.NoSourceMap), asked, "")
		return nil
	}
	grants := ""
	if source {
		grants = "read_source"
	}
	values := append([]observed.Pair{observed.V(observed.NamePaths, served)}, campaign.Played(nil, first, nil)...)
	run.Verdict("app.web.maps", "hidden", false, observed.Saw(observed.SourceMapServed, values...), shown, grants)
	return nil
}

// folder is the address of the directory an address is in.
func folder(address string) string {
	root, path := splitAddress(address)
	path, _, _ = strings.Cut(path, "?")
	return root + path[:strings.LastIndex(path, "/")+1]
}

// applicationWebListing asks for the directories the page loads its files from, and for a few usual
// ones beside the page. A server that lists a directory gives every file in it, referenced or not.
func applicationWebListing(run *campaign.Run) error {
	page, err := pageOf(run)
	if err != nil {
		return err
	}
	if unread(run, page) {
		return nil
	}
	rule, home, found := front().Listing, folder(page.URL), []string{}
	candidates := []string{}
	for _, one := range own(page, true) {
		candidates = append(candidates, folder(one))
	}
	for _, path := range rule.Directories {
		candidates = append(candidates, home+strings.TrimLeft(path, "/"))
	}
	for _, address := range candidates {
		if address != home && !slices.Contains(found, address) {
			found = append(found, address)
		}
	}
	listed, shown, asked := []string{}, []string{}, []string{}
	var first *campaign.Answer
	for _, address := range found[:min(len(found), rule.Most)] {
		answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: address, Note: "a directory of the application"})
		if err != nil {
			return err
		}
		asked = append(asked, answer.Evidence)
		if answer.Status >= 200 && answer.Status < 300 && slices.ContainsFunc(rule.Signs, func(sign string) bool { return strings.Contains(answer.Body, sign) }) {
			_, path := splitAddress(address)
			listed, shown = append(listed, path), append(shown, answer.Evidence)
			if first == nil {
				first = answer
			}
		}
	}
	if len(listed) == 0 {
		run.Verdict("app.web.listing", "closed", true, observed.Saw(observed.NoDirectoryListed), asked, "")
		return nil
	}
	values := append([]observed.Pair{observed.V(observed.NamePaths, listed)}, campaign.Played(nil, first, nil)...)
	run.Verdict("app.web.listing", "closed", false, observed.Saw(observed.DirectoryListed, values...), shown, "")
	return nil
}
