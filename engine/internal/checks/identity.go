package checks

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"strings"

	"github.com/HamzaAtig/Octroi/engine/internal/campaign"
	"github.com/HamzaAtig/Octroi/engine/internal/observed"
)

// Identity layer, the part this engine plays: who the target is, whether its door is closed, and
// what a token made for one thing does for another. The checks that forge a token (alg none, a
// tampered signature, key confusion, a guessed secret, a key from elsewhere) are not here yet; nor
// is the single-sign-on return address. They are named in checks_test.go as not ported.
//
// Every request here is a read with a value in the Authorization header, or a plain GET of a route
// the target declared. The engine forges nothing.

// attacker is a name that never resolves (RFC 2606).
const attacker = "attacker.invalid"

// spelling is another way to write one address. A rule written for the exact address may not see it.
type spelling struct {
	name string
	of   func(string) string
}

var spellings = []spelling{
	{"a slash at the end", func(p string) string { return p + "/" }},
	{"capital letters", strings.ToUpper},
	{"a doubled slash", func(p string) string { return "/" + p }},
	{"a dot segment at the end", func(p string) string { return p + "/." }},
	{"a path parameter", func(p string) string { return p + ";a" }},
	{"an extension", func(p string) string { return p + ".json" }},
}

// notToken is a value a filter may take for an anonymous caller that is allowed. None is a token.
// {random} is replaced by a value drawn for the request.
type notToken struct {
	value string
	label observed.Label
}

var notTokens = []notToken{
	{"Bearer", observed.LabelBearerAlone},
	{"Bearer null", observed.LabelWordNull},
	{"Bearer undefined", observed.LabelWordUndefined},
	{"Unknown {random}", observed.LabelUnknownScheme},
}

// The methods that change something. Sent only when the target allows tests that change data.
var writingMethods = []string{"POST", "PUT", "PATCH", "DELETE"}

// Where an application may read a tenant the caller names instead of the one of the token.
var tenantHeaders = []string{"X-Tenant-ID", "X-Tenant", "X-Org-ID", "X-Organization-ID"}
var tenantParameters = []string{"tenant", "tenantId", "tenant_id", "org"}

// Cookies of a login page that hold no secret and are read by the page itself, by product.
var readableCookies = map[string]bool{"KC_AUTH_SESSION_HASH": true}

// token is a JWT read, not one built: its header, its payload, and its three parts.
type jwtToken struct {
	header  map[string]any
	payload map[string]any
	parts   []string
}

// tokenError is a request that made the target answer with a server error.
type tokenError struct {
	name     any // a label of the closed list, or the text of a try that has none
	status   int
	evidence string
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randURL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func unb64(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(text, "="))
}

// parse reads a token, or says it is not one.
func parse(raw string) (*jwtToken, bool) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, false
	}
	head, err1 := unb64(parts[0])
	body, err2 := unb64(parts[1])
	if err1 != nil || err2 != nil {
		return nil, false
	}
	var header, payload map[string]any
	if json.Unmarshal(head, &header) != nil || json.Unmarshal(body, &payload) != nil {
		return nil, false
	}
	return &jwtToken{header, payload, parts}, true
}

func refused(status int) bool {
	return status == 401 || status == 403 || (status >= 300 && status < 400)
}

func served(status int) bool {
	return status >= 200 && status < 300
}

// letIn: served, a 2xx that is not a refusal in words.
func letIn(run *campaign.Run, answer *campaign.Answer) bool {
	return served(answer.Status) && !run.Declined(answer)
}

// keptOut: not served and answered as a client that may not come in: any 3xx or 4xx, or a refusal in
// words. A target may refuse with a 404 or a 400 as well as with a 401.
func keptOut(run *campaign.Run, answer *campaign.Answer) bool {
	return (answer.Status >= 300 && answer.Status < 500) || run.Declined(answer)
}

// turnedAway: refused by its status, or in the words the target declares for a refusal it answers 200.
func turnedAway(run *campaign.Run, answer *campaign.Answer) bool {
	return refused(answer.Status) || run.Declined(answer)
}

func loopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

// bearer sends a read of the protected route with a value in the Authorization header. The value is
// kept from the record, shown as its name.
func bearer(run *campaign.Run, value, name, note string) (*campaign.Answer, error) {
	if note == "" {
		note = name
	}
	return run.Client.Send(campaign.Request{Method: "GET", URL: run.Text("route"),
		Headers: []campaign.Header{{Name: "Authorization", Value: "Bearer " + value}},
		Shown:   map[string]string{"Authorization": "Bearer <" + name + ">"}, Note: note})
}

func asText(value any, def string) string {
	if value == nil {
		return def
	}
	if s, ok := value.(string); ok {
		return s
	}
	return fmt.Sprint(value)
}

func asNumber(value any) (float64, bool) {
	f, ok := value.(float64)
	return f, ok
}

// strList reads a value of published metadata as a list of texts.
func strList(value any) []string {
	out := []string{}
	if list, ok := value.([]any); ok {
		for _, one := range list {
			out = append(out, asText(one, ""))
		}
	}
	return out
}

// addTokenError keeps a request that made the target answer with a server error.
func addTokenError(run *campaign.Run, name any, status int, evidence string) {
	errors, _ := run.Known["token_errors"].([]tokenError)
	run.Known["token_errors"] = append(errors, tokenError{name, status, evidence})
}

// --- first requests: what the target is ---

func identityEntry(run *campaign.Run) error {
	known := run.Known
	bare, err := run.Client.Send(campaign.Request{Method: "GET", URL: run.Text("route"), Note: "no token"})
	if err != nil {
		return err
	}
	if bare.Status == 0 {
		run.Limit("id.entry", "reachable", false, observed.Saw(observed.Unreachable, observed.V(observed.NameError, bare.Body)), []string{bare.Evidence})
		known["route"] = nil
		return nil
	}
	if run.FrontBlock(bare.Status) {
		// The front stopped the caller, not the application: the route read proves nothing. The needs it
		// would establish are marked blocked, so the checks that rest on them say the target stopped and
		// a resume replays them, instead of a silent "needs".
		for _, need := range []string{"guarded", "accepted", "forged"} {
			run.Blocked[need] = bare.Evidence
		}
		run.Note("route_blocked", run.Text("route"))
		return nil
	}
	away := keptOut(run, bare)
	// Served is a 2xx. An error of the server serves nothing: it is no failure, and no refusal to build on.
	run.Verdict("id.entry", "no-token", !letIn(run, bare),
		observed.Saw(observed.ServedWithoutToken, append([]observed.Pair{observed.V(observed.NameStatus, bare.Status)}, campaign.Played(nil, bare, nil)...)...),
		[]string{bare.Evidence}, "reach_without_token")
	if away {
		known["refused_in_words"] = run.Declined(bare) // a refusal answered 200: a HEAD shows none of its words
		known["guarded"] = run.Text("route")           // the route asks for a token: what falls beside its rule can be judged
		known["refusal"] = campaign.Shot(bare)         // the control of every later try on this route: what no token gets
	}
	junk, err := bearer(run, randURL(32), "random value", "")
	if err != nil {
		return err
	}
	run.Verdict("id.entry", "random", !letIn(run, junk),
		observed.Saw(observed.ServedRandomToken, append([]observed.Pair{observed.V(observed.NameStatus, junk.Status)}, campaign.Played(bare, junk, nil)...)...),
		[]string{junk.Evidence}, "reach_without_token")
	known["forged"] = true
	if junk.Status >= 500 {
		addTokenError(run, "a random value", junk.Status, junk.Evidence)
	}
	if strings.Contains(strings.ToLower(bare.Header("www-authenticate")), "bearer") {
		run.Fact("auth_bearer", "", []string{bare.Evidence}, "")
	}
	value := run.Text("token")
	if value == "" {
		return nil
	}
	real, err := bearer(run, value, "token of the test account", "the test account (control)")
	if err != nil {
		return err
	}
	if away {
		accepted := letIn(run, real)
		// A control, not a defense: a test token the target refuses is a limit of this run, not its failure.
		run.Limit("id.entry", "control", accepted, observed.Saw(observed.TestTokenRefused, observed.V(observed.NameStatus, real.Status)), []string{real.Evidence})
		known["token_refused"] = !accepted
		if run.FrontBlock(real.Status) {
			run.Blocked["accepted"] = real.Evidence // the front blocked the token read, not the application
		}
		if accepted {
			known["served"] = campaign.Shot(real) // the control of a token that must not pass: what the real one gets
			known["baseline"], known["accepted"] = bare.Status, real.Status
		}
	} else if letIn(run, bare) {
		// The route answers to everyone: a forged token would prove nothing.
		run.Note("route_open", run.Text("route"))
		if len(run.Refusals) == 0 && served(real.Status) && bare.Body == junk.Body && junk.Body != real.Body {
			// No token and a random token get one same answer, and the test account another. It may be a
			// refusal answered 200: only its words, declared on the target, can tell.
			run.Note("refusal_maybe_in_200", run.Text("route"))
		}
	}
	if parsed, ok := parse(value); ok {
		known["jwt"] = parsed
		run.Fact("token_jwt", asText(parsed.header["alg"], "?"), []string{real.Evidence}, "jwt")
		if iss := asText(parsed.payload["iss"], ""); iss != "" {
			run.Fact("issuer_named", iss, []string{real.Evidence}, "")
		}
	}
	return nil
}

func identityIssuer(run *campaign.Run) error {
	known := run.Known
	payload := map[string]any{}
	if tok, ok := known["jwt"].(*jwtToken); ok {
		payload = tok.payload
	}
	address := run.Text("issuer_declared")
	if address == "" {
		address = asText(payload["iss"], "")
	}
	if !strings.HasPrefix(address, "http") {
		return nil
	}
	known["issuer"] = address
	if !run.Scope.Allows(address) {
		run.Note("issuer_out_of_scope", address)
		return nil
	}
	loadIssuer(run, address)
	return nil
}

// loadIssuer reads what the issuer publishes and its keys. A 403 or 429 is the target blocking the
// caller, not an absence: it is recorded (Blocked) so the checks that rest on the metadata can ask
// again, or say the target stopped the read, instead of skipping in silence. Played once by the issuer
// check, and again by the recoverer when the metadata is still missing and was blocked.
func loadIssuer(run *campaign.Run, address string) {
	known := run.Known
	found, err := run.Client.Send(campaign.Request{Method: "GET", URL: strings.TrimRight(address, "/") + "/.well-known/openid-configuration",
		Note: "what the issuer publishes"})
	if err != nil {
		return
	}
	if found.Status == 403 || found.Status == 429 {
		run.Blocked["metadata"] = found.Evidence
		return
	}
	delete(run.Blocked, "metadata")
	var meta map[string]any
	if found.Status != 200 || json.Unmarshal([]byte(found.Body), &meta) != nil || meta == nil {
		run.Note("issuer_metadata_missing", fmt.Sprintf("status %d", found.Status))
		return
	}
	if _, named := meta["issuer"]; !named {
		run.Note("issuer_metadata_missing", fmt.Sprintf("status %d", found.Status))
		return
	}
	known["metadata"], known["metadata_evidence"] = meta, found.Evidence
	run.Fact("issuer_oidc", address, []string{found.Evidence}, "oidc")
	if strings.Contains(address, "/realms/") && strings.Contains(asText(meta["token_endpoint"], ""), "/protocol/openid-connect/") {
		run.Fact("issuer_keycloak", address, []string{found.Evidence}, "keycloak")
	}
	keysAt := asText(meta["jwks_uri"], "")
	if keysAt != "" && run.Scope.Allows(keysAt) {
		keys, err := run.Client.Send(campaign.Request{Method: "GET", URL: keysAt, Note: "the public keys of the issuer"})
		if err != nil {
			return
		}
		var listed map[string]any
		if keys.Status == 200 && json.Unmarshal([]byte(keys.Body), &listed) == nil {
			if set, ok := listed["keys"].([]any); ok && len(set) > 0 {
				known["jwks"], known["jwks_evidence"] = set, keys.Evidence
			}
		}
	} else if keysAt != "" {
		run.Note("keys_out_of_scope", keysAt)
	}
}

// recoverMetadata asks the issuer again, at the address the issuer check kept in Known. Called at most
// once, when a check that needs the metadata is reached and the metadata was blocked.
func recoverMetadata(run *campaign.Run) {
	address := asText(run.Known["issuer"], "")
	if address != "" && run.Scope.Allows(address) {
		loadIssuer(run, address)
	}
}

// --- OpenID Connect: what the issuer publishes ---

func identityOidcMetadata(run *campaign.Run) error {
	known := run.Known
	meta := known["metadata"].(map[string]any)
	proof := []string{run.Text("metadata_evidence")}
	issuer := run.Text("issuer")
	run.Verdict("id.oidc.metadata", "issuer", strings.TrimRight(asText(meta["issuer"], ""), "/") == strings.TrimRight(issuer, "/"),
		observed.Saw(observed.IssuerMismatch, observed.V(observed.NameAsked, issuer), observed.V(observed.NameNamed, asText(meta["issuer"], ""))), proof, "")
	parsed, _ := url.Parse(issuer)
	scheme, host := "", ""
	if parsed != nil {
		scheme, host = parsed.Scheme, parsed.Hostname()
	}
	run.Verdict("id.oidc.metadata", "https", scheme == "https" || loopback(host),
		observed.Saw(observed.IssuerNotHttps, observed.V(observed.NameScheme, scheme)), proof, "")
	algorithms := strList(meta["id_token_signing_alg_values_supported"])
	none := false
	for _, a := range algorithms {
		if strings.ToLower(a) == "none" {
			none = true
		}
	}
	run.Verdict("id.oidc.metadata", "none", !none, observed.Saw(observed.SigningAlgorithms, observed.V(observed.NameAlgorithms, algorithms)), proof, "")
	if set, ok := known["jwks"].([]any); ok {
		small := observed.Counted{}
		for _, raw := range set {
			key, ok := raw.(map[string]any)
			if !ok || asText(key["kty"], "") != "RSA" || key["n"] == nil {
				continue
			}
			modulus, err := unb64(asText(key["n"], ""))
			if err != nil {
				continue
			}
			bits := len(strings.TrimLeft(string(modulus), "\x00")) * 8
			if bits < 2048 {
				small = append(small, observed.Entry{Key: asText(key["kid"], "?"), Value: bits})
			}
		}
		run.Verdict("id.oidc.metadata", "keys", len(small) == 0, observed.Saw(observed.WeakRsaKeys, observed.V(observed.NameKeys, small)), []string{run.Text("jwks_evidence")}, "")
	}
	return nil
}

func identityOidcFlows(run *campaign.Run) error {
	meta := run.Known["metadata"].(map[string]any)
	proof := []string{run.Text("metadata_evidence")}
	methods := strList(meta["code_challenge_methods_supported"])
	pkce := false
	for _, m := range methods {
		if m == "S256" {
			pkce = true
		}
	}
	run.Verdict("id.oidc.flows", "pkce", pkce, observed.Saw(observed.PkceMethods, observed.V(observed.NameMethods, methods)), proof, "")
	implicit := []string{}
	for _, r := range strList(meta["response_types_supported"]) {
		for _, word := range strings.Fields(r) {
			if word == "token" {
				implicit = append(implicit, r)
				break
			}
		}
	}
	run.Limit("id.oidc.flows", "implicit", len(implicit) == 0, observed.Saw(observed.ImplicitResponseTypes, observed.V(observed.NameTypes, implicit)), proof)
	grants := strList(meta["grant_types_supported"])
	password := false
	for _, g := range grants {
		if g == "password" {
			password = true
		}
	}
	run.Limit("id.oidc.flows", "password", !password, observed.Saw(observed.GrantTypes, observed.V(observed.NameGrants, grants)), proof)
	return nil
}

// --- the token of the test account, read not forged ---

func identityJwtHygiene(run *campaign.Run) error {
	tok := run.Known["jwt"].(*jwtToken)
	alg := asText(tok.header["alg"], "")
	prefix := alg
	if len(prefix) > 2 {
		prefix = prefix[:2]
	}
	asym := prefix == "RS" || prefix == "ES" || prefix == "PS" || prefix == "Ed"
	run.Verdict("id.jwt.hygiene", "asymmetric", asym, observed.Saw(observed.TokenSymmetric, observed.V(observed.NameAlgorithm, alg)), nil, "")
	exp, okExp := asNumber(tok.payload["exp"])
	issued, okIssued := asNumber(tok.payload["iat"])
	if !okIssued {
		issued, okIssued = asNumber(tok.payload["nbf"])
	}
	switch {
	case !okExp || !okIssued:
		run.Verdict("id.jwt.hygiene", "lifetime", false, observed.Saw(observed.TokenNoExpiry), nil, "")
	default:
		life := exp - issued
		run.Verdict("id.jwt.hygiene", "lifetime", life <= 3600, observed.Saw(observed.TokenLongLived, observed.V(observed.NameMinutes, int(math.Round(life/60)))), nil, "")
	}
	run.Verdict("id.jwt.hygiene", "audience", hasAudience(tok.payload["aud"]), observed.Saw(observed.TokenNoAudience), nil, "")
	return nil
}

func hasAudience(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	}
	return true
}

// --- single sign-on: a token made for another application ---

func identitySsoAudience(run *campaign.Run) error {
	answer, err := bearer(run, run.Text("other_token"), "token issued for another application", "")
	if err != nil {
		return err
	}
	accepted, _ := run.Known["accepted"].(int)
	run.Verdict("id.sso.audience", "other-app", answer.Status != accepted || run.Declined(answer),
		observed.Saw(observed.ServedOtherAppToken, append([]observed.Pair{observed.V(observed.NameStatus, answer.Status)},
			campaign.Played(run.Known["served"], answer, observed.L(observed.LabelOtherAudience))...)...), []string{answer.Evidence}, "replay_token")
	return nil
}

// --- rights ---

func identityAuthzAdmin(run *campaign.Run) error {
	known := run.Known
	routes, _ := known["admin_routes"].([]string)
	value := run.Text("token")
	openToAll, openToUser, shown := observed.Counted{}, observed.Counted{}, []string{}
	var anonymous, ordinary []observed.Pair // the first route each caller was served: its control and its attack
	var silent []*campaign.Answer           // the routes that gave no answer at all
	// An account the target refused at the entry proves nothing here: its refusal is not a right that held.
	ordinaryAccount := value != "" && known["token_refused"] != true
	for _, route := range routes {
		bare, err := run.Client.Send(campaign.Request{Method: "GET", URL: route, Note: "administration route, no token"})
		if err != nil {
			return err
		}
		if bare.Status == 0 {
			silent = append(silent, bare)
		}
		if letIn(run, bare) {
			openToAll = append(openToAll, observed.Entry{Key: route, Value: bare.Status})
			shown = append([]string{bare.Evidence}, shown...)
			if len(anonymous) == 0 {
				anonymous = campaign.Played(nil, bare, nil)
			}
		} else if ordinaryAccount {
			mine, err := run.Client.Send(campaign.Request{Method: "GET", URL: route,
				Headers: []campaign.Header{{Name: "Authorization", Value: "Bearer " + value}},
				Shown:   map[string]string{"Authorization": "Bearer <token of the test account>"}, Note: "administration route, ordinary account"})
			if err != nil {
				return err
			}
			if letIn(run, mine) {
				openToUser = append(openToUser, observed.Entry{Key: route, Value: mine.Status})
				shown = append([]string{mine.Evidence}, shown...)
				if len(ordinary) == 0 {
					ordinary = campaign.Played(bare, mine, nil)
				}
			}
		}
		if len(shown) == 0 {
			shown = append(shown, bare.Evidence)
		}
	}
	if len(silent) > 0 && len(silent) == len(routes) {
		// No route answered at all: nothing was refused, so nothing held. Said, and not judged.
		run.Limit("id.authz.admin", "reachable", false, observed.Saw(observed.Unreachable, observed.V(observed.NameError, silent[0].Body)), []string{silent[0].Evidence})
		return nil
	}
	run.Verdict("id.authz.admin", "anonymous", len(openToAll) == 0, observed.Saw(observed.ServedWithoutToken, append([]observed.Pair{observed.V(observed.NameRoutes, openToAll)}, anonymous...)...), shown, "act_as_admin")
	if ordinaryAccount {
		run.Verdict("id.authz.admin", "user", len(openToUser) == 0, observed.Saw(observed.ServedOrdinaryAccount, append([]observed.Pair{observed.V(observed.NameRoutes, openToUser)}, ordinary...)...), shown, "act_as_admin")
	}
	return nil
}

// stableRoute is a route of the tenant the test account read twice with the same answer.
type stableRoute struct {
	route    string
	status   int
	body     string
	evidence string // the control read, to show beside a leak
	shot     observed.Tag
}

func identityAuthzTenant(run *campaign.Run) error {
	known := run.Known
	routes, _ := known["tenant_routes"].([]string)
	value := run.Text("token")
	mine := []campaign.Header{{Name: "Authorization", Value: "Bearer " + value}}
	mineShown := map[string]string{"Authorization": "Bearer <token of the test account>"}

	unread, changing := observed.Counted{}, []string{}
	unreadProof, changingProof := []string{}, []string{}
	stable := []stableRoute{}
	for _, route := range routes {
		first, err := run.Client.Send(campaign.Request{Method: "GET", URL: route, Headers: mine, Shown: mineShown, Note: "route of the tenant, its own account (control)"})
		if err != nil {
			return err
		}
		if !letIn(run, first) {
			unread = append(unread, observed.Entry{Key: route, Value: first.Status})
			unreadProof = append(unreadProof, first.Evidence)
			continue
		}
		second, err := run.Client.Send(campaign.Request{Method: "GET", URL: route, Headers: mine, Shown: mineShown, Note: "route of the tenant, read again"})
		if err != nil {
			return err
		}
		if second.Status != first.Status || second.Body != first.Body {
			changing = append(changing, route)
			changingProof = append(changingProof, second.Evidence)
			continue
		}
		stable = append(stable, stableRoute{route, first.Status, first.Body, first.Evidence, campaign.Shot(first)})
	}
	if len(unread) > 0 {
		run.Limit("id.authz.tenant", "control", false, observed.Saw(observed.NotReadByTestAccount, observed.V(observed.NameRoutes, unread)), unreadProof)
	}
	if len(changing) > 0 {
		run.Limit("id.authz.tenant", "unstable", false, observed.Saw(observed.AnswerUnstable, observed.V(observed.NameRoutes, changing)), changingProof)
	}
	if len(stable) == 0 {
		return nil
	}
	if other := run.Text("tenant_token"); other != "" {
		given, shown := observed.Counted{}, []string{}
		var played []observed.Pair
		for _, own := range stable {
			answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: own.route,
				Headers: []campaign.Header{{Name: "Authorization", Value: "Bearer " + other}},
				Shown:   map[string]string{"Authorization": "Bearer <token of another tenant>"}, Note: "route of the tenant, account of another tenant"})
			if err != nil {
				return err
			}
			// Another tenant may read its own data at the same address: only the data of this tenant is a leak.
			if served(answer.Status) && answer.Body == own.body {
				given = append(given, observed.Entry{Key: own.route, Value: answer.Status})
				shown = append([]string{own.evidence, answer.Evidence}, shown...)
				if len(played) == 0 {
					played = campaign.Played(own.shot, answer, nil)
				}
			} else if len(shown) == 0 {
				shown = []string{answer.Evidence}
			}
		}
		run.Verdict("id.authz.tenant", "other-tenant", len(given) == 0, observed.Saw(observed.SameDataOtherTenant, append([]observed.Pair{observed.V(observed.NameRoutes, given)}, played...)...), shown, "read_other_tenant")
	}
	if name := run.Text("other_tenant"); name != "" {
		asked := ""
		for _, parameter := range tenantParameters {
			if asked != "" {
				asked += "&"
			}
			asked += parameter + "=" + url.QueryEscape(name)
		}
		viaHeaders, viaAddress, shown := observed.Counted{}, observed.Counted{}, []string{}
		var played []observed.Pair
		for _, own := range stable {
			headers := append([]campaign.Header{}, mine...)
			for _, header := range tenantHeaders {
				headers = append(headers, campaign.Header{Name: header, Value: name})
			}
			byHeaders, err := run.Client.Send(campaign.Request{Method: "GET", URL: own.route, Headers: headers, Shown: mineShown,
				Note: "route of the tenant, another tenant named in the headers"})
			if err != nil {
				return err
			}
			if letIn(run, byHeaders) && byHeaders.Body != own.body {
				viaHeaders = append(viaHeaders, observed.Entry{Key: own.route, Value: byHeaders.Status})
				shown = append([]string{own.evidence, byHeaders.Evidence}, shown...)
				if len(played) == 0 {
					played = campaign.Played(own.shot, byHeaders, nil)
				}
			} else if len(shown) == 0 {
				shown = []string{byHeaders.Evidence}
			}
			join := "?"
			if strings.Contains(own.route, "?") {
				join = "&"
			}
			byAddress, err := run.Client.Send(campaign.Request{Method: "GET", URL: own.route + join + asked, Headers: mine, Shown: mineShown,
				Note: "route of the tenant, another tenant named in the address"})
			if err != nil {
				return err
			}
			if letIn(run, byAddress) && byAddress.Body != own.body {
				viaAddress = append(viaAddress, observed.Entry{Key: own.route, Value: byAddress.Status})
				shown = append([]string{own.evidence, byAddress.Evidence}, shown...)
				if len(played) == 0 {
					played = campaign.Played(own.shot, byAddress, nil)
				}
			} else if len(shown) == 0 {
				shown = []string{byAddress.Evidence}
			}
		}
		values := []observed.Pair{}
		if len(viaHeaders) > 0 {
			values = append(values, observed.V(observed.NameViaHeaders, viaHeaders))
		}
		if len(viaAddress) > 0 {
			values = append(values, observed.V(observed.NameViaAddress, viaAddress))
		}
		run.Verdict("id.authz.tenant", "named", len(viaHeaders) == 0 && len(viaAddress) == 0,
			observed.Saw(observed.TenantNameBelieved, append(values, played...)...), shown, "read_other_tenant")
	}
	return nil
}

// --- the door, asked in ways its rule may not have foreseen ---

func identityEntryClosed(run *campaign.Run) error {
	known := run.Known
	route := run.Text("guarded")
	head, err := run.Client.Send(campaign.Request{Method: "HEAD", URL: route, Note: "HEAD, no token"})
	if err != nil {
		return err
	}
	// A HEAD carries no body. On a route that refuses in words with status 200, its 200 says nothing.
	if served(head.Status) && known["refused_in_words"] == true {
		run.Limit("id.entry.closed", "method", false, observed.Saw(observed.RefusalUnreadable), []string{head.Evidence})
	} else {
		run.Verdict("id.entry.closed", "method", !served(head.Status),
			observed.Saw(observed.ServedHeadWithoutToken, append([]observed.Pair{observed.V(observed.NameStatus, head.Status)}, campaign.Played(known["refusal"], head, nil)...)...),
			[]string{head.Evidence}, "reach_without_token")
	}
	if known["write"] == true {
		// A rule written for GET may leave the other methods open. An empty body, no token.
		written, shown := observed.Counted{}, []string{}
		var played []observed.Pair
		for _, method := range writingMethods {
			answer, err := run.Client.Send(campaign.Request{Method: method, URL: route, Headers: []campaign.Header{{Name: "Content-Type", Value: "application/json"}},
				Body: []byte("{}"), Note: method + ", no token, an empty body"})
			if err != nil {
				return err
			}
			if letIn(run, answer) {
				written = append(written, observed.Entry{Key: method, Value: answer.Status})
				shown = append([]string{answer.Evidence}, shown...)
				if len(played) == 0 {
					played = campaign.Played(known["refusal"], answer, nil)
				}
			} else if len(shown) == 0 {
				shown = append(shown, answer.Evidence)
			}
		}
		run.Verdict("id.entry.closed", "write", len(written) == 0, observed.Saw(observed.ServedWriteWithoutToken, append([]observed.Pair{observed.V(observed.NameMethods, written)}, played...)...), shown, "reach_without_token")
	}

	parsed, _ := url.Parse(route)
	path := "/"
	if parsed != nil && parsed.Path != "" {
		path = parsed.Path
	}
	spelled := func(newPath string) string {
		address := parsed.Scheme + "://" + parsed.Host + newPath
		if parsed.RawQuery != "" {
			address += "?" + parsed.RawQuery
		}
		return address
	}

	// A server that answers 200 to any address would make every spelling look open.
	absent, err := run.Client.Send(campaign.Request{Method: "GET", URL: spelled(strings.TrimRight(path, "/") + "-" + randHex(6)), Note: "an address that does not exist"})
	if err != nil {
		return err
	}
	if served(absent.Status) {
		run.Limit("id.entry.closed", "catchall", false, observed.Saw(observed.CatchAllServer, observed.V(observed.NameStatus, absent.Status)), []string{absent.Evidence})
	} else {
		answered, shown := observed.Counted{}, []string{}
		var played []observed.Pair
		tried := map[string]bool{path: true}
		for _, spell := range spellings {
			other := spell.of(path)
			if tried[other] {
				continue
			}
			tried[other] = true
			answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: spelled(other), Note: "no token, " + spell.name})
			if err != nil {
				return err
			}
			if letIn(run, answer) {
				answered = append(answered, observed.Entry{Key: other, Value: answer.Status})
				shown = append([]string{answer.Evidence}, shown...)
				if len(played) == 0 {
					played = campaign.Played(known["refusal"], answer, nil)
				}
			} else if len(shown) == 0 {
				shown = append(shown, answer.Evidence)
			}
		}
		run.Verdict("id.entry.closed", "path", len(answered) == 0, observed.Saw(observed.ServedWithoutToken, append([]observed.Pair{observed.V(observed.NameRoutes, answered)}, played...)...), shown, "reach_without_token")
	}

	taken, shown := observed.Counted{}, []string{}
	var played []observed.Pair
	for _, one := range notTokens {
		value := strings.ReplaceAll(one.value, "{random}", randURL(24))
		shownValue := strings.ReplaceAll(one.value, "{random}", "<random value>")
		answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: route,
			Headers: []campaign.Header{{Name: "Authorization", Value: value}},
			Shown:   map[string]string{"Authorization": shownValue}, Note: "no token, " + observed.L(one.label).String()})
		if err != nil {
			return err
		}
		if letIn(run, answer) {
			taken = append(taken, observed.Entry{Key: observed.L(one.label), Value: answer.Status})
			shown = append([]string{answer.Evidence}, shown...)
			if len(played) == 0 {
				played = campaign.Played(known["refusal"], answer, observed.L(one.label))
			}
		} else if answer.Status >= 500 {
			addTokenError(run, observed.L(one.label), answer.Status, answer.Evidence)
		}
		if len(shown) == 0 {
			shown = append(shown, answer.Evidence)
		}
	}
	run.Verdict("id.entry.closed", "credentials", len(taken) == 0, observed.Saw(observed.NotATokenAccepted, append([]observed.Pair{observed.V(observed.NameAccepted, taken)}, played...)...), shown, "reach_without_token")
	return nil
}

// --- last: what the refused tokens did to the target ---

func identityEntryErrors(run *campaign.Run) error {
	errors, _ := run.Known["token_errors"].([]tokenError)
	counted, proof := observed.Counted{}, []string{}
	for _, one := range errors {
		counted = append(counted, observed.Entry{Key: one.name, Value: one.status})
		if len(proof) < 3 {
			proof = append(proof, one.evidence)
		}
	}
	run.Verdict("id.entry", "errors", len(errors) == 0, observed.Saw(observed.ServerErrorOnForged, observed.V(observed.NameErrors, counted)), proof, "")
	return nil
}

// frontDirectRoute asks the route the front refuses without a token at the direct address of the
// server behind it. The control is the front's own refusal of the same route: served here, the
// check of the front is skipped.
func frontDirectRoute(run *campaign.Run) error {
	guarded, err := url.Parse(run.Text("guarded"))
	if err != nil {
		return nil
	}
	direct := strings.TrimRight(run.Text("behind"), "/") + "/" + strings.TrimLeft(guarded.EscapedPath(), "/")
	answer, err := run.Client.Send(campaign.Request{Method: "GET", URL: direct, Note: "the protected route, at the direct address, no token"})
	if err != nil {
		return err
	}
	if answer.Status == 0 {
		return nil // no answer at all: the direct call already says so
	}
	run.Verdict("front.direct", "guarded", !letIn(run, answer),
		observed.Saw(observed.DirectRouteServed, append([]observed.Pair{observed.V(observed.NameStatus, answer.Status)}, campaign.Played(run.Known["refusal"], answer, nil)...)...),
		[]string{answer.Evidence}, "skip_the_front")
	return nil
}
