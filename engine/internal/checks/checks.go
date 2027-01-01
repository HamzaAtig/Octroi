// Package checks holds the checks that need code, and what each layer reads from the target
// before a run. What a check is (its layer, its group, what it needs, what selects it) is written
// in its pack, not here: a function only carries the id of its check.
package checks

import "github.com/HamzaAtig/Octroi/engine/internal/campaign"

// Functions are the checks of kind code this engine plays, by the id of their check.
func Functions() map[string]campaign.Play {
	return map[string]campaign.Play{
		"survey.banner":             banner,
		"survey.errors":             errorPage,
		"identity.entry":            identityEntry,
		"identity.issuer":           identityIssuer,
		"identity.oidc.metadata":    identityOidcMetadata,
		"identity.oidc.flows":       identityOidcFlows,
		"identity.jwt.hygiene":      identityJwtHygiene,
		"identity.sso.audience":     identitySsoAudience,
		"identity.authz.admin":      identityAuthzAdmin,
		"identity.authz.tenant":     identityAuthzTenant,
		"identity.entry.closed":     identityEntryClosed,
		"identity.entry.errors":     identityEntryErrors,
		"front.direct.route":        frontDirectRoute,
		"application.web.csp":       applicationWebCsp,
		"application.web.sri":       applicationWebSri,
		"application.web.libraries": applicationWebLibraries,
		"application.web.maps":      applicationWebMaps,
		"application.web.listing":   applicationWebListing,
		"server.tls":                serverTLS,
	}
}

// Prepare is what each layer reads from the target before any request is sent.
func Prepare() map[string]func(*campaign.Run) {
	return map[string]func(*campaign.Run){
		"survey":      readBase,
		"server":      readBaseOnce,
		"identity":    readIdentity,
		"application": readPage,
		"ai":          readAssistant,
	}
}

// Recover asks the target again for a need it blocked when the need was first read.
func Recover() map[string]func(*campaign.Run) {
	return map[string]func(*campaign.Run){
		"metadata": recoverMetadata,
	}
}
