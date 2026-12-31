// Package data holds what the engine reads and never writes: the packs of the catalogue, the
// frameworks a group may answer to, and the closed lists of what a check may say it saw.
//
// The files sit in this folder because the Python engine reads them here too. Both engines read
// the same bytes while the port goes on.
package data

import "embed"

// Files is the catalogue as shipped: packs/*.json, frameworks.json and observed.json.
//
//go:embed packs/*.json frameworks.json observed.json
var Files embed.FS
