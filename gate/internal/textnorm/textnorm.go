// Package textnorm gives text one form before it is checked or stored.
package textnorm

import "regexp"

// Format characters (zero width, direction marks, tags) and variation selectors. They are not
// seen on a screen, and they are used to hide an instruction in a document.
var invisible = regexp.MustCompile(`[\p{Cf}\x{034F}\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}]`)

// RemoveInvisible takes the invisible characters out.
func RemoveInvisible(text string) string {
	return invisible.ReplaceAllString(text, "")
}

// HasInvisible reports whether the text carries an invisible character.
func HasInvisible(text string) bool {
	return invisible.MatchString(text)
}
