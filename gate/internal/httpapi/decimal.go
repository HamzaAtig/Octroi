package httpapi

import (
	"strconv"
	"strings"
)

// Decimal renders a float that always keeps a decimal point: a whole value gets a trailing ".0",
// so 2.0 is written "2.0". Go's default would write "2". The policy thresholds use this format.
// The wire format is fixed and clients depend on it.
type Decimal float64

// MarshalJSON writes the value with at least one fractional digit.
func (d Decimal) MarshalJSON() ([]byte, error) {
	s := strconv.FormatFloat(float64(d), 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return []byte(s), nil
}
