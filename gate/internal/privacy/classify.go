package privacy

import "strings"

// Level is how sensitive a document is. The order is the order of the list.
type Level int

const (
	Public Level = iota
	Internal
	Confidential
	Restricted
)

var levelNames = [...]string{"PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"}

func (l Level) String() string { return levelNames[l] }

// ParseLevel reads the level a caller named, in any case.
func ParseLevel(raw string) (Level, bool) {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	for i, name := range levelNames {
		if raw == name {
			return Level(i), true
		}
	}
	return 0, false
}

// NeedsReaders reports whether a document of this level must name the roles that may read it.
func (l Level) NeedsReaders() bool { return l == Confidential || l == Restricted }

// Classify reads the level of a document from what it holds, so that the store does not depend
// on the word of the uploader. A secret makes it RESTRICTED. A strong financial identifier, or
// two kinds of personal data, make it CONFIDENTIAL. One kind makes it INTERNAL. Nothing found
// leaves it PUBLIC. It returns the kinds found, sorted.
func Classify(text string) (Level, []string) {
	if strings.TrimSpace(text) == "" {
		return Public, nil
	}
	categories := Redact(text, Labels).Categories
	strong := false
	for _, category := range categories {
		if SecretCategories[category] {
			return Restricted, categories
		}
		strong = strong || category == "iban" || category == "card"
	}
	switch {
	case strong || len(categories) >= 2:
		return Confidential, categories
	case len(categories) == 1:
		return Internal, categories
	}
	return Public, categories
}

// Raise returns the higher of two levels: what the caller declared is never lowered.
func Raise(declared, detected Level) Level {
	if detected > declared {
		return detected
	}
	return declared
}
