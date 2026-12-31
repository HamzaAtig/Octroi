package screen

import (
	"fmt"
	"strconv"
	"strings"
)

// A few patterns of the reference look ahead, which the regular expressions of Go do not do.
// They are played here by a small matcher that tries and comes back, the way the reference
// does. It knows a subset of the syntax and refuses the rest. It is slower than the standard
// engine, so only the patterns that need it use it, and every other pattern serves as its
// test: on each of them it must find what the standard engine finds.

type node interface{}

type (
	nChar  struct{ r rune }
	nAny   struct{}
	nClass struct {
		negated bool
		ranges  []rune // pairs: low, high
	}
	nSeq    []node
	nAlt    []node
	nRepeat struct {
		sub      node
		min, max int // max < 0: no limit
		lazy     bool
	}
	nBoundary struct{}
	nLook     struct {
		sub     node
		negated bool
	}
)

// program is a parsed pattern.
type program struct {
	root node
	fold bool // letters of the basic Latin alphabet match in both cases
}

type parser struct {
	src []rune
	pos int
}

func parseLookaround(p javaPattern) (*program, error) {
	if p.Flags&^2 != 0 {
		return nil, fmt.Errorf("flags %d: only CASE_INSENSITIVE is played", p.Flags)
	}
	src, fold := p.Pattern, p.Flags&2 != 0
	if strings.HasPrefix(src, "(?i)") {
		src, fold = src[4:], true
	}
	ps := &parser{src: []rune(src)}
	root, err := ps.alternation()
	if err != nil {
		return nil, err
	}
	if ps.pos != len(ps.src) {
		return nil, fmt.Errorf("a group is closed that was not opened")
	}
	return &program{root: root, fold: fold}, nil
}

func (ps *parser) more() bool { return ps.pos < len(ps.src) }

func (ps *parser) alternation() (node, error) {
	var branches nAlt
	for {
		branch, err := ps.sequence()
		if err != nil {
			return nil, err
		}
		branches = append(branches, branch)
		if !ps.more() || ps.src[ps.pos] != '|' {
			break
		}
		ps.pos++
	}
	if len(branches) == 1 {
		return branches[0], nil
	}
	return branches, nil
}

func (ps *parser) sequence() (node, error) {
	var seq nSeq
	for ps.more() && ps.src[ps.pos] != '|' && ps.src[ps.pos] != ')' {
		atom, err := ps.atom()
		if err != nil {
			return nil, err
		}
		atom, err = ps.quantified(atom)
		if err != nil {
			return nil, err
		}
		seq = append(seq, atom)
	}
	return seq, nil
}

func (ps *parser) quantified(atom node) (node, error) {
	if !ps.more() {
		return atom, nil
	}
	min, max := 0, -1
	switch ps.src[ps.pos] {
	case '*':
	case '+':
		min = 1
	case '?':
		max = 1
	case '{':
		end := ps.pos
		for end < len(ps.src) && ps.src[end] != '}' {
			end++
		}
		if end == len(ps.src) {
			return nil, fmt.Errorf("a repeat is not closed")
		}
		low, high, both := strings.Cut(string(ps.src[ps.pos+1:end]), ",")
		n, err := strconv.Atoi(low)
		if err != nil {
			return nil, fmt.Errorf("a repeat without a number")
		}
		min, max = n, n
		if both {
			max = -1
			if high != "" {
				if max, err = strconv.Atoi(high); err != nil {
					return nil, fmt.Errorf("a repeat without a number")
				}
			}
		}
		ps.pos = end
	default:
		return atom, nil
	}
	ps.pos++
	switch atom.(type) {
	case nBoundary, nLook:
		return nil, fmt.Errorf("a repeat of something that takes no character")
	}
	repeat := nRepeat{sub: atom, min: min, max: max}
	if ps.more() && ps.src[ps.pos] == '?' {
		repeat.lazy = true
		ps.pos++
	} else if ps.more() && ps.src[ps.pos] == '+' {
		return nil, fmt.Errorf("possessive quantifiers are not played")
	}
	if ps.more() && (ps.src[ps.pos] == '*' || ps.src[ps.pos] == '{') {
		return nil, fmt.Errorf("a repeat of a repeat")
	}
	return repeat, nil
}

func (ps *parser) atom() (node, error) {
	c := ps.src[ps.pos]
	ps.pos++
	switch c {
	case '(':
		look, negated := false, false
		if ps.more() && ps.src[ps.pos] == '?' {
			rest := string(ps.src[ps.pos+1 : min(ps.pos+3, len(ps.src))])
			switch {
			case strings.HasPrefix(rest, ":"):
				ps.pos += 2
			case strings.HasPrefix(rest, "="):
				look = true
				ps.pos += 2
			case strings.HasPrefix(rest, "!"):
				look, negated = true, true
				ps.pos += 2
			default:
				return nil, fmt.Errorf("a group of a kind that is not played")
			}
		}
		inner, err := ps.alternation()
		if err != nil {
			return nil, err
		}
		if !ps.more() || ps.src[ps.pos] != ')' {
			return nil, fmt.Errorf("a group is not closed")
		}
		ps.pos++
		if look {
			return nLook{sub: inner, negated: negated}, nil
		}
		return inner, nil
	case '[':
		return ps.class()
	case '.':
		return nAny{}, nil
	case '\\':
		return ps.escape(false)
	case '^', '$', '*', '+', '?', '{':
		return nil, fmt.Errorf("%q is not played here", c)
	}
	return nChar{c}, nil
}

var (
	spaceRanges = []rune{'\t', '\r', ' ', ' '} // \t \n \x0B \f \r and the space
	digitRanges = []rune{'0', '9'}
	wordRanges  = []rune{'0', '9', 'A', 'Z', '_', '_', 'a', 'z'}
)

// escape reads what follows a backslash. Inside a class only a set of characters makes sense.
func (ps *parser) escape(inClass bool) (node, error) {
	if !ps.more() {
		return nil, fmt.Errorf("a backslash ends the pattern")
	}
	c := ps.src[ps.pos]
	ps.pos++
	switch c {
	case 's':
		return nClass{ranges: spaceRanges}, nil
	case 'd':
		return nClass{ranges: digitRanges}, nil
	case 'w':
		return nClass{ranges: wordRanges}, nil
	case 'S', 'D', 'W':
		if inClass {
			return nil, fmt.Errorf(`\%c inside a class is not played`, c)
		}
		return nClass{negated: true, ranges: map[rune][]rune{'S': spaceRanges, 'D': digitRanges, 'W': wordRanges}[c]}, nil
	case 'b':
		if inClass {
			return nil, fmt.Errorf(`\b inside a class is not played`)
		}
		return nBoundary{}, nil
	case 'n':
		return nChar{'\n'}, nil
	case 't':
		return nChar{'\t'}, nil
	case 'r':
		return nChar{'\r'}, nil
	case 'f':
		return nChar{'\f'}, nil
	case 'u':
		if ps.pos+4 > len(ps.src) {
			return nil, fmt.Errorf(`a short \u escape`)
		}
		code, err := strconv.ParseUint(string(ps.src[ps.pos:ps.pos+4]), 16, 32)
		if err != nil {
			return nil, fmt.Errorf(`a \u escape that is not a number`)
		}
		ps.pos += 4
		return nChar{rune(code)}, nil
	}
	if c < 0x80 && !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') {
		return nChar{c}, nil // an escaped sign
	}
	return nil, fmt.Errorf(`\%c is not played`, c)
}

func (ps *parser) class() (node, error) {
	class := nClass{}
	if ps.more() && ps.src[ps.pos] == '^' {
		class.negated = true
		ps.pos++
	}
	for first := true; ; first = false {
		if !ps.more() {
			return nil, fmt.Errorf("a class is not closed")
		}
		c := ps.src[ps.pos]
		ps.pos++
		if c == ']' && !first {
			return class, nil
		}
		if c == '[' || (c == '&' && ps.more() && ps.src[ps.pos] == '&') {
			return nil, fmt.Errorf("a class inside a class is not played")
		}
		low := c
		if c == '\\' {
			member, err := ps.escape(true)
			if err != nil {
				return nil, err
			}
			set, isSet := member.(nClass)
			if isSet {
				class.ranges = append(class.ranges, set.ranges...)
				continue
			}
			low = member.(nChar).r
		}
		high := low
		if ps.pos+1 < len(ps.src) && ps.src[ps.pos] == '-' && ps.src[ps.pos+1] != ']' {
			ps.pos++
			high = ps.src[ps.pos]
			ps.pos++
			if high == '\\' {
				member, err := ps.escape(true)
				if err != nil {
					return nil, err
				}
				end, isChar := member.(nChar)
				if !isChar {
					return nil, fmt.Errorf("a range that ends on a set")
				}
				high = end.r
			}
			if high < low {
				return nil, fmt.Errorf("a range that goes backwards")
			}
		}
		class.ranges = append(class.ranges, low, high)
	}
}

func (c nClass) has(r rune, fold bool) bool {
	in := func(r rune) bool {
		for i := 0; i < len(c.ranges); i += 2 {
			if r >= c.ranges[i] && r <= c.ranges[i+1] {
				return true
			}
		}
		return false
	}
	found := in(r)
	if !found && fold {
		if other := swapCase(r); other != r {
			found = in(other)
		}
	}
	return found != c.negated
}

func swapCase(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z':
		return r - 32
	case r >= 'A' && r <= 'Z':
		return r + 32
	}
	return r
}

func lineEnd(r rune) bool { return r == '\n' || r == '\r' || r == 0x85 || r == 0x2028 || r == 0x2029 }

func wordAt(s []rune, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	r := s[i]
	return r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// match tries a node at a place, and calls then with the place after it for each way the node
// can match, in the order the reference tries them, until then accepts one.
func (p *program) match(n node, s []rune, i int, then func(int) bool) bool {
	switch n := n.(type) {
	case nChar:
		return i < len(s) && (s[i] == n.r || (p.fold && swapCase(s[i]) == n.r)) && then(i+1)
	case nAny:
		return i < len(s) && !lineEnd(s[i]) && then(i+1)
	case nClass:
		return i < len(s) && n.has(s[i], p.fold) && then(i+1)
	case nSeq:
		return p.sequence(n, s, i, then)
	case nAlt:
		for _, branch := range n {
			if p.match(branch, s, i, then) {
				return true
			}
		}
		return false
	case nRepeat:
		return p.repeat(n, 0, s, i, then)
	case nBoundary:
		return wordAt(s, i-1) != wordAt(s, i) && then(i)
	case nLook:
		return p.match(n.sub, s, i, func(int) bool { return true }) != n.negated && then(i)
	}
	return false
}

func (p *program) sequence(seq nSeq, s []rune, i int, then func(int) bool) bool {
	if len(seq) == 0 {
		return then(i)
	}
	return p.match(seq[0], s, i, func(j int) bool { return p.sequence(seq[1:], s, j, then) })
}

func (p *program) repeat(n nRepeat, done int, s []rune, i int, then func(int) bool) bool {
	again := func() bool {
		if n.max >= 0 && done >= n.max {
			return false
		}
		return p.match(n.sub, s, i, func(j int) bool {
			if j == i { // nothing was taken: one more turn would change nothing
				return done+1 >= n.min && then(j)
			}
			return p.repeat(n, done+1, s, j, then)
		})
	}
	enough := func() bool { return done >= n.min && then(i) }
	if n.lazy {
		return enough() || again()
	}
	return again() || enough()
}

// find returns the first match from a place on, as two places in the runes, or -1.
func (p *program) find(s []rune, from int) (start, end int) {
	for start = from; start <= len(s); start++ {
		end = -1
		if p.match(p.root, s, start, func(j int) bool { end = j; return true }) {
			return start, end
		}
	}
	return -1, -1
}

// MatchString says whether the pattern is found somewhere in the text.
func (p *program) MatchString(text string) bool {
	start, _ := p.find([]rune(text), 0)
	return start >= 0
}

// ReplaceAllLiteralString puts a text in the place of each match, left to right.
func (p *program) ReplaceAllLiteralString(text, with string) string {
	s := []rune(text)
	var b strings.Builder
	last, from := 0, 0
	for from <= len(s) {
		start, end := p.find(s, from)
		if start < 0 {
			break
		}
		b.WriteString(string(s[last:start]))
		b.WriteString(with)
		last = end
		if from = end; end == start { // an empty match: step over one character
			from++
		}
	}
	if last == 0 && b.Len() == 0 {
		return text
	}
	b.WriteString(string(s[last:]))
	return b.String()
}
