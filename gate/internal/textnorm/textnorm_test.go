package textnorm

import "testing"

func TestInvisible(t *testing.T) {
	cases := []struct {
		name, in, out string
	}{
		{"plain text", "The leave policy.", "The leave policy."},
		{"zero width space", "pol\u200bicy", "policy"},
		{"zero width joiner", "pol\u200dicy", "policy"},
		{"direction override", "abc\u202edef", "abcdef"},
		{"byte order mark", "\ufeffabc", "abc"},
		{"soft hyphen", "pol\u00adicy", "policy"},
		{"combining grapheme joiner", "a\u034fb", "ab"},
		{"variation selector", "a\ufe0fb", "ab"},
		{"variation selector, supplement", "a\U000e0101b", "ab"},
		{"tag characters", "a\U000e0041\U000e0042b", "ab"},
		// What is seen stays: accents, other scripts, line breaks, non-breaking spaces.
		{"accents and line breaks", "café\r\n\tthé\u00a0!", "café\r\n\tthé\u00a0!"},
		{"another script", "政策", "政策"},
	}
	for _, c := range cases {
		if got := RemoveInvisible(c.in); got != c.out {
			t.Errorf("%s: %q", c.name, got)
		}
		if got, want := HasInvisible(c.in), c.in != c.out; got != want {
			t.Errorf("%s: has invisible %v", c.name, got)
		}
	}
}
