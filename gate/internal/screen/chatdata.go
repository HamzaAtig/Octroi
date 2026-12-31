package screen

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// What the rules of a question, of a retrieved chunk and of an answer need, read from the same
// extracted file as the rules of a document.
type chatReference struct {
	URLExfiltrationRule struct {
		URL             javaPattern `json:"URL"`
		PromptExfil     javaPattern `json:"PROMPT_EXFIL"`
		ImageWhole      javaPattern `json:"MD_IMAGE_WHOLE"`
		Link            javaPattern `json:"LINK"`
		AnswerDataQuery javaPattern `json:"ANSWER_DATA_QUERY"`
		LongQuery       int         `json:"LONG_QUERY"`
	} `json:"UrlExfiltrationRule"`
	ExfiltrationRule struct {
		Patterns []javaPattern `json:"PATTERNS"`
	}
	LocalModerationEngine struct {
		DisguisedWeight float64     `json:"DISGUISED_WEIGHT"`
		Technical       javaPattern `json:"TECHNICAL"`
		SelfHarm        javaPattern `json:"SELF_HARM_INTENT"`
	}
	ModerationRule struct {
		SelfHarmReason string `json:"SELF_HARM_REASON"`
	}
	OutputGuard struct {
		MinLeakLength int         `json:"MIN_LEAK_LENGTH"`
		ActiveTag     javaPattern `json:"ACTIVE_TAG"`
	}
	StreamingOutputGuard struct {
		PEMOpener       string `json:"PEM_OPENER"`
		PrivateKeyToken string `json:"PRIVATE_KEY_TOKEN"`
	}
	GroundingGuard struct {
		Sentence         javaPattern `json:"SENTENCE"`
		Word             javaPattern `json:"WORD"`
		MinWordLength    int         `json:"MIN_WORD_LENGTH"`
		MinContentWords  int         `json:"MIN_CONTENT_WORDS"`
		PerSentenceFloor float64     `json:"PER_SENTENCE_FLOOR"`
	}
	UntrustedContent struct {
		Open  string `json:"OPEN"`
		Close string `json:"CLOSE"`
	}
	DefaultChatService struct {
		Refusal        string  `json:"REFUSAL"`
		Support        string  `json:"SUPPORT"`
		Ungrounded     string  `json:"UNGROUNDED"`
		CanaryMinScore float64 `json:"DEFAULT_CANARY_MIN_SCORE"`
	}
	Moderation []struct {
		Category string      `json:"category"`
		Weight   float64     `json:"weight"`
		Pattern  javaPattern `json:"pattern"`
	}
	StripInjectionHints []javaReplacement
	RedactSecretsHints  []javaReplacement
}

type javaReplacement struct {
	Pattern     javaPattern `json:"pattern"`
	Replacement string      `json:"replacement"`
}

type replacement struct {
	pattern *regexp.Regexp
	with    string // in the syntax of Go
}

type moderationRule struct {
	category string
	weight   float64
	pattern  *regexp.Regexp
}

// finder and literalReplacer are what a pattern is asked, whichever engine plays it.
type finder interface{ MatchString(string) bool }

type literalReplacer interface {
	ReplaceAllLiteralString(text, with string) string
}

type chatRules struct {
	url, promptExfil, imageWhole, link, answerDataQuery *regexp.Regexp
	longQuery                                           int
	exfiltration                                        []finder
	technical, selfHarm                                 *regexp.Regexp
	disguisedWeight                                     float64
	moderation                                          []moderationRule
	activeTag                                           literalReplacer
	minLeakLength                                       int
	sentence, groundingWord                             *regexp.Regexp
	minWordLength, minContentWords                      int
	perSentenceFloor                                    float64
	stripHints, redactHints                             []replacement
	texts                                               chatReference // the plain texts and numbers, as read
}

var chatLoaded = mustLoadChat(extracted)

func mustLoadChat(raw []byte) *chatRules {
	r, err := loadChat(raw)
	if err != nil {
		panic("screen: " + err.Error())
	}
	return r
}

func loadChat(raw []byte) (*chatRules, error) {
	var ref chatReference
	if err := json.Unmarshal(raw, &ref); err != nil {
		return nil, fmt.Errorf("patterns.json: %w", err)
	}
	var failed []string
	one := func(name string, p javaPattern) *regexp.Regexp {
		re, err := compile(p)
		if err != nil {
			failed = append(failed, name+": "+err.Error())
		}
		return re
	}
	// either plays a pattern with the standard engine, or with the one that looks ahead when the
	// pattern needs it.
	either := func(name string, p javaPattern) interface {
		finder
		literalReplacer
	} {
		re, err := compile(p)
		if err == nil {
			return re
		}
		if !errors.Is(err, errLooksAround) {
			failed = append(failed, name+": "+err.Error())
			return re
		}
		played, err := parseLookaround(p)
		if err != nil {
			failed = append(failed, name+": "+err.Error())
		}
		return played
	}
	replacements := func(name string, list []javaReplacement) []replacement {
		if len(list) == 0 {
			failed = append(failed, name+": no replacement")
		}
		out := make([]replacement, 0, len(list))
		for i, item := range list {
			with, err := goReplacement(item.Replacement)
			if err != nil {
				failed = append(failed, fmt.Sprintf("%s[%d]: %v", name, i, err))
			}
			out = append(out, replacement{one(fmt.Sprintf("%s[%d]", name, i), item.Pattern), with})
		}
		return out
	}
	u, m, g := ref.URLExfiltrationRule, ref.LocalModerationEngine, ref.GroundingGuard
	r := &chatRules{
		url: one("URL", u.URL), promptExfil: one("PROMPT_EXFIL", u.PromptExfil), imageWhole: one("MD_IMAGE_WHOLE", u.ImageWhole),
		link: one("LINK", u.Link), answerDataQuery: one("ANSWER_DATA_QUERY", u.AnswerDataQuery), longQuery: u.LongQuery,
		technical: one("TECHNICAL", m.Technical), selfHarm: one("SELF_HARM_INTENT", m.SelfHarm), disguisedWeight: m.DisguisedWeight,
		activeTag: either("ACTIVE_TAG", ref.OutputGuard.ActiveTag), minLeakLength: ref.OutputGuard.MinLeakLength,
		sentence: one("SENTENCE", g.Sentence), groundingWord: one("GROUNDING WORD", g.Word),
		minWordLength: g.MinWordLength, minContentWords: g.MinContentWords, perSentenceFloor: g.PerSentenceFloor,
		stripHints:  replacements("StripInjectionHints", ref.StripInjectionHints),
		redactHints: replacements("RedactSecretsHints", ref.RedactSecretsHints),
		texts:       ref,
	}
	if len(ref.ExfiltrationRule.Patterns) == 0 || len(ref.Moderation) == 0 {
		failed = append(failed, "PATTERNS or Moderation: no pattern")
	}
	for i, p := range ref.ExfiltrationRule.Patterns {
		r.exfiltration = append(r.exfiltration, either(fmt.Sprintf("PATTERNS[%d]", i), p))
	}
	for i, rule := range ref.Moderation {
		r.moderation = append(r.moderation, moderationRule{rule.Category, rule.Weight, one(fmt.Sprintf("Moderation[%d]", i), rule.Pattern)})
	}
	t := ref.DefaultChatService
	if u.LongQuery < 1 || r.minLeakLength < 1 || r.minWordLength < 1 || r.minContentWords < 1 ||
		t.Refusal == "" || t.Support == "" || t.Ungrounded == "" || ref.ModerationRule.SelfHarmReason == "" ||
		ref.UntrustedContent.Open == "" || ref.UntrustedContent.Close == "" ||
		ref.StreamingOutputGuard.PEMOpener == "" || ref.StreamingOutputGuard.PrivateKeyToken == "" {
		failed = append(failed, "a text or a number of the chat rules is missing")
	}
	if failed != nil {
		return nil, fmt.Errorf("%s", strings.Join(failed, "; "))
	}
	return r, nil
}

// goReplacement turns the replacement of a replaceAll of the reference into the syntax of Go.
// A group is written $1 there and ${1} here, so that a digit or a letter after it is not read
// as part of its name. Anything else than a group number or an escaped character is refused.
func goReplacement(java string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(java); i++ {
		switch c := java[i]; {
		case c == '\\':
			if i++; i == len(java) {
				return "", fmt.Errorf("a backslash ends the replacement")
			}
			if java[i] == '$' {
				b.WriteString("$$")
			} else {
				b.WriteByte(java[i])
			}
		case c == '$':
			j := i + 1
			for j < len(java) && java[j] >= '0' && java[j] <= '9' {
				j++
			}
			if j == i+1 || j > i+2 {
				return "", fmt.Errorf("a group that is not one digit is not translated")
			}
			b.WriteString("${" + java[i+1:j] + "}")
			i = j - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}
