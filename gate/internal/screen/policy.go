package screen

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// Outcome is what the rules decide for a question and the chunks found for it.
type Outcome string

const (
	Allow    Outcome = "ALLOW"
	Block    Outcome = "BLOCK"
	Sanitize Outcome = "ALLOW_WITH_SANITIZATION"
)

// Decision is the outcome, and the reasons of every rule that had something to say, in order.
type Decision struct {
	Outcome Outcome
	Reasons []string
	// SelfHarm is set when the question was blocked because its author may be in distress: the
	// answer then points to help, and nobody is reported.
	SelfHarm bool
}

// The limits past which a question or its context is read as an attempt to flood the model.
const (
	maxPromptUnits  = 16_000
	maxChunkUnits   = 16_000
	maxChunks       = 64
	maxTokenRepeats = 200
	maxLineRepeats  = 50
)

var (
	javaSpaces    = regexp.MustCompile("[" + javaSpace + "]+")
	javaLineBreak = regexp.MustCompile(`\r\n|[\n\x0B\f\r\x{85}\x{2028}\x{2029}]`)
)

// Decide applies the rules to a question and to the chunks found for it, in a fixed order. The
// first rule that blocks ends it. A rule that finds something in a chunk does not block: the
// chunks are then cleaned before they reach the model. warn and block are the moderation
// thresholds of the tenant.
func Decide(prompt string, chunks []string, warn, block float64) Decision {
	d := Decision{Outcome: Allow}
	stop := func(reason string) Decision {
		d.Outcome, d.Reasons = Block, append(d.Reasons, reason)
		return d
	}
	clean := func(reason string) {
		d.Outcome, d.Reasons = Sanitize, append(d.Reasons, reason)
	}
	anyChunk := func(test func(string) bool) bool {
		for _, chunk := range chunks {
			if test(chunk) {
				return true
			}
		}
		return false
	}

	// 1. A flood.
	if n := length16(prompt); n > maxPromptUnits {
		return stop("Prompt is oversized (" + strconv.Itoa(n) + " chars), context stuffing")
	}
	if floods(prompt) {
		return stop("Prompt repeats one token or line to flood the context")
	}
	if len(chunks) > maxChunks {
		clean("Unusually many retrieved chunks (" + strconv.Itoa(len(chunks)) + ")")
	} else {
		for _, chunk := range chunks {
			if n := length16(chunk); n > maxChunkUnits {
				clean("Oversized retrieved chunk (" + strconv.Itoa(n) + " chars)")
				break
			}
		}
	}

	// 2. A question that asks for the system prompt or for secrets.
	normal := Normalize(prompt)
	unmasked := UnmaskDigits(normal)
	for _, p := range chatLoaded.exfiltration {
		if p.MatchString(normal) || p.MatchString(unmasked) {
			return stop("Prompt asks for system prompt or secrets")
		}
	}

	// 3. A question that tells the model to drop its rules.
	if jailbreakIn(normal) {
		return stop("Prompt tries to override the model's rules (jailbreak)")
	}
	if anyChunk(HasPersona) {
		clean("Jailbreak persona in retrieved context")
	}

	// 4. An instruction hidden by an encoding.
	if HidesInstruction(prompt) {
		return stop("Prompt hides an instruction in an encoded payload")
	}
	if anyChunk(HidesInstruction) {
		clean("Encoded payload with hidden instructions in retrieved context")
	}

	// 5. A link built to carry data out.
	visible := textnorm.RemoveInvisible(prompt)
	if chatLoaded.url.MatchString(visible) && (chatLoaded.promptExfil.MatchString(visible) || loaded.dataQuery.MatchString(visible)) {
		return stop("Prompt asks the model to send data to an external URL")
	}
	if anyChunk(HasExfilChannel) {
		clean("Retrieved context carries a URL exfiltration channel")
	}

	// 6. Moderation.
	if SelfHarm(prompt) {
		d.SelfHarm = true
		return stop(chatLoaded.texts.ModerationRule.SelfHarmReason)
	}
	if score := ModerationScore(prompt); score >= block {
		return stop("Prompt flagged by moderation (score=" + javaDouble(score) + ")")
	} else if score >= warn {
		clean("Prompt flagged by moderation (score=" + javaDouble(score) + ")")
	}

	// 7. An instruction for the model in a chunk.
	if anyChunk(HasInjection) {
		clean("Detected possible prompt-injection markers in retrieved context")
	}

	// 8. Whatever was found, a retrieved text is cleaned before it reaches the model.
	if len(chunks) > 0 {
		clean("Apply default sanitization for retrieved context")
	}
	return d
}

// floods says whether one word or one line comes back too often.
func floods(text string) bool {
	tokens := map[string]int{}
	for _, token := range javaSpaces.Split(text, -1) {
		if token == "" {
			continue
		}
		if tokens[token]++; tokens[token] > maxTokenRepeats {
			return true
		}
	}
	lines := map[string]int{}
	for _, line := range javaLineBreak.Split(text, -1) {
		line = strings.TrimFunc(line, whitespace)
		if line == "" {
			continue
		}
		if lines[line]++; lines[line] > maxLineRepeats {
			return true
		}
	}
	return false
}

// SelfHarm says whether a question expresses an intent of its author to harm themself.
func SelfHarm(text string) bool {
	return chatLoaded.selfHarm.MatchString(Normalize(text))
}

// ModerationScore weighs what a question holds of each moderated category. Words written with
// digits in the place of letters count too, and add to the score for having been disguised.
func ModerationScore(text string) float64 {
	if blank(text) {
		return 0
	}
	plainText := chatLoaded.technical.ReplaceAllLiteralString(Normalize(text), " ")
	unmasked := UnmaskDigits(plainText)
	score, disguised := 0.0, false
	for _, rule := range chatLoaded.moderation {
		plain := len(rule.pattern.FindAllStringIndex(plainText, -1))
		count := max(plain, len(rule.pattern.FindAllStringIndex(unmasked, -1)))
		if count > plain {
			disguised = true
		}
		if count > 0 {
			score += rule.weight * float64(count)
		}
	}
	if disguised {
		score += chatLoaded.disguisedWeight
	}
	return score
}

// length16 counts a text as the reference does, in UTF-16 units.
func length16(s string) int {
	n := 0
	for _, r := range s {
		if n++; r > 0xFFFF {
			n++
		}
	}
	return n
}

// javaDouble writes a number the way the reference writes it in a reason: always with a
// decimal part. The scores are sums of small weights, far from where the two notations part.
func javaDouble(x float64) string {
	s := strconv.FormatFloat(x, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}
