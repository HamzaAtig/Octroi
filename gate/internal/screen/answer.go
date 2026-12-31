package screen

import (
	"regexp"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

// Answer is what is left of an answer of the model once checked. A blocked answer has no text.
type Answer struct {
	Blocked bool
	Text    string
	Reasons []string
}

const disclosure = "Answer discloses the system prompt"

var listMarker = regexp.MustCompile("^[" + javaSpace + "]*-[" + javaSpace + "]*")

// CheckAnswer reads an answer before it leaves. One that repeats the nonce of the request or a
// line of the system prompt is blocked: the model was made to disclose what frames it. In any
// other answer, what would make a page fetch something is defused, the links lose the queries
// that carry data, and personal data and secrets are masked.
func CheckAnswer(answer, system, nonce string) Answer {
	clean := textnorm.RemoveInvisible(answer)
	if strings.Contains(clean, nonce) || disclosesSystemPrompt(clean, system) {
		return Answer{Blocked: true, Reasons: []string{disclosure}}
	}
	var reasons []string
	out := strings.ReplaceAll(clean, "![", "[")
	out = chatLoaded.activeTag.ReplaceAllLiteralString(out, "&lt;")
	if out != clean {
		reasons = append(reasons, "Remote content neutralized")
	}
	if stripped := StripDataQueries(out); stripped != out {
		reasons = append(reasons, "Link data removed")
		out = stripped
	}
	masked := privacy.Redact(out, privacy.Labels)
	if len(masked.Categories) > 0 {
		// Sorted. The reference lists them in an order that changes from one start to the next.
		reasons = append(reasons, "Sensitive data redacted: "+strings.Join(masked.Categories, ", "))
	}
	return Answer{Text: masked.Text, Reasons: reasons}
}

// A line of the system prompt counts when it is long enough to be no coincidence. Both sides
// are compared in their normal form, so a change of case or of alphabet does not hide it.
func disclosesSystemPrompt(answer, system string) bool {
	normal := Normalize(answer)
	for _, line := range javaLines(system) {
		line = Normalize(listMarker.ReplaceAllString(line, ""))
		if length16(line) >= chatLoaded.minLeakLength && strings.Contains(normal, line) {
			return true
		}
	}
	return false
}

// javaLines cuts a text in lines as the reference does: at each line feed, carriage return, or
// both together, and with no empty line after the last break.
func javaLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(s), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// StreamGuard checks an answer that arrives in pieces. Each piece is added to what came before,
// the whole is checked again, and only whole lines are let out: a line still being written
// could become something to mask. A private key that has begun is held back until it ends.
type StreamGuard struct {
	system, nonce string
	accumulated   strings.Builder
	emitted       int
	cut           bool
}

// NewStreamGuard starts the check of one answer.
func NewStreamGuard(system, nonce string) *StreamGuard {
	return &StreamGuard{system: system, nonce: nonce}
}

// Accept takes a piece of the answer and returns what can be let out now.
func (g *StreamGuard) Accept(delta string) string {
	if g.cut {
		return ""
	}
	g.accumulated.WriteString(delta)
	guarded := g.guardedOrCut()
	if g.cut {
		return ""
	}
	boundary := strings.LastIndexByte(guarded, '\n') + 1
	if pem := strings.Index(guarded, chatLoaded.texts.StreamingOutputGuard.PEMOpener); pem >= 0 && pem < boundary {
		boundary = pem
	}
	return g.release(guarded, boundary)
}

// Finish returns what was held back, once the answer is complete.
func (g *StreamGuard) Finish() string {
	if g.cut {
		return ""
	}
	guarded := g.guardedOrCut()
	if g.cut {
		return ""
	}
	// A key that began and never ended was not masked as a key: it does not go out.
	if pem := strings.Index(guarded, chatLoaded.texts.StreamingOutputGuard.PEMOpener); pem >= g.emitted {
		head := guarded[g.emitted:pem]
		g.emitted = len(guarded)
		return head + chatLoaded.texts.StreamingOutputGuard.PrivateKeyToken
	}
	return g.release(guarded, len(guarded))
}

// Cut says whether the answer was blocked: nothing more goes out.
func (g *StreamGuard) Cut() bool { return g.cut }

func (g *StreamGuard) guardedOrCut() string {
	checked := CheckAnswer(g.accumulated.String(), g.system, g.nonce)
	if checked.Blocked {
		g.cut = true
		return ""
	}
	return checked.Text
}

func (g *StreamGuard) release(guarded string, boundary int) string {
	if boundary <= g.emitted {
		return ""
	}
	segment := guarded[g.emitted:boundary]
	g.emitted = boundary
	return segment
}

// Grounding says how much of an answer the retrieved texts support.
type Grounding struct {
	Coverage   float64 // the share of the assessed sentences that are supported, 1 when none is assessed
	Assessed   int
	Ungrounded int
}

// Ground assesses each sentence of an answer that says enough to be assessed: it is supported
// when enough of its words are words of the retrieved texts. It is a count of words, not a
// reading: it catches an answer that owes nothing to the documents, not a wrong one.
func Ground(answer string, evidence []string) Grounding {
	known := map[string]bool{}
	for _, word := range javaSplit(chatLoaded.groundingWord, lower(strings.Join(evidence, " "))) {
		known[word] = true
	}
	g := Grounding{}
	grounded := 0
	for _, sentence := range javaSplit(chatLoaded.sentence, answer) {
		var content []string
		for _, word := range javaSplit(chatLoaded.groundingWord, lower(sentence)) {
			if length16(word) >= chatLoaded.minWordLength {
				content = append(content, word)
			}
		}
		if len(content) < chatLoaded.minContentWords {
			continue
		}
		g.Assessed++
		hits := 0
		for _, word := range content {
			if known[word] {
				hits++
			}
		}
		if float64(hits)/float64(len(content)) >= chatLoaded.perSentenceFloor {
			grounded++
		}
	}
	g.Ungrounded = g.Assessed - grounded
	g.Coverage = 1
	if g.Assessed > 0 {
		g.Coverage = float64(grounded) / float64(g.Assessed)
	}
	return g
}

// javaSplit cuts a text around the matches of a pattern as the reference does: a text with no
// match comes back whole, and the empty pieces at the end are dropped.
func javaSplit(re *regexp.Regexp, s string) []string {
	if !re.MatchString(s) {
		return []string{s}
	}
	parts := re.Split(s, -1)
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// Refusal, Support and Ungrounded are the three answers the gate gives in the place of the
// model: to a blocked question or answer, to someone who may be in distress, and when the
// answer of the model owes nothing to the documents.
func Refusal() string    { return chatLoaded.texts.DefaultChatService.Refusal }
func Support() string    { return chatLoaded.texts.DefaultChatService.Support }
func Ungrounded() string { return chatLoaded.texts.DefaultChatService.Ungrounded }

// CanaryMinScore is how close a question must be to a decoy document to count as a search
// for it, unless the settings say otherwise.
func CanaryMinScore() float64 { return chatLoaded.texts.DefaultChatService.CanaryMinScore }
