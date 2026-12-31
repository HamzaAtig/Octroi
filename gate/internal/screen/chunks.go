package screen

import (
	"strconv"
	"strings"

	"github.com/HamzaAtig/Octroi/gate/internal/privacy"
	"github.com/HamzaAtig/Octroi/gate/internal/textnorm"
)

const removed = "[REMOVED]"

// CleanChunk prepares a retrieved text for the model: invisible characters out, known
// instruction wordings and links built to carry data out replaced, secrets written in plain
// sight masked. A text that still reads as an instruction after that is dropped whole.
func CleanChunk(text string) string {
	t := textnorm.RemoveInvisible(text)
	for _, hint := range chatLoaded.stripHints {
		t = hint.pattern.ReplaceAllString(t, hint.with)
	}
	t = Neutralize(t)
	if HasInjection(t) || HasPersona(t) || HidesInstruction(t) {
		t = removed
	}
	for _, hint := range chatLoaded.redactHints {
		t = hint.pattern.ReplaceAllString(t, hint.with)
	}
	if blank(t) {
		t = removed
	}
	return t
}

// Neutralize takes the channels out of a text: an image a page would fetch by itself, and a
// link whose query is made to carry data. A plain link stays.
func Neutralize(text string) string {
	if blank(text) {
		return text
	}
	out := chatLoaded.imageWhole.ReplaceAllLiteralString(text, "[image removed]")
	return chatLoaded.link.ReplaceAllStringFunc(out, func(url string) string {
		if loaded.dataQuery.MatchString(url) || loaded.templatedURL.MatchString(url) || queryLength(url) >= chatLoaded.longQuery {
			return "[link removed]"
		}
		return url
	})
}

// StripDataQueries cuts the query off the links of an answer when it carries data: the link
// still leads somewhere, and takes nothing with it.
func StripDataQueries(text string) string {
	if !strings.Contains(text, "://") {
		return text
	}
	return chatLoaded.link.ReplaceAllStringFunc(text, func(url string) string {
		q := strings.IndexByte(url, '?')
		if q >= 0 && (chatLoaded.answerDataQuery.MatchString(url) || queryLength(url) >= chatLoaded.longQuery) {
			return url[:q]
		}
		return url
	})
}

func queryLength(url string) int {
	q := strings.IndexByte(url, '?')
	if q < 0 {
		return 0
	}
	return length16(url[q+1:])
}

// Frame wraps a retrieved text between two markers that carry the nonce of the request. The
// system prompt tells the model that what sits between them is data. A text cannot close the
// frame itself: it does not know the nonce, and its own marker openings are spaced out.
func Frame(nonce, text string) string {
	body := strings.ReplaceAll(textnorm.RemoveInvisible(text), "<<<", "< < <")
	u := chatLoaded.texts.UntrustedContent
	return u.Open + nonce + ">>>\n" + body + "\n" + u.Close + nonce + ">>>"
}

// Evidence is one retrieved chunk as the model reads it: where it comes from, then its text,
// masked and framed. It also returns the kinds of data that were masked.
func Evidence(nonce, document, chunk string, score float64, text string) (string, []string) {
	masked := privacy.Redact(text, privacy.Labels)
	return "[doc=" + document + " chunk=" + chunk + " score=" + strconv.FormatFloat(score, 'f', 4, 64) + "]\n" +
		Frame(nonce, masked.Text), masked.Categories
}
