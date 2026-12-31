package metrics

import (
	"context"
	"errors"
	"math"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func written(t *testing.T, r *Registry) string {
	t.Helper()
	var out strings.Builder
	if err := r.Write(context.Background(), &out); err != nil {
		t.Fatalf("write: %v", err)
	}
	return out.String()
}

func TestTheTextFormat(t *testing.T) {
	r := New()
	signals := r.Counter("octroi_sentinel_signals_total", "Signals scored", "signal")
	signals.Inc("PATH_SWEEP")
	signals.Inc("FORGED_TOKEN")
	signals.Inc("FORGED_TOKEN")
	r.Gauge("octroi_sentinel_suspects", "Callers with a score", func(context.Context) (float64, error) { return 3, nil })
	r.Counts("octroi_state_outages_total", "Reads the database refused", "part", func() map[string]int64 {
		return map[string]int64{"scores": 0, "quota": 12}
	})
	want := `# HELP octroi_sentinel_signals_total Signals scored
# TYPE octroi_sentinel_signals_total counter
octroi_sentinel_signals_total{signal="FORGED_TOKEN"} 2
octroi_sentinel_signals_total{signal="PATH_SWEEP"} 1
# HELP octroi_sentinel_suspects Callers with a score
# TYPE octroi_sentinel_suspects gauge
octroi_sentinel_suspects 3
# HELP octroi_state_outages_total Reads the database refused
# TYPE octroi_state_outages_total counter
octroi_state_outages_total{part="quota"} 12
octroi_state_outages_total{part="scores"} 0
# HELP octroi_metrics_unread_total Times a metric could not be read and was left out of the answer
# TYPE octroi_metrics_unread_total counter
`
	if got := written(t, r); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// Twice the same answer: the order does not depend on a map.
	if written(t, r) != want {
		t.Fatal("two reads of the same state differ")
	}
}

// Every line is one the format allows: a comment, or a name, an optional label and a number. The
// last line ends with a line feed.
func TestEveryLineIsWellFormed(t *testing.T) {
	r := New()
	c := r.Counter("a_total", "help with a \\ and a\nline feed", "who")
	c.Inc("quote \" backslash \\ feed \n end")
	r.Gauge("b", "a gauge", func(context.Context) (float64, error) { return math.Inf(1), nil })
	r.Gauge("c", "another", func(context.Context) (float64, error) { return 0.25, nil })
	out := written(t, r)
	if !strings.HasSuffix(out, "\n") {
		t.Fatal("the last line does not end with a line feed")
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			continue
		}
		value := line[strings.LastIndex(line, " ")+1:]
		if _, err := strconv.ParseFloat(value, 64); err != nil {
			t.Errorf("not a number at the end of %q", line)
		}
	}
	for _, want := range []string{
		`a_total{who="quote \" backslash \\ feed \n end"} 1`,
		`# HELP a_total help with a \\ and a\nline feed`,
		"b +Inf", "c 0.25",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
}

// A metric that cannot be read is left out, whole, and the rest is still served.
func TestAMetricThatCannotBeReadIsLeftOutAndCounted(t *testing.T) {
	r := New()
	down := true
	r.Gauge("octroi_sentinel_suspects", "Callers with a score", func(context.Context) (float64, error) {
		if down {
			return 0, errors.New("connection refused")
		}
		return 2, nil
	})
	r.Gauge("octroi_other", "Something else", func(context.Context) (float64, error) { return 1, nil })
	out := written(t, r)
	if strings.Contains(out, "octroi_sentinel_suspects ") || strings.Contains(out, "TYPE octroi_sentinel_suspects") {
		t.Fatalf("a value was published for a metric that was not read:\n%s", out)
	}
	if !strings.Contains(out, "octroi_other 1\n") ||
		!strings.Contains(out, `octroi_metrics_unread_total{metric="octroi_sentinel_suspects"} 1`+"\n") {
		t.Fatalf("the rest was not served, or the miss was not counted:\n%s", out)
	}
	down = false
	if !strings.Contains(written(t, r), "octroi_sentinel_suspects 2\n") {
		t.Fatal("the metric did not come back")
	}
}

// A label fed by callers cannot make the answer grow without bound.
func TestALabelHasABoundedNumberOfValues(t *testing.T) {
	r := New()
	c := r.Counter("a_total", "bounded", "who")
	for i := 0; i < MaxSeries+50; i++ {
		c.Inc("caller-" + strconv.Itoa(i))
	}
	out := written(t, r)
	if n := strings.Count(out, "a_total{"); n != MaxSeries+1 {
		t.Fatalf("%d series, the bound is %d and one for the rest", n, MaxSeries)
	}
	if !strings.Contains(out, `a_total{who="other"} 50`+"\n") {
		t.Fatalf("the values past the bound were not counted together:\n%s", out)
	}
}

func TestNamesAreCheckedAtRegistration(t *testing.T) {
	for name, register := range map[string]func(r *Registry){
		"a name with a dot":   func(r *Registry) { r.Counter("octroi.signals", "", "") },
		"a name with a colon": func(r *Registry) { r.Counter("octroi:signals", "", "") },
		"a reserved label":    func(r *Registry) { r.Counter("ok_total", "", "__name__") },
		"the same name twice": func(r *Registry) { r.Counter("twice_total", "", ""); r.Counter("twice_total", "", "") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s was accepted", name)
				}
			}()
			register(New())
		}()
	}
}

func TestHandler(t *testing.T) {
	r := New()
	r.Counter("hits_total", "Hits", "").Inc("")
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/actuator/prometheus", nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != ContentType || !strings.Contains(rec.Body.String(), "hits_total 1\n") {
		t.Fatalf("%d %s\n%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
}
