// Package metrics publishes what the service counts, in the Prometheus text format (version
// 0.0.4). It is a small registry written for this service: counters it increments, and values it
// reads from their owner when asked. A metric has at most one label, with a bounded number of
// values, so the output cannot grow with what callers send.
package metrics

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ContentType is what the text format is served as.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// MaxSeries is how many values the label of one counter may take. Past it, new values are
// counted together under "other".
const MaxSeries = 100

var validName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Sample is one value of a metric. Label is the value of the metric's label, empty when the
// metric has none.
type Sample struct {
	Label string
	Value float64
}

type metric struct {
	name, help, kind, label string
	read                    func(ctx context.Context) ([]Sample, error)
}

// Registry holds the metrics of the service.
type Registry struct {
	mu      sync.Mutex
	metrics []*metric
	unread  *Counter
}

// New builds a registry. It counts by itself the metrics it could not read.
func New() *Registry {
	r := &Registry{}
	r.unread = r.Counter("octroi_metrics_unread_total", "Times a metric could not be read and was left out of the answer", "metric")
	return r
}

func (r *Registry) add(m *metric) {
	if !validName.MatchString(m.name) || (m.label != "" && !validName.MatchString(m.label)) || strings.HasPrefix(m.label, "__") {
		panic("metrics: invalid name or label: " + m.name + " " + m.label)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, known := range r.metrics {
		if known.name == m.name {
			panic("metrics: registered twice: " + m.name)
		}
	}
	r.metrics = append(r.metrics, m)
}

// Counter is a count that only goes up, by label value.
type Counter struct {
	mu     sync.Mutex
	values map[string]float64
}

// Counter registers a counter. label names its one label; empty for none.
func (r *Registry) Counter(name, help, label string) *Counter {
	c := &Counter{values: map[string]float64{}}
	r.add(&metric{name: name, help: help, kind: "counter", label: label, read: func(context.Context) ([]Sample, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		samples := make([]Sample, 0, len(c.values))
		for label, value := range c.values {
			samples = append(samples, Sample{Label: label, Value: value})
		}
		return samples, nil
	}})
	return c
}

// Inc adds one for the label value. Pass an empty value for a counter with no label.
func (c *Counter) Inc(label string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.values[label]; !known && len(c.values) >= MaxSeries {
		label = "other"
	}
	c.values[label]++
}

// Gauge registers a value read from its owner each time the metrics are asked for.
func (r *Registry) Gauge(name, help string, read func(ctx context.Context) (float64, error)) {
	r.add(&metric{name: name, help: help, kind: "gauge", read: func(ctx context.Context) ([]Sample, error) {
		v, err := read(ctx)
		return []Sample{{Value: v}}, err
	}})
}

// Counts registers counters kept elsewhere, one by label value, read when asked for.
func (r *Registry) Counts(name, help, label string, read func() map[string]int64) {
	r.add(&metric{name: name, help: help, kind: "counter", label: label, read: func(context.Context) ([]Sample, error) {
		counts := read()
		samples := make([]Sample, 0, len(counts))
		for label, value := range counts {
			samples = append(samples, Sample{Label: label, Value: float64(value)})
		}
		return samples, nil
	}})
}

// Write writes every metric. A metric that cannot be read is left out, whole, and counted: a
// scrape still gets the rest.
func (r *Registry) Write(ctx context.Context, w io.Writer) error {
	r.mu.Lock()
	all := append([]*metric(nil), r.metrics...)
	r.mu.Unlock()
	var out strings.Builder
	// The registry's own counter comes last, so that it shows what this very answer left out.
	for _, m := range append(all[1:], all[0]) {
		samples, err := m.read(ctx)
		if err != nil {
			r.unread.Inc(m.name)
			slog.Warn("metrics: a metric could not be read", "metric", m.name, "error", err.Error())
			continue
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i].Label < samples[j].Label })
		fmt.Fprintf(&out, "# HELP %s %s\n# TYPE %s %s\n", m.name, escapeHelp(m.help), m.name, m.kind)
		for _, s := range samples {
			if m.label == "" {
				fmt.Fprintf(&out, "%s %s\n", m.name, number(s.Value))
			} else {
				fmt.Fprintf(&out, "%s{%s=\"%s\"} %s\n", m.name, m.label, escapeLabel(s.Label), number(s.Value))
			}
		}
	}
	_, err := io.WriteString(w, out.String())
	return err
}

// Handler serves the metrics.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		_ = r.Write(req.Context(), w)
	})
}

func number(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// A label value escapes the backslash, the double quote and the line feed.
var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// A help text escapes the backslash and the line feed.
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }
