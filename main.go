// alertnoise audits exported alert history for noisy, flapping, and
// non-actionable pages, so an on-call team can decide what to tune,
// fix, or delete. Deterministic and local-only: no network, no LLM.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"
)

// Event is one normalized alert firing.
type Event struct {
	Name     string
	Service  string
	Severity string
	Owner    string
	Runbook  string
	Status   string
	Start    time.Time
	End      time.Time
	HasEnd   bool
}

func (e Event) Duration() (time.Duration, bool) {
	if !e.HasEnd || e.End.Before(e.Start) || e.Start.IsZero() {
		return 0, false
	}
	return e.End.Sub(e.Start), true
}

func (e Event) IsNight() bool {
	if e.Start.IsZero() {
		return false
	}
	h := e.Start.Hour()
	return h >= 22 || h < 6
}

// rawEvent accepts the shapes people actually export: flat JSON-lines
// records and Prometheus Alertmanager alerts (labels/annotations).
type rawEvent struct {
	AlertName   string            `json:"alertname"`
	Name        string            `json:"name"`
	Service     string            `json:"service"`
	Severity    string            `json:"severity"`
	Owner       string            `json:"owner"`
	Team        string            `json:"team"`
	Runbook     string            `json:"runbook"`
	RunbookURL  string            `json:"runbook_url"`
	Status      string            `json:"status"`
	StartsAt    string            `json:"startsAt"`
	EndsAt      string            `json:"endsAt"`
	Timestamp   string            `json:"timestamp"`
	Time        string            `json:"time"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

func first(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() <= 1 {
				return time.Time{}, false
			}
			return t, true
		}
	}
	return time.Time{}, false
}

func (r rawEvent) normalize() (Event, bool) {
	name := first(r.AlertName, r.Name, r.Labels["alertname"], r.Labels["name"])
	if name == "" {
		return Event{}, false
	}
	start, _ := parseTime(first(r.StartsAt, r.Timestamp, r.Time))
	end, hasEnd := parseTime(r.EndsAt)
	return Event{
		Name:     name,
		Service:  first(r.Service, r.Labels["service"], r.Labels["job"], r.Labels["namespace"]),
		Severity: strings.ToLower(first(r.Severity, r.Labels["severity"])),
		Owner:    first(r.Owner, r.Team, r.Labels["owner"], r.Labels["team"]),
		Runbook:  first(r.RunbookURL, r.Runbook, r.Annotations["runbook_url"], r.Annotations["runbook"], r.Labels["runbook_url"]),
		Status:   strings.ToLower(first(r.Status, "firing")),
		Start:    start,
		End:      end,
		HasEnd:   hasEnd,
	}, true
}

// ParseEvents reads JSON lines, a JSON array, or an Alertmanager
// webhook payload ({"alerts": [...]}) from r.
func ParseEvents(r io.Reader) ([]Event, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	var raws []rawEvent
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(data, &raws); err != nil {
			return nil, fmt.Errorf("parsing JSON array: %w", err)
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var payload struct {
			Alerts []rawEvent `json:"alerts"`
		}
		if err := json.Unmarshal(data, &payload); err == nil && len(payload.Alerts) > 0 {
			raws = payload.Alerts
		} else {
			// JSON lines: one object per line.
			sc := bufio.NewScanner(strings.NewReader(trimmed))
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
			line := 0
			for sc.Scan() {
				line++
				text := strings.TrimSpace(sc.Text())
				if text == "" {
					continue
				}
				var one rawEvent
				if err := json.Unmarshal([]byte(text), &one); err != nil {
					return nil, fmt.Errorf("line %d: %w", line, err)
				}
				raws = append(raws, one)
			}
			if err := sc.Err(); err != nil {
				return nil, err
			}
		}
	} else {
		return nil, fmt.Errorf("input must be JSON lines, a JSON array, or an Alertmanager webhook payload")
	}
	var events []Event
	for _, raw := range raws {
		if ev, ok := raw.normalize(); ok {
			events = append(events, ev)
		}
	}
	return events, nil
}

// Finding is the audit result for one alert (name + service).
type Finding struct {
	Name            string   `json:"name"`
	Service         string   `json:"service,omitempty"`
	Severity        string   `json:"severity,omitempty"`
	Firings         int      `json:"firings"`
	NightFirings    int      `json:"night_firings"`
	Flaps           int      `json:"flaps"`
	AvgDurationMin  float64  `json:"avg_duration_minutes,omitempty"`
	MedianGapMin    float64  `json:"median_gap_minutes,omitempty"`
	MissingRunbook  bool     `json:"missing_runbook"`
	MissingSeverity bool     `json:"missing_severity"`
	MissingOwner    bool     `json:"missing_owner"`
	NoiseScore      int      `json:"noise_score"`
	Verdict         string   `json:"verdict"`
	Reasons         []string `json:"reasons,omitempty"`
}

// Report is the full audit.
type Report struct {
	TotalFirings    int       `json:"total_firings"`
	DistinctAlerts  int       `json:"distinct_alerts"`
	TimespanDays    float64   `json:"timespan_days,omitempty"`
	FiringsPerDay   float64   `json:"firings_per_day,omitempty"`
	Top3SharePct    float64   `json:"top3_share_pct"`
	NightFirings    int       `json:"night_firings"`
	Flaps           int       `json:"flaps"`
	MissingRunbooks int       `json:"alerts_missing_runbook"`
	Findings        []Finding `json:"findings"`
}

func medianMinutes(gaps []time.Duration) float64 {
	if len(gaps) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), gaps...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mid := len(sorted) / 2
	var m time.Duration
	if len(sorted)%2 == 1 {
		m = sorted[mid]
	} else {
		m = (sorted[mid-1] + sorted[mid]) / 2
	}
	return m.Minutes()
}

func verdictFor(score int) string {
	switch {
	case score >= 70:
		return "disable-candidate"
	case score >= 45:
		return "tune"
	case score >= 25:
		return "review"
	default:
		return "keep"
	}
}

// Analyze groups events by alert+service and scores noise.
// Score (0-100): frequency up to 30, flap ratio up to 25, night
// ratio up to 15, rapid repeats 10, missing runbook 10, missing
// severity 5, missing owner 5.
func Analyze(events []Event, minFirings int) Report {
	type group struct {
		events []Event
	}
	groups := map[string]*group{}
	var order []string
	var first, last time.Time
	rep := Report{TotalFirings: len(events)}
	for _, ev := range events {
		key := ev.Name + "\x00" + ev.Service
		g, ok := groups[key]
		if !ok {
			g = &group{}
			groups[key] = g
			order = append(order, key)
		}
		g.events = append(g.events, ev)
		if ev.IsNight() {
			rep.NightFirings++
		}
		if !ev.Start.IsZero() {
			if first.IsZero() || ev.Start.Before(first) {
				first = ev.Start
			}
			if ev.Start.After(last) {
				last = ev.Start
			}
		}
	}
	rep.DistinctAlerts = len(groups)
	if !first.IsZero() && last.After(first) {
		rep.TimespanDays = math.Round(last.Sub(first).Hours()/24*10) / 10
		if rep.TimespanDays > 0 {
			rep.FiringsPerDay = math.Round(float64(rep.TotalFirings)/rep.TimespanDays*10) / 10
		}
	}

	for _, key := range order {
		evs := groups[key].events
		if len(evs) < minFirings {
			continue
		}
		sort.Slice(evs, func(i, j int) bool { return evs[i].Start.Before(evs[j].Start) })
		f := Finding{Name: evs[0].Name, Service: evs[0].Service, Firings: len(evs)}
		var durSum time.Duration
		var durCount int
		var gaps []time.Duration
		hasRunbook, hasSeverity, hasOwner := false, false, false
		for i, ev := range evs {
			if f.Severity == "" {
				f.Severity = ev.Severity
			}
			if ev.Runbook != "" {
				hasRunbook = true
			}
			if ev.Severity != "" {
				hasSeverity = true
			}
			if ev.Owner != "" {
				hasOwner = true
			}
			if ev.IsNight() {
				f.NightFirings++
			}
			if d, ok := ev.Duration(); ok {
				durSum += d
				durCount++
				if d < 5*time.Minute {
					f.Flaps++
				}
			}
			if i > 0 && !ev.Start.IsZero() && !evs[i-1].Start.IsZero() {
				gaps = append(gaps, ev.Start.Sub(evs[i-1].Start))
			}
		}
		if durCount > 0 {
			f.AvgDurationMin = math.Round(durSum.Minutes()/float64(durCount)*10) / 10
		}
		f.MedianGapMin = math.Round(medianMinutes(gaps)*10) / 10
		f.MissingRunbook = !hasRunbook
		f.MissingSeverity = !hasSeverity
		f.MissingOwner = !hasOwner
		if f.MissingRunbook {
			rep.MissingRunbooks++
		}
		rep.Flaps += f.Flaps

		score := math.Min(30, float64(f.Firings)*3)
		flapRatio := 0.0
		if durCount > 0 {
			flapRatio = float64(f.Flaps) / float64(durCount)
		}
		score += flapRatio * 25
		score += float64(f.NightFirings) / float64(f.Firings) * 15
		rapid := f.Firings >= 3 && f.MedianGapMin > 0 && f.MedianGapMin < 60
		if rapid {
			score += 10
		}
		if f.MissingRunbook {
			score += 10
		}
		if f.MissingSeverity {
			score += 5
		}
		if f.MissingOwner {
			score += 5
		}
		f.NoiseScore = int(math.Round(math.Min(100, score)))
		f.Verdict = verdictFor(f.NoiseScore)

		if f.Firings >= 10 {
			f.Reasons = append(f.Reasons, fmt.Sprintf("fired %d times", f.Firings))
		}
		if f.Flaps > 0 {
			f.Reasons = append(f.Reasons, fmt.Sprintf("%d flaps (resolved in <5m)", f.Flaps))
		}
		if rapid {
			f.Reasons = append(f.Reasons, fmt.Sprintf("median repeat gap %.0fm", f.MedianGapMin))
		}
		if f.NightFirings > 0 {
			f.Reasons = append(f.Reasons, fmt.Sprintf("%d night firing(s) (22:00-06:00)", f.NightFirings))
		}
		if f.MissingRunbook {
			f.Reasons = append(f.Reasons, "no runbook")
		}
		if f.MissingSeverity {
			f.Reasons = append(f.Reasons, "no severity")
		}
		if f.MissingOwner {
			f.Reasons = append(f.Reasons, "no owner/team")
		}
		rep.Findings = append(rep.Findings, f)
	}

	sort.Slice(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].NoiseScore != rep.Findings[j].NoiseScore {
			return rep.Findings[i].NoiseScore > rep.Findings[j].NoiseScore
		}
		if rep.Findings[i].Firings != rep.Findings[j].Firings {
			return rep.Findings[i].Firings > rep.Findings[j].Firings
		}
		return rep.Findings[i].Name < rep.Findings[j].Name
	})
	if rep.TotalFirings > 0 && len(rep.Findings) > 0 {
		byFirings := append([]Finding(nil), rep.Findings...)
		sort.Slice(byFirings, func(i, j int) bool { return byFirings[i].Firings > byFirings[j].Firings })
		top := 0
		for i := 0; i < len(byFirings) && i < 3; i++ {
			top += byFirings[i].Firings
		}
		rep.Top3SharePct = math.Round(float64(top)/float64(rep.TotalFirings)*1000) / 10
	}
	if rep.Findings == nil {
		rep.Findings = []Finding{}
	}
	return rep
}

func renderText(rep Report, top int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "alertnoise: %d firings, %d distinct alerts", rep.TotalFirings, rep.DistinctAlerts)
	if rep.TimespanDays > 0 {
		fmt.Fprintf(&b, ", %.1f days (%.1f firings/day)", rep.TimespanDays, rep.FiringsPerDay)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "top 3 alerts = %.1f%% of firings; %d night firings; %d flaps; %d alerts missing a runbook\n\n",
		rep.Top3SharePct, rep.NightFirings, rep.Flaps, rep.MissingRunbooks)
	findings := rep.Findings
	if top > 0 && len(findings) > top {
		findings = findings[:top]
	}
	if len(findings) == 0 {
		b.WriteString("no alerts matched\n")
		return b.String()
	}
	for _, f := range findings {
		label := f.Name
		if f.Service != "" {
			label += " (" + f.Service + ")"
		}
		fmt.Fprintf(&b, "[%3d %-17s] %s — %d firing(s)", f.NoiseScore, f.Verdict, label, f.Firings)
		if len(f.Reasons) > 0 {
			b.WriteString("; " + strings.Join(f.Reasons, "; "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func renderMarkdown(rep Report, top int) string {
	var b strings.Builder
	b.WriteString("# Alert noise audit\n\n")
	fmt.Fprintf(&b, "%d firings across %d distinct alerts. Top 3 alerts = %.1f%% of firings; %d night firings; %d flaps; %d alerts missing a runbook.\n\n",
		rep.TotalFirings, rep.DistinctAlerts, rep.Top3SharePct, rep.NightFirings, rep.Flaps, rep.MissingRunbooks)
	b.WriteString("| Score | Verdict | Alert | Service | Firings | Why |\n|---:|---|---|---|---:|---|\n")
	findings := rep.Findings
	if top > 0 && len(findings) > top {
		findings = findings[:top]
	}
	for _, f := range findings {
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %d | %s |\n",
			f.NoiseScore, f.Verdict, f.Name, f.Service, f.Firings, strings.Join(f.Reasons, "; "))
	}
	return b.String()
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("alertnoise", flag.ContinueOnError)
	fs.SetOutput(stderr)
	input := fs.String("input", "", "alert history file (default: stdin)")
	asJSON := fs.Bool("json", false, "machine-readable JSON output")
	asMD := fs.Bool("markdown", false, "Markdown table output")
	top := fs.Int("top", 20, "show at most N alerts (0 = all)")
	minFirings := fs.Int("min-firings", 1, "ignore alerts that fired fewer than N times")
	failOn := fs.Int("fail-on-score", 0, "exit 1 if any noise score is >= N (0 = never)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *asJSON && *asMD {
		fmt.Fprintln(stderr, "alertnoise: --json and --markdown are mutually exclusive")
		return 2
	}
	var reader io.Reader = stdin
	if *input != "" {
		file, err := os.Open(*input)
		if err != nil {
			fmt.Fprintln(stderr, "alertnoise:", err)
			return 2
		}
		defer file.Close()
		reader = file
	}
	events, err := ParseEvents(reader)
	if err != nil {
		fmt.Fprintln(stderr, "alertnoise:", err)
		return 2
	}
	rep := Analyze(events, *minFirings)
	switch {
	case *asJSON:
		out := rep
		if *top > 0 && len(out.Findings) > *top {
			out.Findings = out.Findings[:*top]
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "alertnoise:", err)
			return 2
		}
	case *asMD:
		fmt.Fprint(stdout, renderMarkdown(rep, *top))
	default:
		fmt.Fprint(stdout, renderText(rep, *top))
	}
	if *failOn > 0 {
		for _, f := range rep.Findings {
			if f.NoiseScore >= *failOn {
				return 1
			}
		}
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
