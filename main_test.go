package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, input string) []Event {
	t.Helper()
	events, err := ParseEvents(strings.NewReader(input))
	if err != nil {
		t.Fatalf("ParseEvents: %v", err)
	}
	return events
}

func TestParseJSONLines(t *testing.T) {
	events := mustParse(t, "{\"alertname\":\"HighCPU\",\"service\":\"api\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n{\"alertname\":\"DiskFull\",\"startsAt\":\"2026-12-01T11:00:00Z\"}\n")
	if len(events) != 2 || events[0].Name != "HighCPU" || events[0].Service != "api" {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestParseJSONArray(t *testing.T) {
	events := mustParse(t, `[{"name":"A","timestamp":"2026-12-01T10:00:00Z"}]`)
	if len(events) != 1 || events[0].Name != "A" {
		t.Fatalf("unexpected: %+v", events)
	}
}

func TestParseAlertmanagerWebhook(t *testing.T) {
	events := mustParse(t, `{"alerts":[{"status":"firing","labels":{"alertname":"KubePodCrashLooping","namespace":"prod","severity":"warning","team":"platform"},"annotations":{"runbook_url":"https://example.com/rb"},"startsAt":"2026-12-01T02:00:00Z","endsAt":"2026-12-01T02:03:00Z"}]}`)
	if len(events) != 1 {
		t.Fatalf("want 1 event, got %d", len(events))
	}
	ev := events[0]
	if ev.Service != "prod" || ev.Severity != "warning" || ev.Owner != "platform" || ev.Runbook == "" {
		t.Fatalf("labels/annotations not mapped: %+v", ev)
	}
	if d, ok := ev.Duration(); !ok || d != 3*time.Minute {
		t.Fatalf("duration = %v,%v", d, ok)
	}
	if !ev.IsNight() {
		t.Fatal("02:00 should be night")
	}
}

func TestParseEmptyAndGarbage(t *testing.T) {
	if events := mustParse(t, "  \n"); len(events) != 0 {
		t.Fatalf("empty input gave %d events", len(events))
	}
	if _, err := ParseEvents(strings.NewReader("not json")); err == nil {
		t.Fatal("garbage input should error")
	}
	if _, err := ParseEvents(strings.NewReader("{\"alertname\":}\n")); err == nil {
		t.Fatal("broken JSON line should error")
	}
}

func TestParseSkipsNameless(t *testing.T) {
	events := mustParse(t, "{\"service\":\"api\"}\n{\"alertname\":\"Real\"}\n")
	if len(events) != 1 || events[0].Name != "Real" {
		t.Fatalf("unexpected: %+v", events)
	}
}

func noisyInput(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		// Every 30 minutes starting 01:00, resolves in 2 minutes, no metadata.
		start := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC).Add(time.Duration(i) * 30 * time.Minute)
		fmt.Fprintf(&b, "{\"alertname\":\"Flappy\",\"service\":\"api\",\"startsAt\":%q,\"endsAt\":%q}\n",
			start.Format(time.RFC3339), start.Add(2*time.Minute).Format(time.RFC3339))
	}
	return b.String()
}

func TestNoisyAlertScoresHigh(t *testing.T) {
	rep := Analyze(mustParse(t, noisyInput(12)), 1)
	if len(rep.Findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.NoiseScore < 70 || f.Verdict != "disable-candidate" {
		t.Fatalf("score=%d verdict=%s, want disable-candidate", f.NoiseScore, f.Verdict)
	}
	if f.Flaps != 12 || !f.MissingRunbook || !f.MissingSeverity || !f.MissingOwner {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.MedianGapMin != 30 {
		t.Fatalf("median gap = %v, want 30", f.MedianGapMin)
	}
}

func TestHealthyAlertScoresLow(t *testing.T) {
	input := "{\"alertname\":\"DBDown\",\"service\":\"db\",\"severity\":\"critical\",\"team\":\"data\",\"runbook_url\":\"https://example.com/rb\",\"startsAt\":\"2026-12-01T10:00:00Z\",\"endsAt\":\"2026-12-01T11:30:00Z\"}\n"
	rep := Analyze(mustParse(t, input), 1)
	f := rep.Findings[0]
	if f.Verdict != "keep" || f.NoiseScore >= 25 {
		t.Fatalf("healthy alert scored %d (%s)", f.NoiseScore, f.Verdict)
	}
	if f.AvgDurationMin != 90 {
		t.Fatalf("avg duration = %v, want 90", f.AvgDurationMin)
	}
}

func TestGroupingByServiceAndTop3Share(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 6; i++ {
		b.WriteString("{\"alertname\":\"A\",\"service\":\"api\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n")
	}
	for i := 0; i < 2; i++ {
		b.WriteString("{\"alertname\":\"A\",\"service\":\"web\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n")
		b.WriteString("{\"alertname\":\"B\",\"service\":\"web\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n")
	}
	rep := Analyze(mustParse(t, b.String()), 1)
	if rep.DistinctAlerts != 3 || rep.TotalFirings != 10 {
		t.Fatalf("distinct=%d total=%d", rep.DistinctAlerts, rep.TotalFirings)
	}
	if rep.Top3SharePct != 100 {
		t.Fatalf("top3 share = %v, want 100", rep.Top3SharePct)
	}
}

func TestMinFiringsFilter(t *testing.T) {
	rep := Analyze(mustParse(t, noisyInput(3)+"{\"alertname\":\"Once\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n"), 2)
	if len(rep.Findings) != 1 || rep.Findings[0].Name != "Flappy" {
		t.Fatalf("unexpected findings: %+v", rep.Findings)
	}
}

func TestTimespanAndRate(t *testing.T) {
	input := "{\"alertname\":\"A\",\"startsAt\":\"2026-12-01T00:00:00Z\"}\n{\"alertname\":\"A\",\"startsAt\":\"2026-12-03T00:00:00Z\"}\n"
	rep := Analyze(mustParse(t, input), 1)
	if rep.TimespanDays != 2 || rep.FiringsPerDay != 1 {
		t.Fatalf("timespan=%v rate=%v", rep.TimespanDays, rep.FiringsPerDay)
	}
}

func TestZeroEndsAtIgnored(t *testing.T) {
	events := mustParse(t, "{\"alertname\":\"A\",\"startsAt\":\"2026-12-01T10:00:00Z\",\"endsAt\":\"0001-01-01T00:00:00Z\"}\n")
	if _, ok := events[0].Duration(); ok {
		t.Fatal("zero endsAt should not count as a duration")
	}
	rep := Analyze(events, 1)
	if rep.Findings[0].Flaps != 0 {
		t.Fatal("still-firing alert must not count as a flap")
	}
}

func TestVerdictBands(t *testing.T) {
	cases := map[int]string{0: "keep", 24: "keep", 25: "review", 44: "review", 45: "tune", 69: "tune", 70: "disable-candidate", 100: "disable-candidate"}
	for score, want := range cases {
		if got := verdictFor(score); got != want {
			t.Errorf("verdictFor(%d)=%s want %s", score, got, want)
		}
	}
}

func TestRunTextJSONMarkdownAndFailOn(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run(nil, strings.NewReader(noisyInput(12)), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "disable-candidate") {
		t.Fatalf("text run code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = run([]string{"--json"}, strings.NewReader(noisyInput(12)), &out, &errBuf)
	var rep Report
	if code != 0 || json.Unmarshal(out.Bytes(), &rep) != nil || rep.TotalFirings != 12 {
		t.Fatalf("json run code=%d out=%q", code, out.String())
	}

	out.Reset()
	code = run([]string{"--markdown"}, strings.NewReader(noisyInput(12)), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "| Score |") {
		t.Fatalf("markdown run code=%d out=%q", code, out.String())
	}

	out.Reset()
	if code := run([]string{"--fail-on-score", "70"}, strings.NewReader(noisyInput(12)), &out, &errBuf); code != 1 {
		t.Fatalf("fail-on-score should exit 1, got %d", code)
	}
	out.Reset()
	if code := run([]string{"--json", "--markdown"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("conflicting formats should exit 2, got %d", code)
	}
	out.Reset()
	if code := run([]string{"--input", "/nonexistent/alerts.jsonl"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("missing file should exit 2, got %d", code)
	}
}

func TestRunTopLimit(t *testing.T) {
	input := noisyInput(5) + "{\"alertname\":\"Other\",\"startsAt\":\"2026-12-01T10:00:00Z\"}\n"
	var out, errBuf bytes.Buffer
	if code := run([]string{"--top", "1"}, strings.NewReader(input), &out, &errBuf); code != 0 {
		t.Fatalf("code=%d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), "Other") {
		t.Fatalf("--top 1 leaked second alert:\n%s", out.String())
	}
}
