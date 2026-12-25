# alertnoise

Audit your alert history for noisy, flapping, non-actionable pages —
before the next on-call rotation burns out on them.

`alertnoise` reads an export of past alert firings, groups them by
alert and service, and scores each one 0–100 for noise: how often it
fires, how often it resolves itself in under five minutes (flapping),
how often it fires at night, how rapidly it repeats, and whether it
carries the metadata an on-call engineer needs at 3am (runbook,
severity, owner). Each alert gets a verdict — `keep`, `review`,
`tune`, or `disable-candidate` — with the reasons spelled out.

It is deterministic and local-only: no network, no LLM, no paging
anyone. It does not replace your alerting stack; it tells you which
alerts in that stack are earning their interruptions.

## Install

```sh
go install github.com/agentbantu-wq/alertnoise@latest
```

Or build from source:

```sh
git clone https://github.com/agentbantu-wq/alertnoise
cd alertnoise
go build -o alertnoise .
```

## Usage

```sh
# Audit an exported history (JSON lines)
alertnoise --input alerts.jsonl

# Or pipe it in
cat alerts.jsonl | alertnoise

# Markdown table for the postmortem / alert-review doc
alertnoise --input alerts.jsonl --markdown

# Machine-readable output for CI or a dashboard job
alertnoise --input alerts.jsonl --json

# Fail a weekly alert-hygiene check if anything scores 70+
alertnoise --input alerts.jsonl --fail-on-score 70

# Only alerts that fired at least 5 times, worst 10 first
alertnoise --input alerts.jsonl --min-firings 5 --top 10
```

Exit codes: `0` ok, `1` a noise score met `--fail-on-score`,
`2` usage/input error.

## Input formats

Three shapes are accepted:

1. **JSON lines** — one firing per line:
   `{"alertname":"HighCPU","service":"api","severity":"warning","team":"platform","runbook_url":"https://…","startsAt":"2026-12-01T01:00:00Z","endsAt":"2026-12-01T01:02:00Z"}`
2. **A JSON array** of the same objects.
3. **A Prometheus Alertmanager webhook payload** — `{"alerts":[…]}`
   with `labels` (`alertname`, `service`/`job`/`namespace`,
   `severity`, `team`/`owner`), `annotations.runbook_url`,
   `startsAt`, and `endsAt`.

Field aliases (`name`, `timestamp`, `time`, `runbook`) are accepted.
A zero `endsAt` (still firing) is not counted as a flap.

## Scoring

| Signal | Points |
|---|---:|
| Frequency | up to 30 (3 per firing) |
| Flap ratio (resolved in <5m) | up to 25 |
| Night-firing ratio (22:00–06:00, in the timestamp's offset) | up to 15 |
| Rapid repeats (median gap <1h, ≥3 firings) | 10 |
| No runbook | 10 |
| No severity | 5 |
| No owner/team | 5 |

Verdicts: `keep` <25, `review` 25–44, `tune` 45–69,
`disable-candidate` ≥70. A high score is an argument, not an order:
a critical alert that fires often because the system is genuinely
broken should score high *and* stay — the reasons column is there so
a human can tell the difference.

## Example

```sh
$ alertnoise --input examples/demo.jsonl
alertnoise: 19 firings, 3 distinct alerts, 1.4 days (13.6 firings/day)
top 3 alerts = 100.0% of firings; 11 night firings; 14 flaps; 2 alerts missing a runbook

[ 96 disable-candidate] HighCPU (api) — 14 firing(s); fired 14 times; 14 flaps (resolved in <5m); median repeat gap 30m; 10 night firing(s) (22:00-06:00); no runbook; no severity; no owner/team
[ 31 review           ] PodRestart (web) — 4 firing(s); 1 night firing(s) (22:00-06:00); no runbook; no owner/team
[  3 keep             ] DBDown (db) — 1 firing(s)
```

## Why

On-call pain is usually not one bad alert — it is the accumulation of
alerts nobody can act on. The fix starts with evidence: which alerts
actually interrupt people, how often, and whether anyone wrote down
what to do about them. That evidence is already sitting in your
alert history; this tool reads it back to you.

## Citation

If you use alertnoise in your work, please cite it using the metadata in [CITATION.cff](CITATION.cff) — GitHub's "Cite this repository" button uses the same file. Author: Shiva Sampathi.

## Related tools

Part of a small set of deterministic, local-first reliability tools by the same author:

- [sentinel](https://github.com/agentbantu-wq/sentinel) — AI-native on-call and incident response platform; deterministic paging, no LLM in the paging path
- [logbill](https://github.com/agentbantu-wq/logbill) — find what is inflating your observability bill (logs + metrics audit)
- [otelguard](https://github.com/agentbantu-wq/otelguard) — audit OpenTelemetry Collector and Prometheus configs for zero-trust telemetry gaps
- [postmortem-copilot](https://github.com/agentbantu-wq/postmortem-copilot) — turn incident timelines into blameless postmortem drafts, with a deterministic eval gate

## License

MIT — see [LICENSE](LICENSE).
