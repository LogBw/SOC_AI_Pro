# AI-SOC Pro · Fast Trace 0.6

A Python console for reviewing process, authentication and firewall alerts. Enter an incident number to inspect evidence, see what is missing and draft a ticket in Vietnamese. This public edition runs offline with synthetic records and the Python standard library.

## Try it in one minute

From the repository root with Python 3.10 or newer, run

```sh
cd detection-engineering-lab/soc-triage
python inc_console.py
```

At the prompt, enter one line at a time.

```text
1 2 3
cmd 1
d 2
note 2
ticket 3
stats
q
```

| Case | What the records show | What would change the assessment? |
|---|---|---|
| 1 · Process | Python calls a local health endpoint. The parent PID is available but the parent command is missing. | Match the process start time, parent and approved probe configuration before labeling the activity. |
| 2 · Authentication | Three failed logins followed by a successful login on lab-win share the account and source address. | Compare the target session with a PAM session ID, jump host logs and authentication records. The operator remains unknown. |
| 3 · Web | The normalized event says detect/success. The firewall action says reset-server. No upstream events are supplied. | Check the application response, traffic logs and address translations before reporting impact or attributing the source. |

Only IDs 1–3 have distinct fixtures. Other accepted IDs replay case 1. The console displays a representative event. Use the detailed view or JSON to inspect context. In case 2, the three failures share a summary row while the four timestamped login records remain in the authentication context.

## How to verify the decisions

```sh
python trace_fast.py INC-2 --json
python -m unittest discover -v
```

Inspect `context["auth:lab-win"]` for the login sequence and `review.review_queue` for routing. All three high-severity examples remain in `PRIORITY_REVIEW`. A stage of `complete` describes whether the planned collection finished. The analyst still owns the conclusion.

- [Collection](trace_fast.py) runs a child process with a default 60-second budget and preserves checkpoints on timeout. The [fixture provider](scenarios.py) returns canned responses without evaluating SIEM queries.
- [Evidence](fast_evidence.py) and [session context](soc_patterns.py) check potential parent, grandparent and prior-login links. PID reuse and shared accounts limit attribution.
- [Routing](decision_engine.py) identifies missing evidence and review priorities. [Console tools](soc_console_tools.py) generate local drafts and session latency statistics. Mock mode disables feedback writes from the console.
- [Regression tests](test_v06.py) cover the examples, with additional suites for timeout handling, redaction, input parsing and evidence matching.

The demo includes no live connectors, customer logs or external AI calls. Timings reflect local fixture execution only. No ticket is sent and no incident is closed.

[Back to the lab](../) · [Read-only tracer](../../soc-readonly-tracer/) · [Portfolio](../../)
