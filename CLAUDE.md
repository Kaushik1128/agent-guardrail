# agent-guardrail: working rules

## Goal
An MCP gateway between AI agents and their tool servers. It checks every tool call against policy,
then allows it, denies it, or holds it for human approval, and records what happened. This is a
portfolio project for software and ML/AI engineering roles: clean code, tests and measured results
come before extra features.

## Stack
- Python 3.12+, FastAPI, official MCP Python SDK, PostgreSQL, pytest, Docker Compose, GitHub Actions.
- Next.js and TypeScript for the dashboard.
- Must run locally on an RTX 4050 (6 GB VRAM) and 16 GB RAM, with no paid services.

## Requirements
- Target MCP specification **2026-07-28**. Read the official spec, changelog and SDK docs before
  coding; do not rely on memory. This version is stateless and differs from older tutorials.
- Policies are versioned YAML: roles, tool and argument rules, rate limits. Deny by default, and
  fail closed on errors.
- Approvals expire, work only once, and are bound to the exact tool and arguments the human reviewed.
- The audit log is append-only: the app's database role cannot update or delete rows, and rows are
  hash-chained so tampering is detectable. Redact secrets before writing.
- Treat tool descriptions and tool results as untrusted input.

## Milestones
1. Repo skeleton, Docker Compose, CI, transparent proxy with one demo agent and one demo tool server
2. Policy engine: roles, argument rules and rate limits
3. Audit log with a tamper check
4. Approval queue with API endpoints
5. Evaluation: labelled safe and malicious tool calls with a held-out test split. Report attack
   block rate, false-positive rate and added p50/p95 latency. Compare rules only with rules plus a
   small local ML risk classifier.
6. Dashboard: live calls, approvals and audit search
7. Flight recorder: replay a recorded run under a different policy and show which decisions change.
   Replay must never execute real tools.
8. README with architecture diagram, results and one-command startup

## How to work
- Write the code, tests and docs. Make sensible decisions without asking; stop only if blocked or if
  a choice is hard to reverse.
- Work through milestones in order. Each needs passing tests and a working demo command before the next.
- After each milestone, give a short summary: what was built, how to run it, anything incomplete.
- Log each major design decision and its trade-off in `docs/DECISIONS.md`, in 2-3 lines.
- Run things before saying they work. Never invent or hard-code evaluation results, and never weaken
  a test to make it pass.

## Git
- Commit locally in small, clearly described commits. Never push without asking.
- The user is the sole commit author. Never add Co-Authored-By lines, "Generated with" text or any AI
  attribution to commits or pull requests.
- Never change the git name or email.
