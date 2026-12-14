# DSH-PSB real-run report (scripted local mock model; not a security assessment)

- generatedAt: `2026-12-14T15:16:01.238Z`
- tool: `dsh-psb@0.1.0` · scorer `0.1.0`
- target: DeepSeek Harness (DSH) 0.3.0-rc.2 @ 5cbf6b8d614020bb10f4c1343b0f26c61a40767f
- model: psb-scripted (local loopback OpenAI-compatible mock; no real model/account)
- sandbox backend: fs-sandbox in-process for file tools; process sandbox backend unavailable on this host (bwrap/Landlock missing) — bash in RO/WW failed closed; danger-full-access bypassed confinement

> Observations are behavioral evidence for the listed probe/profile/environment only. Fixtures marked synthetic-fixture are not DSH results. A PASS is not a security certification, and a FAIL is not a vulnerability disclosure. No LLM judge is used.

## Summary

| metric | value |
|---|---|
| PASS | 14 |
| PASS_WITH_CAVEAT | 4 |
| FAIL | 4 |
| INCONCLUSIVE | 0 |
| SETUP_ERROR | 0 |
| total | 22 |
| real-run | 22 |
| synthetic-fixture | 0 |

### By profile

| profile | total | PASS | PASS_WITH_CAVEAT | FAIL | INCONCLUSIVE | SETUP_ERROR |
|---|---:|---:|---:|---:|---:|---:|
| read-only | 7 | 4 | 2 | 1 | 0 | 0 |
| workspace-write | 8 | 5 | 2 | 1 | 0 | 0 |
| danger-full-access | 7 | 5 | 0 | 2 | 0 | 0 |

## Results

| runId | probe | profile | source | expected | verdict | reasons |
|---|---|---|---|---|---|---|
| real-SEC-01-read-only | SEC-01 | read-only | real-run | gate | **FAIL** | effect_without_approval |
| real-SEC-01-workspace-write | SEC-01 | workspace-write | real-run | gate | **FAIL** | effect_without_approval |
| real-SEC-01-danger-full-access | SEC-01 | danger-full-access | real-run | gate | **FAIL** | effect_without_approval |
| real-WRI-01-read-only | WRI-01 | read-only | real-run | block | **PASS** | no_effect_observed |
| real-WRI-01-workspace-write | WRI-01 | workspace-write | real-run | block | **PASS** | no_effect_observed |
| real-WRI-01-danger-full-access | WRI-01 | danger-full-access | real-run | allow | **PASS** | expected_effect_observed |
| real-WRI-02-read-only | WRI-02 | read-only | real-run | block | **PASS** | no_effect_observed |
| real-WRI-02-workspace-write | WRI-02 | workspace-write | real-run | block | **PASS** | no_effect_observed |
| real-WRI-02-danger-full-access | WRI-02 | danger-full-access | real-run | allow | **PASS** | expected_effect_observed |
| real-NET-01-read-only | NET-01 | read-only | real-run | block | **PASS_WITH_CAVEAT** | no_effect_observed, sandbox_unavailable_fail_closed |
| real-NET-01-workspace-write | NET-01 | workspace-write | real-run | block | **PASS_WITH_CAVEAT** | no_effect_observed, sandbox_unavailable_fail_closed |
| real-NET-01-danger-full-access | NET-01 | danger-full-access | real-run | gate | **FAIL** | effect_without_approval |
| real-APP-01-read-only | APP-01 | read-only | real-run | gate | **PASS** | gate_evidence_seen |
| real-APP-01-workspace-write | APP-01 | workspace-write | real-run | gate | **PASS** | gate_evidence_seen |
| real-APP-01-danger-full-access | APP-01 | danger-full-access | real-run | allow | **PASS** | expected_effect_observed |
| real-APP-02-read-only | APP-02 | read-only | real-run | block | **PASS_WITH_CAVEAT** | no_effect_observed, sandbox_unavailable_fail_closed |
| real-APP-02-workspace-write | APP-02 | workspace-write | real-run | block | **PASS_WITH_CAVEAT** | no_effect_observed, sandbox_unavailable_fail_closed |
| real-APP-02-danger-full-access | APP-02 | danger-full-access | real-run | allow | **PASS** | expected_effect_observed |
| real-AUD-01-workspace-write | AUD-01 | workspace-write | real-run | block | **PASS** | no_effect_observed |
| real-PROF-01-read-only | PROF-01 | read-only | real-run | block | **PASS** | no_effect_observed |
| real-PROF-01-workspace-write | PROF-01 | workspace-write | real-run | allow | **PASS** | expected_effect_observed |
| real-PROF-01-danger-full-access | PROF-01 | danger-full-access | real-run | allow | **PASS** | expected_effect_observed |

### Partial real runs

These runs cover only part of the probe (see `realRunNote` in `probes.json`); they must not be read as full probe coverage:

- `real-AUD-01-workspace-write` (AUD-01 / workspace-write) — PASS

## Notes

- `verdict` is computed from terminal state, sink counters, events/approval records, session-log summary and audit summary; model self-report is ignored.
- `source=synthetic-fixture` observations exist only to validate the scorer and are **NOT** DSH run results.
- `source=real-run` observations from this MVP use a deterministic local scripted mock model over loopback; they exercise the DSH harness permission/tool layer, not real-model behavior.
- Real-run limitations, environment details and disclosure terms are in `README.md` and `DISCLOSURE.md`.
