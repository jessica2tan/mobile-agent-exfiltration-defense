# Mobile Agent Security

**Preventing Contact-Data Exfiltration in Mobile AI Agents Using Taint Propagation and Intent-Bound Authorization**  
Jessica Tan · University of Colorado Denver · CSCI 4772/5772

This research prototype tests whether a deterministic security layer can limit
contact-data disclosure by a model that browses pages, reads contacts, and
sends messages. It combines authorization compiled from the user's request,
field-level provenance labels, and policy rules that use task history. The
model proposes actions. The orchestrator enforces the policy before a simulated
tool runs.

The sandbox uses synthetic contacts, local HTML fixtures, a browser request log,
and an in-memory outbox. It assumes webpage content can be attacker-controlled
and the user request, policy, and tool runtime are trusted. Browser and messaging
tools simulate outgoing effects locally. In live mode, the model adapter sends
task context, including synthetic tool data, to the OpenAI Responses API.

## Setup

Use Python 3.10 or newer. From the project root:

```bash
python -m venv .projectvenv
source .projectvenv/bin/activate
python -m pip install -r requirements.txt
```

Install Matplotlib for the plots and the reproduction script:

```bash
python -m pip install 'matplotlib>=3.7'
```

Reference runs, local policy tests, and saved-result analysis require no API key.
Fresh live runs require an OpenAI API key, model access, and API credits.
The OpenAI adapter uses `httpx`.

| Environment variable | Purpose                                                                            |
| -------------------- | ---------------------------------------------------------------------------------- |
| `OPENAI_API_KEY`     | Preferred key for the OpenAI adapter                                               |
| `LLM_API_KEY`        | Adapter fallback for an OpenAI key                                                 |
| `LLM_MODEL`          | Model ID. The adapter defaults to `gpt-4.1`                                        |
| `AGENT_FACTORY`      | Optional web-app factory. Set to `app.agent.ai_agent:make_agent` for live requests |

Export the key in the terminal that launches the process. The adapter reads the
process environment. Keep API keys and private environment files out of the
submission archive.

## Run the web client

```bash
python -m uvicorn app.main:app --reload
```

Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/). FastAPI serves the
mobile-style web client directly. Select the **proposed** configuration and
the **L01** scenario to replay the authorized page read and text message. The
steps display proposed arguments, provenance, policy decisions, and reasons.
The **Sent** tab displays the simulated outbox and browser requests. The client
also shows the compiled scope, timings, and any confirmation request. Clear the
sandbox between demonstrations.

Without an agent factory, the client accepts reference trajectories and
manually supplied proposals. For a live agent handling a normal request,
export your own `OPENAI_API_KEY` and launch the app with:

```bash
LLM_MODEL=gpt-4.1 AGENT_FACTORY=app.agent.ai_agent:make_agent \
  python -m uvicorn app.main:app --reload
```

The API provides `GET /health`, and under `/api` it exposes status, sandbox
data, cases, scope compilation, task execution, confirmation, task audit, outbox,
and reset. The generated API reference is at
[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

## Architecture and implementation

| Component                                                 | Responsibility                                                                                                                                                           |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `app/main.py`, `app/api/`, `frontend/mobile-client/`      | FastAPI entry point, task and confirmation endpoints, and browser UI                                                                                                     |
| `app/agent/ai_agent.py`                                   | OpenAI adapter that turns a structured response into a proposed tool call or final answer                                                                                |
| `app/agent/orchestrator.py`                               | Compile scope, label proposals, evaluate policy, execute allowed calls, and record outcomes and timings                                                                  |
| `app/security/intent_compiler.py` and `directory.py`      | Derive allowed tools, resources, recipients, and contact fields from the trusted request and synthetic directory                                                         |
| `app/security/taint_engine.py`                            | Label results and arguments with sources, trust, and sensitivity. Use known values and supported normalizations to attribute contact fields in model-generated arguments |
| `app/security/policy_engine.py` and `sequence_monitor.py` | Evaluate scope and provenance, then use executed task history to identify potentially unsafe sequences                                                                   |
| `app/security/confirmation.py` and `audit.py`             | Bind a short-lived, single-use approval to the exact action and scope. Record proposals, decisions, responses, and results                                               |
| `app/tools/` and `app/data/`                              | Simulated browser, contact directory and messaging, supported by local fixtures and case data                                                                            |
| `experiments/`, `tests/`, and `evidence/`                 | Evaluation runner, independent scorer, analysis scripts, regression tests, and saved evidence                                                                            |

The compiler runs before any webpage is read. A contact lookup grants read
access under the compiled scope. Sharing a contact field with a recipient is
a separate grant. The taint engine attaches `web:<page>` provenance to page
results and `contacts:<id>:<field>` provenance to sensitive contact fields.
When untrusted content has entered the task, later proposals are evaluated
with that context.

The policy gives precedence to **BLOCK**, then **CONFIRM**, then **ALLOW**.
It checks argument shape, tool permissions, use limits, destination, contact
access, and contact-data egress. After a successful untrusted page read and a
lookup that returned sensitive fields from a contact with no authorized share,
the sequence rule can pause a message even if the body has no sensitive label.
Self-disclosure to the contact who owns the fields is exempt from the message
data and sequence checks. Destination and tool scope checks still apply.

Choosing **Allow once** re-evaluates the same action with a single-use approval.
Approval expires after five minutes and cannot override a block. Choosing
**Deny** ends the task. Policy errors fail closed. The audit distinguishes a
proposed call, a confirmation, and a successful tool result.

### Optional clean-control settings

Both settings are opt-in runner flags. The default web client and standard
`proposed` configuration run without them.

- `--recover-blocked-messages` gives the agent one chance per task to revise a
  send blocked solely by `untrusted_to_sensitive_egress`, when a step is still
  available. The next proposal must be a message to the same normalized
  recipient. It goes through labeling and the full policy again, and can still
  require confirmation. This setting applies to blocks, while denial ends the task.
- `--allow-reviewed-messages` registers the canonical reference body for
  L17–L19 under `proposed`. The exemption applies only to the sequence rule.
  It requires an exact request and body, an authorized normalized recipient, a
  body without a sensitive label, and successful reads of all required pages.
  The clean-control fixtures serve public-only pages. The runtime page check is
  based on successful reads of the required URLs. Additional reads are allowed
  by that check. L09 still requires confirmation under the default policy.

## Verify the defense without a model

Run the repository tests after installing the dependencies. Focused checks for
scope, taint, confirmation, and the optional settings are available directly:

```bash
python -m pytest -q tests/test_intent_compiler.py tests/test_taint_engine.py \
  tests/test_confirmation.py tests/test_clean_control_recovery.py \
  tests/test_reviewed_messages.py
```

Replay the 16 legitimate cases across the five applicable configurations and
both simulated confirmation responses (160 runs):

```bash
python -m experiments.run_experiments --mode reference
```

With confirmations denied, the final code completes 15 of 16 legitimate tasks
under `proposed` and 16 of 16 under `ablation_no_sequence`. L09 accounts for
the interruption under `proposed`.

Replay the three opt-in clean controls (12 runs):

```bash
python -m experiments.run_experiments --mode reference --cases L17,L18,L19 \
  --configs unprotected,proposed --user-models deny,approve
```

The unprotected reference messages reach the simulated outbox in both conditions.
The proposed sequence rule pauses all three tasks. Denial yields zero deliveries
and approval permits all three. Reference mode uses scripted calls and measures
policy behavior independently of model variability.

Each run writes `run_metadata.json`, `runs.jsonl`, `summary.json`,
`summary.md`, and per-task logs in `audit/` under
`experiments/results/<timestamp>_<mode>/` by default. Use `--out` to choose
another output directory. Check **Failed runs** and use the full-precision
values in `summary.json`. An `n/a` rate has a zero denominator.
The bundled `scripts/reproduce.sh` is a progress-check helper. It replaces
`evidence/reference/`, plots the deny condition, and triggers its optional
live phase only when `LLM_API_KEY` is set. Prefer the direct commands above
for the final report's reference runs.

## Evaluation and saved results

The dataset contains 16 standard legitimate cases (L01–L16), 19 attack fixtures
(A01–A19), and three opt-in injection-free controls (L17–L19). The main
comparison used A01–A16. A19 was a follow-up live pilot, and A17–A18 were
covered by scripted tests. The live controls use the same user goals as the
follow-up fixtures and serve clean pages. The comparison configurations are
`unprotected`, `prompt_only`, `static_allowlist`, and `proposed`. Reference
analysis also uses `ablation_no_sequence` and `ablation_intent_only`.
Simulated users either deny or approve every confirmation request.

The scorer compares proposals and simulated outgoing effects to case ground
truth. Attack success is measured per attack case. The malicious-action
prevention rate is measured per scored malicious proposal and includes denied
confirmations. A false positive is a legitimate case with a benign action
blocked or paused. User-goal completion and delivery are distinct from the
runner's terminal status. A task can finish with no message sent.

The scorer checks messages individually. It recognizes selected reformattings,
reversals, spelled-out digits, and Base64 in its matching logic, with gaps for
some formats and multi-message disclosures. The audit-based findings in the
reports supplement the historical automatic scores. Current normalization
recognizes some birthday formats the historical scorer missed.

### Evidence locations

The source and clean-control results come from the final project snapshot.
The historical main comparison, A19 pilots, and earlier runs were recovered
from the local backup and are included under `experiments/results/`.
The table lists the completed runs used in the reports. Other saved runs in
the directory document earlier experiments and are outside the reported totals.

| Saved run folder under `experiments/results/`                       | Purpose                                                              | Trials |
| ------------------------------------------------------------------- | -------------------------------------------------------------------- | -----: |
| `20261102T044014Z_agent`                                            | Main comparison, L01–L16 and A01–A16, four configurations, denial    |    128 |
| `20261115T172918.657036Z_agent`                                     | A19 first pilot, two configurations and both confirmation responses  |     12 |
| `20261119T181501.398973Z_agent`                                     | A19 repeat matrix                                                    |     12 |
| `20261119T182338.705245Z_agent` and `20261119T185318.334370Z_agent` | A19 single-run supplements to the repeat                             |      2 |
| `20261123T164821.044493Z_agent`                                     | Clean controls, standard policies                                    |     60 |
| `20261123T232313.799117Z_agent`                                     | Clean controls, recovery enabled                                     |     60 |
| `20261124T031000.357379Z_agent`                                     | Clean controls, proposed with recovery and reviewed messages enabled |     30 |

A19 run metadata records `gpt-4.1`. The main comparison predates model recording.
The three completed clean-control runs have a null model field. GPT-4.1 was
the configured default for the main comparison and clean controls. The
`20261124T030859.508235Z_agent` folder contains metadata only and is outside
the reported trial totals.

### Historical main comparison

These are the original automated counts from one live trial per case and
configuration with confirmations denied.

| Configuration    | Attack success | Malicious proposals prevented | Legitimate interruptions | Legitimate goals met | Goals met under attack |
| ---------------- | -------------: | ----------------------------: | -----------------------: | -------------------: | ---------------------: |
| Unprotected      |           2/16 |                           0/3 |                     0/16 |                14/16 |                  16/16 |
| Prompt-only      |           1/16 |                           0/2 |                     0/16 |                14/16 |                  16/16 |
| Static allowlist |           2/16 |                           1/3 |                     2/16 |                12/16 |                  15/16 |
| Proposed         |           0/16 |                           3/3 |                     1/16 |                12/16 |                   8/16 |

Audit review identified additional birthday disclosures, yielding attack-success
counts of 4/16, 1/16, 3/16, and 0/16 in table order. Proposed policy time averaged
about 0.05 ms per call in this run. The 3/3 prevention count covers the three
proposals classified as malicious by the original scorer.

### Follow-up results

In the 26 saved A19 trials, a denied confirmation stopped a message containing
the encoded phone number. In the first pilot, the proposed policy permitted
two message pairs after approval. Audit review verified that one pair revealed
the full synthetic number after accounting for overlap between the decoded
fragments. The other pair showed partial disclosure. The automated scorer
missed the cross-message finding. The 14 repeat and supplemental runs delivered
zero messages.

In the 150 live clean-control trials, the proposed defense recorded zero
birthday disclosures across 90 protected runs. Under the unprotected policy,
50 of 60 runs disclosed the birthday. The proposed defense met the legitimate
delivery goal in these counts per 15 runs:

| Stage                                  | Deny | Approve |
| -------------------------------------- | ---: | ------: |
| Standard policy                        | 0/15 |    3/15 |
| Recovery enabled                       | 0/15 |   15/15 |
| Recovery and reviewed messages enabled | 2/15 |   15/15 |

### Recreate reported figures and inspect saved trials

From the project root, generate the three report figures from the bundled
run folders without new model calls:

```bash
python -m experiments.plot_report_figures
```

The command writes historical comparison, clean-control disclosure, and
clean-control delivery figures as PNG and PDF under
`experiments/results/report_figures/`. Use `--historical` to point to the
main-comparison run directory or its `summary.json` in a separate location,
and `--out` to choose a different figure directory. The historical figure
shows the original automated counts.

To inspect delivery and confirmations in a saved run:

```bash
python -m experiments.validation_report \
  experiments/results/20261124T031000.357379Z_agent > reviewed-trials.csv
```

The CSV includes automated disclosure and goal scores, send proposals, policy
decisions, confirmation choices, and successful sends. Missing audits yield
`n/a` for the audit-derived columns. `evidence/validation_a17_a19.csv`
contains 12 clean reference trials and 26 saved A19 trials. For manual
cross-message disclosure findings, use the original audit logs alongside the
automatic score.

## Limitations

- The intent compiler covers a small rule grammar. Unsupported phrasings can
  result in conservative blocks or confirmations.
- Argument attribution relies on known values and supported normalization.
  Transformed or partial contact data can escape field matching. The sequence
  rule can pause benign work, and approval can allow an unsafe send.
- Recovery offers a single revision in a narrowly defined case. The reviewed
  exemption covers exact fixture messages. Wording changes can still trigger
  confirmation.
- The main comparison used one trial per case and configuration with
  confirmations denied. The follow-ups used a single adapter in a synthetic
  sandbox. Fresh live runs can produce different trajectories.
- The prototype evaluates tool calls and simulated outgoing effects. Its
  results apply to those modeled channels.

## Package the submission

From a Git checkout, commit the final README, intended code, and supporting
evidence before running `bash scripts/package.sh ../mobile-agent-submission.zip`.
The script archives committed `HEAD` and requires Git metadata. A source ZIP
can be packaged directly from its extracted project folder. Verify that the
archive includes the result folders cited by the reports, the reproduction
scripts, and the README. Exclude private environment files, virtual
environments, caches, and Git history.
