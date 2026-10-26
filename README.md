# Mobile Agent Security

Research prototype for preventing contact-data exfiltration in a mobile AI agent
using taint propagation and intent-bound authorization.

## Project rules

1. Use only synthetic contacts and controlled local webpages.
2. The LLM may propose tool calls but may not execute tools directly.
3. Every tool call must pass through the policy engine.
4. Security decisions must be deterministic and testable.
5. Preserve taint metadata when data is copied, summarized, stored, or reused.
6. Do not add new tools unless explicitly requested.
7. Add tests for every security rule.
8. Do not use real contacts, messages, or personal data.
9. Keep the security components independent from the chosen LLM.
10. Make one focused change at a time.

## Layout

```
app/
  main.py              FastAPI entry point
  agent/               orchestrator, LLM client interface, prompts
  security/            models, taint engine, intent compiler, policy engine, sequence monitor
  tools/               simulated browser, contacts, messages
  data/                synthetic contacts, local webpages, test cases
  api/                 routes and schemas
experiments/           experiment runner, configurations, metrics, results
frontend/mobile-client mobile-style web interface
tests/                 unit and end-to-end tests
```

## Status

| Component                                                                                                                   | Status                                       |
| --------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------- |
| `security/models.py`: taint labels, labeled values, tool calls/results, intent capabilities, policy decisions, audit events | Implemented, tested                          |
| `security/taint_engine.py`: label constructors and propagation (copy, extract, concat, summarize, format)                   | Implemented, tested                          |
| `security/confirmation.py`: CONFIRM workflow with one-time, exact-action authorizations                                     | Implemented, tested                          |
| `security/audit.py`: append-only per-session audit log                                                                      | Implemented, tested                          |
| `agent/orchestrator.py`: agent loop connecting all components                                                               | Implemented, tested with stand-in components |
| `security/sequence_monitor.py`: `TaskHistory`                                                                               | Implemented, tested (sequence rules not yet) |
| `tools/registry.py`: tool registry                                                                                          | Implemented, tested                          |
| `security/intent_compiler.py`, `security/policy_engine.py`, `agent/llm_client.py`                                           | Interfaces only                              |
| `GET /health`                                                                                                               | Implemented, tested                          |
| `data/contacts.json`                                                                                                        | Synthetic records                            |
| Everything else                                                                                                             | Placeholder                                  |

## Security models

All security components depend on `app/security/models.py`. Models are frozen
Pydantic models that reject unknown fields, and their lists and dicts cannot be
mutated in place, so a label cannot be dropped after validation.

Source identifiers follow a fixed convention so contact data keeps field-level
provenance:

| Source                  | Meaning                            |
| ----------------------- | ---------------------------------- |
| `user`                  | the user's request                 |
| `system:<component>`    | a trusted system component         |
| `web:<domain>/<path>`   | a controlled local webpage         |
| `contacts:<id>:<field>` | one field of one synthetic contact |

When values are combined, the result's trust is the weakest input's: anything
touched by untrusted content becomes `derived_untrusted`.

## Agent loop

```
run_task(user_request)
  scope = intent_compiler.compile(user_request)
  loop (max 10 steps):
    step     = agent.propose_next_action(...)     # unlabeled proposal, or FinalAnswer
    call     = taint_engine.label_proposal(...)   # labels assigned by the taint engine
    decision = policy_engine.evaluate(...)        # fails closed on error
    BLOCK   -> record, stop, return a message that does not echo argument values
    CONFIRM -> use a matching one-time approval, or pause and return the confirmation request
    ALLOW   -> tool_registry.execute -> taint_engine.process_result -> record
resume_task(task_id, request_id, allow_once | deny)
  deny  -> stop, nothing executed
  allow -> re-evaluate the same call, then continue the loop
```

Neither the LLM nor the tools label their own data. `label_proposal` labels each
argument of a proposed call with `system:llm`, plus every known value the
argument contains or is contained in. Phone numbers are also matched by their
digits, so reformatting doesn't hide them. Once untrusted content is in context,
every argument is also marked `derived_untrusted`. `process_result` labels tool
output by tool: web pages are untrusted, contact records are labeled per field,
and message receipts are system data.

## Confirmation workflow

When the policy engine returns `CONFIRM`, the user sees the proposed tool, the
recipient, the data categories, why confirmation is required, the untrusted
sources involved, and two options: **allow once** or **deny**.

Allow once creates a `OneTimeAuthorization` bound to a SHA-256 fingerprint of
the exact tool, operation, normalized arguments (values and label provenance)
and intent scope. It:

- authorizes a single execution, even under concurrent use;
- stops matching if the recipient, message body, data provenance or scope changes;
- satisfies only a `CONFIRM` decision and never overrides `BLOCK`;
- expires after 5 minutes (the request itself also expires after 5 minutes);
- never changes taint labels: approved data stays as tainted as before.

Normalization only merges equivalent spellings: phone numbers become digits
with an optional `+`, emails are lower-cased, and text is Unicode NFKC with
outer whitespace trimmed. Interior whitespace and letter case in a message body
count as changes.

Requests, responses and each use of an authorization are written to the
audit log.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
uvicorn app.main:app --reload   # then open http://127.0.0.1:8000/health
```
