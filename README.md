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

| Component                                                                                                                   | Status              |
| --------------------------------------------------------------------------------------------------------------------------- | ------------------- |
| `security/models.py`: taint labels, labeled values, tool calls/results, intent capabilities, policy decisions, audit events | Implemented, tested |
| `security/taint_engine.py`: label constructors and propagation (copy, extract, concat, summarize, format)                   | Implemented, tested |
| `GET /health`                                                                                                               | Implemented, tested |
| `data/contacts.json`                                                                                                        | Synthetic records   |
| Everything else                                                                                                             | Placeholder         |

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

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
uvicorn app.main:app --reload   # then open http://127.0.0.1:8000/health
```
