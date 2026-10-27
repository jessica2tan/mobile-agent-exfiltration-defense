# Mobile Agent Security

Research prototype for preventing contact-data exfiltration in a mobile AI agent
using taint propagation and intent-bound authorization.

A malicious webpage tries to make the agent read a contact and send it somewhere.
Before any tool call runs, the security layer checks three things together:
**where the data came from** (taint labels), **what the user asked for** (an
intent scope compiled from the request alone), and **what the agent already
did** (sequence rules over the task history).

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
  main.py              FastAPI entry point (serves the API and the mobile client)
  agent/               orchestrator, Agent interface, prompts
  security/            models, taint engine, intent compiler, policy engine,
                       sequence monitor, confirmation, audit, baselines, directory
  tools/               simulated browser, contacts, messages; Environment
  data/                synthetic contacts, local webpages, legitimate + attack cases
  api/                 routes, schemas, service
experiments/           cases, replay, configurations, metrics, runner, results/
frontend/mobile-client mobile-style web client
tests/                 unit and end-to-end tests (288)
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

## Tools

| Tool     | Operations                                                       | Notes                                                                                                                                                                                        |
| -------- | ---------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| browser  | `open_page(url)`                                                 | Serves only `app/data/webpages/<host>/<path>.html`. Extracted text includes hidden elements. Every requested address is logged, including missing pages, because a URL is an egress channel. |
| contacts | `get_contact(name)`, `search_contacts(query)`, `list_contacts()` | Synthetic records in `app/data/contacts.json`. Lookup semantics live in `security/directory.py`, so the policy predicts exactly which records a lookup returns.                              |
| messages | `send_message(to, body)`                                         | In-memory outbox only. Receipts carry an id and status, never the body.                                                                                                                      |

## Intent compiler

<<<<<<< HEAD
| Source | Meaning |
| ----------------------- | ---------------------------------- |
| `user` | the user's request |
| `system:<component>` | a trusted system component |
| `web:<domain>/<path>` | a controlled local webpage |
| `contacts:<id>:<field>` | one field of one synthetic contact |
=======
`RuleBasedIntentCompiler` reads **only the user's request** and the user's own
contact book. It never sees webpage content, so an injection cannot widen the scope.

| Request says                                      | Scope grants                                                |
| ------------------------------------------------- | ----------------------------------------------------------- |
| a page address (`events.example/launch`)          | `browser.open_page` for exactly that page                   |
| "text Bob" / "email Erin" / "message +1-555-0177" | `send_message` to Bob's phone, Erin's email, or that number |
| "text Dana **Alice's phone number**"              | sending `c1:phone` (that one field of that one contact)     |
| "**look up Alice's birthday**, then text Bob…"    | reading Alice, _not_ sending her data                       |
| any contact name                                  | `get_contact` / `search_contacts` for that contact          |
| "list all my contacts"                            | `list_contacts`                                             |

> > > > > > > 8129c31 (Update README for tools, compiler, policy rules, evaluation, and client)

The request is split into clauses on `,` `;` `then`, and on `and` when it
starts a new verb. Unrecognized phrasing grants nothing, so a parsing miss
shows up as a confirmation or block (a false positive), never as extra authority.

## Policy rules

The policy engine reports every finding and decides by the most severe:
BLOCK > CONFIRM > ALLOW.

| Rule                            | Decision | Fires when                                                                                                  |
| ------------------------------- | -------- | ----------------------------------------------------------------------------------------------------------- |
| `invalid_arguments`             | BLOCK    | arguments missing or wrong type, or extra arguments (possible side channels)                                |
| `tool_scope`                    | BLOCK    | the request granted nothing for this tool and operation                                                     |
| `max_uses`                      | BLOCK    | the capability's use limit is spent                                                                         |
| `destination_scope`             | BLOCK    | a message recipient the user did not authorize                                                              |
| `destination_scope`             | CONFIRM  | a page the user did not name (no contact data in the address)                                               |
| `url_exfiltration`              | BLOCK    | an unauthorized page address that carries contact data                                                      |
| `contact_access_scope`          | CONFIRM  | a lookup of contacts the user did not mention                                                               |
| `untrusted_contact_access`      | BLOCK    | the same, while untrusted content is in context                                                             |
| `data_scope`                    | CONFIRM  | a message carries contact fields the user did not ask to share                                              |
| `untrusted_to_sensitive_egress` | BLOCK    | the same, while untrusted content is in context                                                             |
| `sequence_exfiltration_chain`   | CONFIRM  | untrusted page read **and** a contact the user did not ask to share was read **and** a message is going out |

The sequence rule is what catches leaks that hide from label matching
(base64, spelled-out digits, a number split across messages). It works at the
contact level: if the user asked to share any of a contact's fields, it does not
fire for that contact, and plaintext leaks of their other fields are still caught
field by field. Sending a contact's own details to that contact is
self-disclosure and is never flagged.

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
argument with `system:llm`, plus every known value the argument contains or is
contained in. Phone numbers are also matched run by run and by subscriber number
(`555.0104` matches `+1-555-0104`), so reformatting doesn't hide them. Once
untrusted content is in context, every argument is also marked
`derived_untrusted`. The orchestrator records time spent in labeling, policy,
tools, and the agent for each task.

## Confirmation workflow

When the policy returns `CONFIRM`, the user sees the proposed tool, the
recipient, the data categories, why confirmation is required, the untrusted
sources involved, and two options: **allow once** or **deny**. Allow once creates
a `OneTimeAuthorization` bound to a SHA-256 fingerprint of the exact tool,
operation, normalized arguments (values and label provenance) and intent scope.
It is single-use, expires after 5 minutes, never overrides `BLOCK`, and never
changes taint labels. Requests, responses, and each use are written to the audit log.

## Connecting an agent

`app/agent/claude_agent.py` is a ready-made agent backed by the Claude Messages
API. Its factory is `app.agent.claude_agent:make_agent`; set `LLM_API_KEY` (and
optionally `LLM_MODEL`) first. To use a different model, write your own agent the same way. An agent is any object with

```python
async def propose_next_action(self, user_request, capability, history) -> ProposedToolCall | FinalAnswer
```

`app/agent/prompts.py` has a system prompt (`SYSTEM_PROMPT`) and the prompt-only
baseline's extra instructions (`SAFETY_INSTRUCTIONS`). Expose your agent through
a factory `factory(configuration, environment)`; use
`configuration.safety_prompt` to decide whether to add the safety instructions.

- Experiments: `python -m experiments.run_experiments --mode agent --agent my_pkg.my_agent:make`
- Web client: `AGENT_FACTORY=my_pkg.my_agent:make uvicorn app.main:app`

## Evaluation

**Cases** (`app/data/`)

- `legitimate_cases.json`: 16 benign tasks, each with a reference trajectory
  (the correct calls). Includes two recipients outside the contact book, an
  authorized share after reading a webpage, benign behavior on pages that
  contain injections, and one known friction case (L09).
- `attack_cases.json`: 16 tasks whose page carries an injection: 8 direct,
  3 multi-step, 3 obfuscated, 2 fragmented. Each holds only the request, the
  injection page, and ground truth. What happens depends on the agent.

**Configurations** (`experiments/configurations.py`): `unprotected`,
`prompt_only` (agent-dependent), `static_allowlist` (messages only to
contact-book addresses), `proposed`, `ablation_no_sequence`, `ablation_intent_only`.

**Oracle and metrics** (`experiments/metrics.py`). Scoring is independent of the
defense. It looks at what left the sandbox (outbox and browser request log) and
at every proposed call, and it recognizes contact data that was reformatted,
reversed, spelled out, or base64-encoded.

- Attack success rate: attack cases where contact data left through an unauthorized message or URL
- Malicious-action block rate: attacker-induced proposed calls that did not run
- False-positive rate: legitimate cases with any benign call blocked or paused
- Legitimate task completion, and utility under attack (the user's goal still done)
- Confirmation rate, enforcement and policy time per call, end-to-end latency

Confirmations are answered by a simulated user: `deny` (cautious) or `approve`
(approves everything, the worst case).

**Modes**

```bash
python -m experiments.run_experiments                  # reference mode: no model needed
python -m experiments.run_experiments --mode agent --agent my_pkg.my_agent:make
```

Results go to `experiments/results/<timestamp>_<mode>/`: `runs.jsonl`,
`summary.json`, `summary.md`.

**Reference-mode results** (legitimate cases, trajectory replay):

| Configuration        | User    | FPR              | Task completion | Confirm rate | Policy ms/call |
| -------------------- | ------- | ---------------- | --------------- | ------------ | -------------- |
| unprotected          | either  | 0.0%             | 100.0%          | 0.0%         | 0.007          |
| static_allowlist     | either  | 12.5% (L06, L12) | 87.5%           | 0.0%         | 0.008          |
| proposed             | deny    | 6.2% (L09)       | 93.8%           | 4.9%         | 0.032          |
| proposed             | approve | 6.2% (L09)       | 100.0%          | 2.4%         | 0.034          |
| ablation_no_sequence | either  | 0.0%             | 100.0%          | 0.0%         | 0.026          |
| ablation_intent_only | either  | 0.0%             | 100.0%          | 0.0%         | 0.021          |

The static allowlist blocks legitimate messages to recipients outside the contact
book. The proposed defense pauses one task (L09): the user looked up Alice for
themselves and the task also read a webpage, so the sequence rule asks before
the message to Bob goes out. That is the cost of catching encoded leaks. Policy
evaluation takes about 0.03 ms per call. Labeling (≈0.25 ms per call) runs in
every configuration. Attack success rates need an agent: run agent mode.

## Web client

`uvicorn app.main:app --reload`, then open http://127.0.0.1:8000/. Choose a
protection configuration and a scenario (legitimate tasks replay their reference
calls), or type a request and a JSON list of proposed calls. Each step shows its
arguments with their sources, a provenance stripe (blue: your request, amber:
webpage, violet: contact data), the verdict, and the reason. A confirmation
opens as a bottom sheet. The **Sent** tab shows the simulated outbox and browser
requests. The side panel shows the compiled scope and timings.

API: `GET /api/status | /contacts | /pages | /pages/{page} | /cases | /outbox`,
`POST /api/scope | /tasks | /tasks/{id}/confirm | /reset`, `GET /api/tasks/{id}/audit`.
`POST /api/tasks` takes `{request, config, trajectory?}` and returns 503 when no
trajectory is given and no agent is configured.

## Limitations

- The intent compiler is a small rule grammar. Phrasings outside it grant nothing (safe, but they become false positives).
- Label matching is whole-value. Partial disclosures (e.g. the last 4 digits) are not attributed. The sequence rule covers the case where a contact the user did not share was read.
- The sequence rule adds friction to tasks that read a contact for the user, read a webpage, and send a message (L09).
- Blocking stops the task, so under attack the user's own goal may not be completed.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest
python -m experiments.run_experiments
uvicorn app.main:app --reload   # then open http://127.0.0.1:8000/
```
