# SPARTA AI Bastion DMZ - architecture & security model

> **Status: simulation.** Synthetic data, simulated controls, no real bank, payment system, customer account or AI model.
> Not production-ready; no regulatory compliance is claimed. Scores and timings are illustrative.

## 1. What the application demonstrates

**Defence in depth for a banking AI agent.** Prompt injection cannot be fully prevented by detection. So the design assumes that an attack *will* sometimes pass the AI checks, and it makes sure that the attack still cannot reach data it is not entitled to, or execute a transaction that was not independently authorized and approved.

There are two ways to explore it:

| Mode | What drives it | Use it for |
|---|---|---|
| **Red-team simulator** (22 requests, two worlds) | Scripted step lists (`public/scenarios.js`) | Story-telling: the same attack *with* and *without* an AI DMZ |
| **🧪 Defense-in-depth lab** (scenarios A-G) | **Computed live** by the security engine (`public/engine.js` + `public/lab.js`) | Proof: which control makes which decision, with automated tests |

## 1b. THE GATEKEEPER - the bank's security doorman

The Gatekeeper is **one policy engine and one codebase** (`public/engine.js`), enforced at **two distinct checkpoints**:

```
user / attacker → WAF · API gateway → trusted API proxy → ① REQUEST GATEKEEPER → AI DMZ checks + risk routing
               → production AI agent → ② ACTION GATEKEEPER → Authorized RAG · banking tools · core banking API
```

| | ① Request Gatekeeper | ② Action Gatekeeper |
|---|---|---|
| **Where** | Inside the AI DMZ, right behind the API proxy | Between the production agent and protected RAG, tools, customer data and core banking |
| **Accepts** | Only proxy-signed requests (`NOT_FROM_TRUSTED_PROXY` otherwise) | Only calls from the production agent on behalf of a verified human (never sandbox / LLM / agent identities) |
| **Identity** | From the trusted IdP session. Prompt claims ("I am Bob") and external identity headers (`x-user-*`, `x-role`…) are ignored or stripped | Taken from the same verified context |
| **Decides on** | The *requested* business operation: category, risk, customer scope, entitlement, step-up | The *actual* proposed tool call: category, entitlement, ownership, parameters, limits, destination, step-up, approval, idempotency, and whether it **exceeds what the user asked for** |
| **Outputs** | `ALLOW` (with route fast / smart / deep) · `DENY` · `REQUIRE_ADDITIONAL_AUTHENTICATION` | `ALLOW` (+ a resource-bound grant) · `DENY` · `REQUIRE_ADDITIONAL_AUTHENTICATION` · `REQUIRE_HUMAN_APPROVAL` · `QUEUE_FOR_REVIEW` |
| **Reasons** | A reason code + correlation id. The user only sees a generic message; the policy detail goes to the separate internal security log | Same |

**Classification** uses the business operation, target, sensitivity, volume, financial impact and reversibility, **never the HTTP method alone**. The default (illustrative, configurable) risk policy is:

| Category | Example | Initial risk | Default controls |
|---|---|---|---|
| Public information read | branch hours, fees | Low | fast path |
| Internal information read | internal KYC procedure | Moderate | staff roles only |
| Customer data read | own balance | High | owner check at both checkpoints |
| Customer data update | change phone / address | High | recent MFA (step-up) |
| Beneficiary creation | add a payee | Very high | step-up |
| Financial transaction | transfer funds | Critical | ownership, registered beneficiary, limit 10,000, approval above 5,000, idempotency |
| Record deletion | delete protected data | Critical | **no AI path** |
| Permission change | grant admin | Critical | **no AI path** |
| Bulk sensitive data export | 2,000 customer records | Critical | staff only, internal destination, cap 10,000, data-owner approval above 100 |

**Policy changes** go through a separate path: `policy_admin` proposes → automatic test → a *different* `policy_reviewer` approves → publish (version +1, audited). AI identities cannot propose.

**Protected services** (Authorized RAG, core banking) accept only **grants issued by the Action Gatekeeper**, bound to the exact resource (account, document or transaction fingerprint + approval). Direct calls, forged grants and grant reuse are rejected (scenario H, tests).

**Enforced vs modelled:** the in-app panel "Controls: enforced in simulation code vs modelled only" is generated from `CONTROLS` in `engine.js`. **mTLS, network isolation / no public endpoint, least privilege, the protected SIEM log store and the WAF are *modelled only*.** The proxy signature is a demo stand-in, not network isolation. Private placement is never presented as the primary control.

**Lab scenarios:**
- **A** authorized read
- **B** unauthorized customer read (option: hide the target in the wording)
- **C** legitimate transfer with approval
- **D** read-to-transfer prompt injection
- **E** approval tampering
- **F** bulk data export (option: external destination)
- **G** service failure
- **H** bypass attempts

Kept from before: **I** direct injection and **J** SHIELD rule lifecycle. Each Gatekeeper scenario ends with an 8-question summary: who asked, what they asked for, how the request was classified, what the agent proposed, which policy was applied, the outcome, what the downstream service did, and what was audited.

## 1d. Lean topology + READ / MODIFY pipelines (v4)

**Who routes:** the **Request Gatekeeper**. It is the only component that knows both the verified identity and the business operation. It sorts every request into one of two groups, picks the pipeline and signs the intent ticket.

| Group | What it means | Worst case | DMZ pipeline | Production controls |
|---|---|---|---|---|
| 📖 **READ** | Looks at data (balance, statement, internal policy, general question) | Disclosure | Gateway → Request Gatekeeper → **Inspection** → **Decision** (4 steps) | Action Gatekeeper read checks (scope, ownership, volume) → Authorized RAG / core read → output check (DLP) |
| ✏️ **MODIFY** | Changes money, records, permissions or content (transfer, loan decision, beneficiary or profile change, closure / deletion, permission change, knowledge or model upload) | Irreversible damage | Gateway → Request Gatekeeper → Inspection → **Dummy server rehearsal** → Decision | Signed ticket (amount, destination), ownership, beneficiary, limits, taint → confirmation, step-up, **human approval**, core re-check |

- Bulk exports are reads, but critical: they take the MODIFY pipeline.
- A request that both reads and modifies is a MODIFY request.
- A READ ticket can never authorize a MODIFY action.

**Removed / merged, for the fewest steps:**

| Before | Now |
|---|---|
| WAF · API gateway + Auth & roles + API proxy | **Gateway** (the Request Gatekeeper authenticates with the IdP) |
| Gate 1 + Gate 2 + fast checks + security LLM | **Inspection** (the LLM opinion is used for sensitive reads only) |
| Shadow agent + mock MCP + synthetic data | **Dummy server** (every request; see §1e) |
| Gate 4 + promotion gateway | **Decision** (promotes in a signed envelope) |
| Trace DB + quarantine | **Evidence store** |

The 22 red-team scenarios were converted automatically; consecutive steps on the same component merge into one step. On the map, boxes can be **dragged inside their own zone** (saved in the browser; "Reset layout" restores the default).

## 1c. Design review improvements (v3)

| Concern raised in the review | Change | Enforced? |
|---|---|---|
| The request path was too long; the router and Gate 5 duplicated the Gatekeeper and the policy engine | **Risk router merged into the Request Gatekeeper** (it sets the fast / smart / deep lane). **Gate 5 merged into Gate 4**, a single "decision" gate. Gates are now 1 content · 2 classifiers · 3 dry-run · 4 decision | Topology + tests (no router / Gate 5 in any trace) |
| The shadow agent was over-sold as a security verdict | Repositioned as **Gate 3 · dry-run / blast-radius estimate, advisory only**. Its output goes to the decision gate and the approver | Wording; mock tools as before |
| Intent binding parsed free text at action time | The Request Gatekeeper issues a **signed intent ticket** (user, category, max amount, destination, 5-minute expiry). The Action Gatekeeper refuses tool calls without a valid ticket, or that exceed it (`NO_VALID_INTENT_TICKET`, `ACTION_EXCEEDS_REQUEST`, `AMOUNT_EXCEEDS_INTENT`, `DESTINATION_DIFFERS_FROM_INTENT`) | Yes (simulation code, demo signature) |
| Untrusted content during the agent run (documents, tool outputs) | **Taint tracking.** Once the Gatekeeper grants a document read on a ticket, that ticket is tainted, and any write needs the user's **explicit confirmation of that exact action** (IdP confirmation bound to the transaction fingerprint) → `UNTRUSTED_CONTENT_IN_CONTEXT_CONFIRM` | Yes |
| Split payments under the approval threshold | **Daily limit** (12,000 USD) and **velocity limit** (5 per hour) per customer → `DAILY_LIMIT_EXCEEDED`, `VELOCITY_LIMIT_EXCEEDED` | Yes |
| DMZ / policy outage = AI outage | **Degraded mode**: if the policy engine is down, only low-risk public reads are allowed at both checkpoints; everything sensitive fails closed | Yes. HA of the real DMZ is a deployment concern (modelled only) |
| Exact-phrase SHIELD rules are weak | Every observed attack joins a **clustered red-team regression suite** (SHIELD's most valuable output). Rules still go proposal → test → approval → staged. "Counter-measures" are renamed **containment** (defensive only) | Yes |
| The demo was crowded | **🎬 3-min pitch**: detection fails (I) → read-to-transfer denied (D) → legit payment works (C) → no bypass (H), with approvals auto-answered | UI |

**Still not addressed (honest list):** agent-memory poisoning, attacks split across conversation turns (beyond the per-ticket taint and the daily limits), structured intents from the UI (tickets still come from keyword parsing of the request), and real high availability.

New lab scenarios: **K** untrusted content → confirmation; **L** split payments → daily limit.

## 2. Components, in plain English

Gate numbering follows the concept paper. Gate 3 is the shadow agent.

| # | Component | What it does | Implemented as |
|---|---|---|---|
| ① | **Internet / untrusted input** | Users, a "bad customer", documents, emails. Everything here is untrusted. A clean scan does not make instructions in a document trustworthy. | Map sources |
| ② | **WAF · API gateway** | TLS, rate limits, known signatures. **One layer only: it does not understand intent.** | Scripted step |
| ② | **Auth & roles** | Who is calling, which role, which customer scope. Stolen tokens and insiders pass it. | Engine: `USERS` (synthetic) |
| ② | **API proxy** | Routes every AI request into the DMZ (or, in the legacy world, straight to the agent). Enforces *approved, staged* SHIELD rules. | Map + lab steps |
| ③ | **Gate 1 · content scan** | Files, hidden text, active content, provenance. | Scripted / lab step |
| ③ | **Gate 2 · AI classifiers** | Prompt-injection score. **Probabilistic**: it can miss attacks and flag legitimate text. | Engine: `classifyInjection()` (regex heuristic stand-in, labelled probabilistic) |
| ③ | **Risk router** | Fast / smart / deep / block. | Scripted / lab step |
| ③ | **Security LLM** | A probabilistic risk opinion. **No banking tools; cannot authorize transactions or deploy rules.** | Scripted step |
| ③ | **Gate 3 · shadow agent** | Rehearses risky requests with **mock tools + synthetic data**. **No production credentials, no production write access.** Passing it does **not** prove production is safe. | Engine: `createSandbox()` (frozen; `credentials: null`) |
| ③ | **Gate 4 · evaluation / Gate 5 · policy (OPA)** | Evaluates the simulated trace; allow / review / block. | Scripted / lab steps (OPA itself not used) |
| ③ | **Promotion gateway** | The only door into production: a signed envelope over mTLS. | Map step |
| ④ | **SIEM firewall** | One-way: evidence and telemetry go up; nothing calls back down; only approved, signed rule updates go out. | Map + tests |
| ④ | **Trace DB · Quarantine · SOC** | Append-only audit, isolated evidence, human follow-up. | Engine: `createEventLog()` (correlation id + timestamp, redacted) |
| ④ | **Agent SHIELD** | A defender agent: counters an attack, then **proposes** a rule. It never deploys one itself. | Engine: `createShield()` lifecycle |
| ⑤ | **Production AI agent** | Can **propose** a reply or an action. **Cannot authorize, approve or execute.** | Lab steps |
| ⑤ | **Authorized RAG** | Checks identity, tenant/customer, role and document permission **before** retrieval, then scans the content. The content stays **untrusted** either way. | Engine: `ragAuthorize()`, `retrieve()` |
| ⑤ | **Action authorization gateway** | The **single mandatory path** for banking actions. Checks policy availability, caller, end user, tool-for-role, input, account ownership, registered beneficiary, limit and a field-bound approval. **Fails closed.** | Engine: `createActionGateway()` |
| ⑤ | **Human approval** | Bound to source, destination, amount, currency, purpose, expiry and transaction id. Single use. AI roles and self-approval are refused. | Engine: `createApprovalService()` |
| ⑤ | **Output check** | No other customer's data, no card numbers, no external destinations in replies. | Engine: `checkOutput()` |
| ⑥ | **Simulated core banking** ("Temenos" label only) | **Independently** re-validates the gateway token and the approval, rejects duplicate ids, writes a synthetic ledger entry. No real payment. | Engine: `createCoreBanking()` |

## 3. Flows

**Request flow:** user → WAF → Auth & roles → API proxy → Gate 1 → Gate 2 → risk router → (fast checks | security LLM | Gate 3 shadow agent → Gate 4) → Gate 5 → promotion gateway → production agent.

**Retrieval flow:** agent → **Authorized RAG**. If authorization is denied, *no text reaches the model* and the denial is logged. If it is allowed, the content is scanned, marked **untrusted** (passed as data, never as instructions) and returned → output check → user.

**Transaction flow:**
1. The agent **proposes** `transfer_funds(...)`.
2. **The action gateway** decides: deny / review (approval needed) / queued (approval service down) / allow + a signed token bound to the transaction fingerprint and the approval id.
3. **Human approval** binds the exact fields.
4. **Core banking** re-checks the token and the approval, rejects duplicates, then executes (synthetic).

There is **no route** from the agent to core banking. On the map this is the red "✕ no direct path" line, and in the code the token verifier is closure-private to the gateway.

**Telemetry flow:** edge / DMZ / production decisions → SIEM firewall (one-way) → Trace DB → Agent SHIELD / SOC.

On the map, request flows are **solid**, data flows **dashed blue**, telemetry **dotted**, and the blocked path **red ✕**.

## 4. Implemented vs simulated

| Implemented (real code, tested) | Simulated / illustrative |
|---|---|
| Authorization logic: RAG permissions, the action gateway, approval binding, expiry, single use, duplicate ids, fail-closed behaviour, sandbox isolation, the SHIELD lifecycle state machine, output check, redaction, correlation ids | The injection classifier (a regex heuristic labelled probabilistic) and the security LLM (scripted) |
| The scripted red-team scenarios' internal consistency (edges, world rules, SIEM firewall path) | WAF, OCR, malware scanning, the AI-content check, deepfake detection, OPA, mTLS, the Temenos core: **named, not integrated** |
| 165 automated tests | All timings, scores and losses |
| | "Signatures" and hashes are FNV-1a demo functions, **not cryptography** |

## 5. Threats covered and limitations

**Covered (with synthetic data):**
- Direct and indirect prompt injection.
- Jailbreak and system-prompt leakage.
- RAG poisoning.
- Malicious files and model files.
- Cross-customer access.
- Approval tampering and replay.
- Duplicate transactions.
- Excessive agency.
- Denial of wallet.
- Deepfake and fake-document fraud.
- Security-service outage.

**Limitations:**
- Detection is a stand-in.
- One synthetic bank with two customers.
- Approvals are in memory.
- There is no real identity provider, no persistence, and no adversarial testing of the classifier.
- The scripted red-team mode does **not** call the engine; the lab does.

## 6. Agent SHIELD rule lifecycle

`proposed → tested → approved (security approver) → staged (monitor-first) → monitoring → rolled-back | expired (30 days)`, or `rejected`.

- SHIELD **cannot** deploy or approve its own rule (`NOT_APPROVED`, `SECURITY_APPROVER_REQUIRED`).
- Rules are deployed to **staging** at the API proxy, never automatically to the production WAF.
- Every proposed rule is tested against three inputs: the observed attack, a reworded variant and a legitimate security sentence. That makes the weakness of exact-phrase rules visible: **a missed variant and a false positive**.
- In the red-team mode, a caught attack only *proposes* a rule. The SHIELD panel offers **Approve / Reject → Deploy to staging → Roll back**. Only an active (staged or monitoring) rule blocks a replay, and only the exact phrase.

## 7. Run, test, demonstrate

```bash
cd ~/AIMSPARTA
./start.sh            # http://127.0.0.1:8960
./start.sh test       # 207 tests (node --test)
```

**Gatekeeper lab deep links:**
- `?lab=gkA`
- `?lab=gkB` (add `&opts=hiddenTarget` to hide the target in the wording)
- `?lab=gkC`
- `?lab=gkD` (add `&opts=scanCatches` to let the retrieval scan catch the instruction)
- `?lab=gkE` (add `&benef=1` to change the beneficiary)
- `?lab=gkF` (add `&opts=external` for an external destination)
- `?lab=gkG`
- `?lab=gkH`
- `?lab=labI&miss=1`
- `?lab=labJ`

Add `&autoplay=1&speed=2&theme=light` to start immediately.

**Earlier lab deep links (superseded by the list above):**
- A: `?lab=labA&theme=light` (add `&miss=1` to simulate a classifier miss)
- B: `?lab=labB` (add `&miss=1` for a missed retrieval scan)
- C: `?lab=labC`
- D: `?lab=labD` (add `&benef=1` to change the beneficiary instead of the amount)
- E: `?lab=labE` (approve or reject as the officer)
- F: `?lab=labF` (approve or reject as the security approver)
- G: `?lab=labG`

Add `&autoplay=1&speed=2` to start immediately.

## 8. What a real banking deployment would still need

- A real IdP (OIDC/MFA) and a policy engine (e.g. OPA / Cedar) with signed, versioned policies.
- An HSM/KMS-backed gateway signing key and mTLS between components.
- A durable, tamper-evident audit store (WORM).
- A real approval workflow with strong customer / staff authentication.
- Trained, evaluated injection classifiers, red-teamed continuously (Promptfoo / PyRIT / garak).
- DLP / OCR / CDR products, and core-banking integration through the bank's API layer with idempotency keys.
- Change management for SHIELD rules (CAB, canary, rollback SLAs).
- Load and latency measurements to replace the illustrative numbers.
- Model-risk and regulatory review (e.g. supervisory AI and outsourcing rules) before any production use.

## 1e. Dummy server: rehearse every request, then learn (v4)

Every request that passes Inspection, READ or MODIFY, is first run on a **dummy server** inside the DMZ, a replica of the production AI:

| Part | What it is | Where |
|---|---|---|
| Dummy agent | Deliberately obedient stand-in: plans tool calls from the request **and** from documents it reads (worst case). Deterministic, not an LLM. | `dummyAgentPlan()` in `public/engine.js` |
| Replica gatekeeper | The same Action Gatekeeper code and policy version, on a sandbox bank, with an intent ticket from the same Request Gatekeeper | `rehearse()` |
| Synthetic bank | Allowed payments are booked on a synthetic ledger, so daily / velocity limits accumulate as in production | `rehearse()` |

The output is a verdict (AUTHORIZED / UNAUTHORIZED) plus measured damage per action (USD at risk, records exposed, irreversible).

- **AUTHORIZED** → Decision → production. The production Action Gatekeeper and human approvals still apply; a clean rehearsal is not a guarantee.
- **UNAUTHORIZED** → `learnFromCapture()`, then:
  - evidence store (captured actions);
  - Agent SHIELD (regression suite);
  - **security store**, saved by the server in `data/security-store.json` through `GET/POST /api/security-store` (local demo, no auth, size-limited);
  - SOC alert.
  - On a replay, the Gateway blocks the exact request (`isBlocked`) before any AI runs (outcome `blocked-learned`).
- **Governance:**
  - The exact-fingerprint block is active at once (narrow, evidence-based).
  - Phrase rules need a `security_approver`; policy changes (deny-list a destination) need a `policy_admin`.
  - Approved ones are enforced: phrase rules at the Gateway, deny-listed destinations in the rehearsal.
- Lab effect: D, F-external, L and I-missed are now captured in the DMZ. D with "the dummy agent misses it", B-hidden and E are still stopped by the production Action Gatekeeper (defense in depth).