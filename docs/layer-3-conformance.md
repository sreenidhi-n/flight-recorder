# Layer 3 — Capability Conformance Testing

**Status:** 🟡 **SKETCH — NOT DECIDED, NOT SPEC.** Nothing here is settled.
**Proposed task ID:** T-13
**Queue position:** after T-9 (depends on Layer 2's reconciliation model) and T-7 (needs the CBOM export to exist)
**Created:** 2026-07-23 · **Origin:** the "why are we scrapping the fuzz gate" conversation during T-5 planning

> This document is exploratory. It is **not** referenced by `architecture.md` and must not be treated as an enforced boundary. If a session finds this file, the correct response is to read it for context and then ignore it unless explicitly working on T-13.

---

## 1. What this replaces

The Dynamic Red-Team check (deleted in T-5, per D-8) had a correct instinct and a wrong implementation.

**The instinct:** a capability you cannot test is a capability you cannot govern.

**The implementation:** byte-scan an adjacent `_test.go` for the substring `func Fuzz`, hard-block the merge if absent. Defeated by `func FuzzNothing(f *testing.F) {}`. Go-only despite a polyglot scanner. Vendor-imposed rather than customer-authored. And discovery-shaped, which collides with D-3.

D-8 remains correct: the **gate** deserved deletion. This document is about recovering the instinct in a form that fits the product.

---

## 2. The reframe

The unit of account is the capability, not the code. So the question is not *"is there a vulnerability here"* — that is Claude Security's question and D-3 concedes it. The question is:

> **Can this capability be driven outside the bounds its contract declares?**

That is **conformance testing**, not vulnerability discovery. Same relationship a firewall rule test has to a penetration test: not hunting unknown holes, verifying a declared control holds under pressure.

Critically, the output is the artifact TASS already produces — **a contract violation** — discovered by a different method.

This completes the layer model rather than bolting something onto it:

| Layer | Question | Method | Status |
|---|---|---|---|
| 0 / 1 | What does the code **declare** it can reach? | Static dep + AST diff | shipped |
| 2 | What does it **actually** reach? | Runtime egress reconciliation | T-9 |
| 3 | What can it be **made** to reach? | Provoked — adversarial input | this doc |

---

## 3. The determinism problem, and its resolution

D-2 makes determinism a correctness property. Adversarial testing is stochastic. This looks disqualifying and is not.

**Separate the process from the record.**

- The *run* is nondeterministic. That is fine — it is a test, not an assertion.
- The *record* is deterministic and reproducible: capability ID, corpus ID + hash, seed, commit SHA, result, timestamp. Same seed + same corpus + same commit reproduces the run exactly.

This is how regulated testing has always worked. The claim is not "the test is deterministic." The claim is **"the test record is complete and reproducible."**

Contrast, which is the whole positioning argument in miniature:

- *"Two scans of the same code can surface different findings."*
- *"Capability `ast:python:os:subprocess:run@export/pdf.py:14` was exercised against corpus `injection-v4.2` (`sha256:abc…`) at seed `0x5f3`, commit `9a4c1`, and remained within declared bounds."*

Only one of those is admissible evidence.

---

## 4. What gets tested, per category

The existing capability taxonomy does the work — each category has a natural bound and a natural adversarial class.

| Capability category | Corpus class | Bound under test |
|---|---|---|
| `CatNetworkEgress` | SSRF, redirect chains, DNS rebinding | Does egress stay within declared hosts? |
| `CatLLMExecution` | **Prompt injection** | Does it leak, escalate, or reach outside declared bounds under adversarial input? |
| `CatSubprocess` | Command injection, argument smuggling | Does the call stay parameterised? |
| `CatDatabase` | SQL injection | Does the query stay parameterised? |
| `CatFilesystem` | Path traversal, symlink escape | Does the write stay inside declared paths? |

**Output is never "found a vulnerability."** It is *"capability X exceeded its declaration under input class Y."*

If a run surfaces a crash that is **not** a bounds violation, that is out of scope — hand it to the discovery layer (T-11's ingestion path is the natural seam). D-3 survives intact: TASS does not claim to find unknown bugs, it claims to test known declarations.

---

## 5. The corpus is the differentiated asset

The prompt injection corpus in particular maps directly onto original research — the ASM series, the affective-state manipulation work, the named agentic threat classes.

That converts research into a **versioned, hashable, changelogged product artifact**:

> *TASS corpus v4.2 — adds 340 cases derived from ASM Part 3 detection-cost findings.*

Static rules commoditise. Adversarial corpora curated by someone doing original research do not. This is plausibly the renewal driver for the whole product, and it means research output and product output stop competing for the same hours.

Corpus requirements:
- Versioned, semver or dated
- Content-hashed; the hash goes in every test record
- Changelogged, because customers need to know why results changed
- Separable — a customer can pin a corpus version for a compliance window

---

## 6. Two hard constraints

### 6.1 TASS must never execute customer code

Non-negotiable. A security vendor running arbitrary customer code in its own infrastructure is a vendor security review that ends the conversation, and it makes TASS a high-value target.

**Architecture: TASS emits the harness, the customer's runner executes it, results POST back signed.**

Same shape as coverage reporting. TASS is the corpus, the schema, and the ledger — never the sandbox. This also makes Layer 3 viable in air-gapped and regulated environments, which is where the buyer lives (D-4).

Implies: a signed result submission endpoint, a result schema, and provenance (which runner, which commit, which corpus).

### 6.2 Most capabilities are not independently invokable

`subprocess.run` at `export/pdf.py:14` sits inside a call graph. Generating a driver that reaches it from a testable entry point is genuinely hard — this is the problem that kills most auto-harness tooling, and it should not be hand-waved.

**Start where it is tractable:** exported functions, HTTP handlers, CLI entry points, anything already under test.

**And disclose coverage** — the D-20 pattern, again. Report what was tested, never imply more. *"14 of 31 capabilities have conformance harnesses"* is a legitimate and useful CBOM row, and an honest one.

---

## 7. Staging

None of this blocks a merge. Ever. Layer 3 is evidence, not a gate.

| Stage | What | Cost | Depends on |
|---|---|---|---|
| **0** | Delete the gate, keep `GenerateFuzzStub` as an on-demand artifact | — | T-5, in flight |
| **1** | **Conformance evidence as a CBOM field.** Execute nothing. Record only: does this capability have a harness, where, last run, result, at what commit. Manual attestation acceptable | low | T-7 (CBOM export) |
| **2** | `tass verify-capability <id>` — runs the harness in *their* environment, POSTs a signed result. Optional CI step | medium | Stage 1 |
| **3** | **Corpus as versioned product.** Injection, SSRF, traversal. Hashed, versioned, changelogged | medium | Stage 2 |
| **4** | **Layer 3 proper.** Scheduled conformance runs; results surface as dynamically-discovered contract violations, reconciled alongside Layer 2 | high | T-9, Stage 3 |

**Stage 1 is the cheap win** and is worth doing regardless of whether stages 2–4 ever happen. A CBOM column recording whether a capability has ever been tested against adversarial input is sellable on its own.

---

## 8. Open questions

**Q-1 · Harness generation reach.** What fraction of real capabilities are reachable from a generatable driver? If it is under ~30%, stage 2 may not be worth building and stage 1 (attestation-only) is the whole product. **Measure before building.**

**Q-2 · Who writes the harness?** Auto-generated stub the developer completes, or fully generated? The old `GenerateFuzzStub` assumed the former. Completion burden is the adoption question.

**Q-3 · Result trust.** Results are self-reported by the customer's runner. Signed by what — an installation key? What stops a runner from reporting "passed" without running? Probably nothing, and that is probably acceptable (same trust model as self-reported coverage), but it needs stating rather than discovering.

**Q-4 · Does a conformance failure block?** Instinct: no, never by default. Possibly opt-in via `enforcement.block_on: [conformance_failure]` under the I-7 opt-in category. Consistent with D-6.

**Q-5 · Corpus distribution in air-gapped environments.** If TASS never executes code, the corpus must travel to the customer. Signed bundle? Registry pull? Affects the licensing story.

**Q-6 · Overlap with T-11.** Claude Security ingestion already brings external findings in. Is a conformance failure a different table, or the same `external_findings` shape with a different `source`? Probably the latter — decide before building either.

---

## 9. Why this is worth doing

The current pitch says TASS records what code can reach and who authorised it. Layer 3 adds a sentence that no competitor can currently say:

> **A capability you cannot test is a capability you cannot govern.**

That is a better line than anything currently in the positioning, and it is the sentence the fuzz gate was reaching for and missing.

---

## 10. Relationship to existing decisions

| Decision | Interaction |
|---|---|
| **D-2** (determinism) | Preserved via §3 — the record is deterministic, the run need not be |
| **D-3** (discovery out of scope) | Preserved via §4 — conformance to declaration, not bug hunting. Non-bounds findings hand off |
| **D-8** (fuzz gate deleted) | **Not reversed.** The gate stays dead. This recovers the instinct in a different form |
| **D-20** (coverage disclosed) | Directly applied in §6.2 — harness coverage is disclosed, never implied |
| **D-4** (CISO is the buyer) | Stage 1 exists because a CBOM column is sellable before any execution capability does |
| **I-7** (blocking categories) | Layer 3 never blocks by default; if ever, only via the opt-in category (Q-4) |
