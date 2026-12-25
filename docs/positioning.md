# TASS — Strategic Positioning

**Strategic bets, not architectural invariants. Dated, revisable, several currently unvalidated. Do not treat as constraints on architecture.**

Split out of `invariants.md` on 2026-09-04 because a buyer hypothesis marked UNCONFIRMED that morning has no place in a do-not-relitigate file. The mechanical consequences of these bets (`contents: read` scope, CBOM derives live from SQLite, contract-violation gating rules) remain in `invariants.md` and stand regardless of who buys.

Load this file on request. Do not import it into CLAUDE.md.

---

## Current bets

- **Category framing.** TASS is a deterministic capability control plane, not a security scanner. Three legs — Declare, Enforce, Verify. [D-1]
- **Determinism as a wedge.** Different output on identical input is disqualifying for governance/audit, regardless of correctness gains elsewhere. Positioned against multi-agent stochastic tools that concede this by design. [D-2]
- **Scope discipline.** Discovery (vuln hunting, fuzz enforcement, exploit reasoning) is out of scope; conceded to Claude Security and peers. [D-3]
- **Buyer identity — UNCONFIRMED as of 2026-09-04.** The working hypothesis is CISO / GRC function, with developers experiencing pure cost and value accruing to whoever answers auditors. Product decisions resolve toward audit artifact over developer convenience, except where developer friction threatens adoption. [D-4, D-6]
- **Procurement artifact.** CBOM (Capability Bill of Materials). Positioned to sit next to SBOM, which already carries mandate pressure. [D-4]
- **Complement-not-competitor line.** *"Claude Security finds what's wrong with your code. TASS governs what your code is allowed to reach — and produces the same evidence, every run, tied to a commit."* One-liner. [D-5]
- **"AI" retired from the name.** Category language = "capability governance". "Trusted AI Security Scanner" dropped as a full phrase (ages badly). User-visible contracts — binary name, module path, `tass.manifest.yaml`, `tass.contract.yaml`, capability ID prefixes — preserved unchanged. [D-10]

---

## What's unvalidated

- Whether the CISO/GRC function is the actual purchase decision-maker for a tool that developers install and touch daily.
- Whether "CBOM" as a coined term acquires enough recognition to slot next to SBOM in procurement conversations, or whether it reads as a made-up parallel.
- Whether the complement-to-Claude-Security frame holds after that product's roadmap moves — the frame depends on their reviewer agent not encroaching on reach governance.
- Whether the audit-first framing loses to developer-first tools in orgs where developers hold the buy decision.

None of these bets constrain the architecture. They constrain the pitch, the docs, and the priorities of the next product surfaces.
