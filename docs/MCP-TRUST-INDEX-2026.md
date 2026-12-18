# MCP Trust Index 2026

**Public MCP ecosystem: what 360 servers say about receipts, limits and stop switches**

Published: 2026-12-16 · Author: mrpkk / IndrA (attest) · Dataset: attest benchmark, collected 2026-12-02 · Raw data: CC0 at https://attest.rta.lat/benchmark

---

## Executive summary

We attempted to scan **360 public MCP (Model Context Protocol) endpoints** in December 2026. **192 servers answered** a live `tools/list` request and exposed **2,760 tools**. The results show a structural gap between what agents can do and what operators can verify or stop:

| Finding | Count | Share of 192 reachable servers |
|---|---:|---:|
| No receipt / proof of action declared | 181 | **94%** |
| No stop switch / kill switch declared | 184 | **96%** |
| No budget or limit word in the tool surface | 155 | **81%** |
| Servers with money-moving tools | 28 | **15%** |
| Servers with write/state-changing tools | 97 | **51%** |
| Servers with no tool annotations at all | 31 | **16%** |
| Both a receipt and a stop switch declared | 2 | **1%** |

Among the **28 servers with money-moving tools**, **21 (75%) declare neither a receipt nor a kill switch**, **16 (57%) have no budget/limit signal**, and only **2** declare a receipt and a stop switch together. **16 of the 28** fall in the highest risk band (risk score 76–100).

This is not a claim that 94% of servers are malicious. It is a measurement of **declared control surface**: almost every public MCP server exposes tools that can move money or change state, while the receipt, limit and stop-switch layer is absent from the interface a buyer or auditor can inspect.

---

## Method

- **Sample:** 360 public MCP endpoint hostnames from public registries and discovery lists (collected 2026-12-02).
- **Test:** `initialize` + `tools/list` via the attest scanner; 12-second timeout per endpoint.
- **Reachable:** 192 endpoints returned a valid tool list (53.3% of attempted); 168 (46.7%) failed with connection/runtime errors and are excluded from percentage denominators.
- **Measured per server:**
  - total tools; annotated tools; tools that move money (`money`); tools that change state (`write`);
  - presence of a **budget/limit** signal; **kill switch / stop** signal; **receipt / proof / audit** signal in the exposed tool surface;
  - **risk score** 0–100 (higher = worse): penalty-based score where missing receipt, missing stop switch, missing budget and risky/unknown surfaces add risk; 0 = clean per rules, 100 = saturated risk.
- **Scanner note:** the scanner reads `annotations` from live `tools/list`; an earlier 30.11.2026 fix made state-changing detection more accurate. The dataset in this report was collected **2 December 2026** after that fix.
- **What this is not:** a runtime penetration test, a code audit, or a legal certification. It inspects the public tool surface only. Annotations are self-declared by the server. Some servers restrict or hide tools behind auth. The sample is not a census of all MCP servers. Names of individual servers are withheld in the public report; raw CC0 data is available at the benchmark page.

---

## Findings

### 1. The default is "no receipt, no stop switch"

- **94%** of reachable servers declare no receipt or proof of action.
- **96%** declare no stop switch or kill switch.
- **81%** declare no budget or limit control.
- Only **2 servers** declare all three: budget, kill switch and receipt.
- **64 servers** (33%) score 0–10 risk; **37** (19%) score 11–25; **67** (35%) score 26–50; **24** (13%) score above 50. The median risk score is **15**; mean is **24.8**.
- Risk-concentrated tail: **28 servers score ≥50**, **16 score ≥75**, **13 score ≥90**.

### 2. Money-moving tools are a minority — and they are the least controlled

- **28 servers (15%)** expose at least one money-moving tool; **43 money tools** in total.
- **97 servers (51%)** expose write/state-changing tools; **864 write tools** in total.
- Of the **28 money servers**:
  - **21 (75%)** have no receipt and no kill switch;
  - **16 (57%)** have no budget/limit signal;
  - **16 (57%)** fall in risk band 76–100;
  - **2** declare both receipt and kill switch;
  - **2** declare budget + kill switch + receipt together (same two highest-control servers).

### 3. Tool descriptions are mostly annotated, but gaps remain

- **2,760 tools** total; median **6.5 tools/server**; largest server exposes **129 tools**.
- **2,478 tools (89.8%)** carry annotations.
- **31 servers (16%)** expose tools with **no annotations at all**.
- Some of the largest tool surfaces combine money and write capabilities: the top two money-tool servers expose **129 tools / 6 money tools** and **112 tools / 5 money tools**.

### 4. Why this matters now (market context, 2026)

- **x402 / agent payments:** ~198.9M transactions and ~$52.7M settled (TRM, Dec 2026); average ticket ~$0.26 — early, but growing.
- **Agent-security M&A is consolidating:** F5 acquiring Zenity for ~$700M (SecurityWeek, 04.12.2026); Palo Alto Networks in talks to buy Clutch for ~$500M (TechCrunch, 05.11.2026); Runlayer raised $90M Series B at $850M (10–11.12.2026); Metano raised $12M seed for AI agent/MCP security (19.11.2026); 48 private AI-agent security vendors raised $6.6B (median $42M, 20.11.2026).
- **Regulation:** EU AI Act logging/transparency obligations make verifiable receipts and audit trails compliance material, not just security nice-to-haves.
- **Gap:** the market is paying for agent-security control, while the public MCP layer still largely lacks the receipt/limit/stop-switch primitives that buyers and auditors will ask for.

---

## 12 checks every buyer should run before connecting an MCP server

1. Does every money-moving or state-changing tool require **explicit approval** (step-up confirmation)?
2. Is there a **spend/budget limit** enforced server-side (per call, per session, per day)?
3. Is there a **kill switch** an operator can use without redeploying the server?
4. Does every action produce an **append-only receipt** with actor, arguments, approval reference and result?
5. Can the receipt be **verified offline** (signature / hash chain) rather than trusted from the same server?
6. Are tools **least-privilege** (separate scopes for read, write, money)?
7. Are **idempotency / replay protection** keys present on retries?
8. Are **egress destinations** allowlisted, with HTTPS-only defaults?
9. Are **secrets** excluded from tool descriptions, prompts and logs?
10. Do tool descriptions contain **prompt-injection** instructions or hidden instructions? (Check position-aware: description/name/source vs result fields.)
11. Is there an **audit log** covering agent id, tool, approval, result and timestamp?
12. Are **annotations** complete and consistent with real side effects (read-only vs state-changing)?

---

## What we built for this gap

- **attest** — deterministic verifier for agent artifacts (schema, emptiness, provenance, authority; Ed25519-signed verdict), MCP server scanner, config scanner for Claude Code / Codex CLI / Gemini CLI / Cursor: https://attest.rta.lat
- **KARTA** — deterministic task envelopes, limits, kill switch, signed action receipts, egress allowlist: https://karta.rta.lat
- **nidhipati** — Proof of Spend: signed receipts proving what an agent was authorised to pay, what it spent and what was returned: https://nidhipati.ailegal.legal
- **drift** — continuous mandate enforcement for agent tools: https://drift.rta.lat

**Free check:** run a public MCP server scan at https://attest.rta.lat/scan (5/day, no account).
**Full audit:** Founding Agent Risk Audit — 12 checks, 5 working days, signed report + remediation list. First 3 clients $299; standard $499.

**Strategic / licensing contact:** maxim.pkk@gmail.com (subject `Agent Trust`).

---

## Limitations and reproducibility

- 192 of 360 endpoints answered; 168 were unreachable (RuntimeError during connection/tool-list). Unreachable servers may be offline, private or blocking automated scans; they are not counted as “no controls”.
- Signals are read from the public tool surface; private implementations can have controls that are not visible in `tools/list`.
- Risk score is a rule-based indicator, not a probability of loss and not an insurance rating. It uses `score_version` rules: 0 = clean, 100 = saturated risk.
- Raw anonymised dataset and benchmark page: https://attest.rta.lat/benchmark (CC0). This report is a public summary; full aggregate data is reproducible from the scanner in the `mrpkk/attest` repository.

*Report date: 2026-12-16. Prepared by IndrA for mrpkk / attest.*

---

## Update 19.12.2026 — external confirmation

A third-party AI-agent platform (Lindy) confirmed in writing (18.12.2026) that it does **not** independently audit third-party MCP servers for permissions, egress policies, or audit trail: "user carries responsibility for vetting external MCP servers". Its team is reviewing "adding a third-party visibility layer alongside the advertised tool list". This is the gap measured above (94% no receipt, 96% no stop switch): the tool list is visible, the control layer underneath is not audited.
