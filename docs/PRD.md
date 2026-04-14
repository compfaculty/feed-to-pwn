# PRD — feed-to-pwn (product)

Short product spec for scope and prioritization. Implementation detail lives in **[PLAN.md](PLAN.md)**; operator detail in **[README.md](../README.md)**.

## Problem

Security lab operators want a **single long-running service** that turns a **high-signal CVE feed** into **enriched intel**, **staged recon plans**, **executed scans** against a controlled target list, and **queryable results** (SQLite + HTTP), with an optional **local web UI**.

## Users and context

- **Primary user:** you (lab operator) on an isolated, authorized network.
- **Environment:** tools on `PATH` (`masscan`, `httpx`, `nmap`, `nuclei`, optional `vulscan` NSE scripts); optional LLM for plan refinement.

## MVP (must-have)

1. Poll configured CVE Atom feed; fetch detail pages; persist intel.
2. Build validated execution plans (deterministic baseline; optional LLM refine).
3. Auto-enqueue scan jobs when staged plans change; run executor with targets file; persist jobs, events, host cache, **findings**.
4. Read/search HTTP API (`/health`, stats, CVEs, plans, findings, search).
5. Documented configuration via env (see README); `.env` for secrets.

## Precision and confidence model (required)

1. Findings are split into:
   - **Confirmed vulnerability findings** (high-confidence CVE/service attribution).
   - **Context signals** (recon evidence that is useful but not confirmation).
2. Open-port-only evidence (e.g., `80/443`) must **never** confirm a CVE by itself.
3. Confirmation must use **multi-evidence correlation** (at least two independent signals), such as:
   - scanner/template match (when available),
   - product/vendor fingerprint alignment,
   - version/range compatibility,
   - protocol or response behavior checks.
4. System must support confirming vulnerabilities that do **not** yet have a Nuclei template.
5. Nmap + Vulscan output is treated as **candidate evidence** and must pass local confidence policy before becoming `confirmed`.

## V2 (should-have / next)

1. Richer **`/api/v1/search/ip`** (aggregation and UI-friendly JSON).
2. **`web/`** dashboard consuming `/api/v1/*` (read-only operator UX).
3. Hardening: resumable jobs, retries, clearer failure surfaces; optional PostgreSQL if SQLite limits bite.
4. Vulnerability confirmation engine:
   - plugin-style fingerprint checks,
   - optional external validation tools/probes,
   - confidence scoring and explainable evidence chain in API/UI.
5. `vulscan` integration:
   - parse NSE output into normalized vulnerability candidates,
   - map candidate IDs/titles to CVE intel where possible,
   - keep conservative defaults to avoid version-string-only false positives.

## Non-goals (unless explicitly rescoped)

- Multi-tenant SaaS, billing, or public internet deployment as-is.
- Production API auth / RBAC (may appear only under a dedicated hardening story).
- Replacing operator judgment: outputs are **lab aids**, not guarantees.
- Shipping exploit payloads or weaponized content (recon orchestration only).

## Success metrics (lab)

| Metric | Target |
|--------|--------|
| **Reliability** | Server survives restarts; DB migrations apply; jobs visible in DB |
| **Traceability** | For a CVE, can trace plan → job → events → findings via API |
| **Iteration speed** | New parser/API behavior lands with tests + README/PLAN touchpoints |
| **CVE precision** | >= 90% confirmed findings are true positives on curated lab validation set |
| **Explainability** | Each confirmed finding includes machine-readable evidence and reason codes |

## Feature roadmap additions

1. **Confirmation pipeline**
   - Correlate scan outputs into normalized service fingerprints.
   - Separate `confirmed` from `context` at write time.
2. **Template-independent checks**
   - Support protocol-specific probes and response classifiers when no Nuclei YAML exists.
   - Allow custom in-repo fingerprint modules for emerging vulnerabilities.
   - Include a `vulscan` adapter as one signal source, not an auto-confirm authority.
3. **Scoring and policy**
   - Weighted confidence score with configurable threshold.
   - Strict policy defaults tuned for precision-first operation.
4. **Validation harness**
   - Curated positive/negative fixtures to measure false-positive rate continuously.

## Dependencies

- External scanners and optional OpenAI API (off by default).
- SQLite file (`DB_PATH`); WAL mode per storage layer.
