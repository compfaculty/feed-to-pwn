# PRD — feed-to-pwn (product)

Short product spec for scope and prioritization. Implementation detail lives in **[PLAN.md](PLAN.md)**; operator detail in **[README.md](README.md)**.

## Problem

Security lab operators want a **single long-running service** that turns a **high-signal CVE feed** into **enriched intel**, **staged recon plans**, **executed scans** against a controlled target list, and **queryable results** (SQLite + HTTP), with an optional **local web UI**.

## Users and context

- **Primary user:** you (lab operator) on an isolated, authorized network.
- **Environment:** tools on `PATH` (`masscan`, `httpx`, `nmap`, `nuclei`); optional LLM for plan refinement.

## MVP (must-have)

1. Poll configured CVE Atom feed; fetch detail pages; persist intel.
2. Build validated execution plans (deterministic baseline; optional LLM refine).
3. Auto-enqueue scan jobs when staged plans change; run executor with targets file; persist jobs, events, host cache, **findings**.
4. Read/search HTTP API (`/health`, stats, CVEs, plans, findings, search).
5. Documented configuration via env (see README); `.env` for secrets.

## V2 (should-have / next)

1. Richer **`/api/v1/search/ip`** (aggregation and UI-friendly JSON).
2. **`web/`** dashboard consuming `/api/v1/*` (read-only operator UX).
3. Hardening: resumable jobs, retries, clearer failure surfaces; optional PostgreSQL if SQLite limits bite.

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

## Dependencies

- External scanners and optional OpenAI API (off by default).
- SQLite file (`DB_PATH`); WAL mode per storage layer.
