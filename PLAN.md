# feed-to-pwn — implementation plan (handoff)

Use this file when opening a **new chat** to continue. Do not rely on prior thread context.

Also attach **[AGENTS.md](AGENTS.md)** for build commands, directory map, and invariants. Product scope: **[PRD.md](PRD.md)**.

**Current focus:** **`web/`** UI (S2). Stages A–E are done; S1 search/ip grouping is delivered.

## Current sprint

| Story | Status | Owner note |
|-------|--------|------------|
| S1 — Richer `/api/v1/search/ip` (group/summarize `findings` by tool/CVE; coherent JSON for UI) | Done | `findings_grouped` nested by tool → `cve_id`; `internal/api/grouping.go`, `server.go`, `api_test.go` |
| S2 — `web/` read-only dashboard (CVE / plan / findings; consume `/api/v1/*`) | Next | `web/` |
| S3 — Hardening spike: document retry/resume gaps; optional follow-up stories | Backlog | `internal/worker/`, `internal/storage/` |

## Epics, stories, acceptance, Definition of Done

**Story template** (copy for new work):

- **Story:** As a lab operator, I can …
- **Scope:** packages/files allowed
- **Acceptance:** measurable checks (API response shape, UI behavior, or test names)
- **Non-goals:** explicit out-of-scope items
- **DoD:** `go test ./...` green; [Smoke checklist](#smoke-checklist-powershell) where relevant; no secrets in repo

### Epic: Search API

| ID | Story | Acceptance | DoD |
|----|--------|------------|-----|
| S1 | Richer `/api/v1/search/ip` | Response documents grouped or summarized `findings` (e.g. by `tool`, `cve_id`) while keeping `services` + `findings` usable for UI; existing callers still work or versioned if breaking | New/updated tests in `internal/api/`; manual `GET` against running server |

### Epic: Web UI

| ID | Story | Acceptance | DoD |
|----|--------|------------|-----|
| S2 | Dashboard + search UX | Pages load from `/app/`; data from documented `/api/v1/*` endpoints; no secrets in front-end | Manual browse + no console errors on happy path |

### Epic: Hardening

| ID | Story | Acceptance | DoD |
|----|--------|------------|-----|
| S3 | Resumable scan state (when implemented) | Job can resume after restart per documented semantics | Storage + worker tests + smoke job flow |
| S4 | Retries (when implemented) | Failed step retry policy documented and covered by tests | Tests + log evidence in dry-run or mock |

### Epic: Parser polish (optional)

| ID | Story | Acceptance | DoD |
|----|--------|------------|-----|
| P1 | Malformed nmap XML edge cases | Fuzz or fixtures; no panic; logged or skipped | `internal/parser/` tests |
| P2 | Duplicate-job `findings` semantics | Document unique key behavior (`cve_id` vs composite); migrations if schema changes | `internal/storage/` + parser tests |

## Smoke checklist (PowerShell)

From repo root on Windows:

```powershell
go test ./...
go build ./...
go run ./cmd/server
```

With server up:

```powershell
Invoke-WebRequest -Uri http://127.0.0.1:8080/health -UseBasicParsing
```

Optional: hit one read API you are changing, e.g. `GET /api/v1/stats` or `/api/v1/search/ip?value=...` per `README.md`.

## Completed stages (historical)

### Stage A — CVE intel (moved into server)

| Item | Location |
|------|----------|
| Atom feed fetch + parse | `internal/feed/atom.go` |
| Detail-page fetch + heuristic enrichment | `internal/intel/pipeline.go` |
| Intel output type | `internal/intel/types.go` |
| Server wiring | `internal/worker/feed_sync.go`, `cmd/server/main.go` |
| `.env` loader | `internal/config/dotenv.go` |

**Output:** JSON array of `ReconInput` (see `README.md`).

**Feed default:** `https://cvefeed.io/rssfeed/severity/high.atom`

### Stage B — Recon planner (server-owned)

| Item | Location |
|------|----------|
| Plan schema + validation | `internal/planner/types.go`, `validate.go` |
| Deterministic baseline (masscan → httpx|nmap → nuclei + nmap fallback) | `internal/planner/baseline.go` |
| Non-network / library / CI/CD gating (`non_network` strategy, empty steps) | `internal/planner/baseline.go` |
| Optional OpenAI refinement (bounded args/notes; `--enable-llm`) | `internal/planner/refine.go`, `planner.go` |
| Server wiring | `internal/worker/feed_sync.go`, `cmd/server/main.go` |

**Input:** JSON array from `cveintel-cli`.  
**Output:** JSON array of `ExecutionPlan` (`staged` or `non_network`).

**LLM:** Off by default. Logs on stderr: key masked, `llm_refine_start` / `success` / `fallback`. Invalid key → 401, falls back to baseline.

### Stage C — Execution engine (server-owned)

| Item | Location |
|------|----------|
| Plan runner (batched argv exec, worker pool, risk limits) | `internal/executor/runner.go`, `options.go`, `risk.go`, `argv.go` |
| Survivor chaining (masscan JSONL, httpx JSONL, nuclei URL list) | `internal/executor/survivors.go` |
| Target file reader | `internal/executor/targets.go` |
| Server wiring | `internal/worker/scan_runner.go`, `cmd/server/main.go` |

**Input:** JSON array of `ExecutionPlan`; `--targets` text file.  
**Behavior:** Steps sequential per CVE; batches run with `--concurrency`; optional `--dry-run`, `--rate-limit`, `--artifact-dir`, `--jsonl`.

### Stage D — Unified backend service (`cmd/server`)

| Item | Location |
|------|----------|
| HTTP server + graceful shutdown + feed ticker + scan job worker pool | `cmd/server/main.go` |
| Env config | `internal/server/config.go` |
| SQLite WAL, migrations, CRUD, TTL, stats | `internal/storage/` |
| Feed poll → intel + plan upserts | `internal/worker/feed_sync.go` |
| Scan jobs → `ExecutePlan` + `host_services` via `executor.ServiceCache` | `internal/worker/scan_runner.go`, `internal/worker/cache_adapter.go` |
| Per-`(ip,port)` cache in masscan/httpx stages | `internal/executor/service_cache.go`, `Options.ServiceCache`, `runner.go` |
| REST v1 + optional static `web/` → `/app/` | `internal/api/server.go` |

**Stage D out of scope (unchanged):** production API auth. Env tables and routes are documented in `README.md` (Backend service).

### Stage E — Parser / `findings` correlation (done)

| Item | Location |
|------|----------|
| Nuclei JSONL → `nuclei_match` events + findings | `internal/parser/nuclei.go`, `internal/executor/runner.go` (nuclei stdout wrap) |
| Masscan `-oJ` + RustScan `-g` → `masscan_open` / `rustscan_open` → findings | `internal/executor/emit_scan_correlation.go`, `internal/parser/correlate_events.go` |
| httpx `-json` → `httpx_probe` → findings | same |
| nmap `-oX -` (auto-appended when missing) → `nmap_scan` → XML parse → findings | `internal/executor/argv.go` (`ensureNmapXMLOutput`), `emit_scan_correlation.go`, `correlate_events.go` |
| Job correlator dispatch | `internal/parser/correlate.go`, `correlate_events.go` |
| Scan JSONL sink → `scan_events` | `internal/worker/scan_runner.go` (`jsonlScanSink`) |

**Scan events:** Executor emits correlation lines after each successful **masscan / httpx / nmap** step (merged stdout). `CorrelateJobFindings` runs at job end (non–dry-run) and upserts into **`findings`** (`INSERT OR IGNORE` on `(job_id, tool, template_id, target, matcher_name)`).

**Tests:** `internal/parser/correlate_test.go`, `internal/executor/emit_scan_correlation_test.go`, extended `argv_test.go`.

## Server workflow (smoke test)

```powershell
go run ./cmd/server
```

## Next stages (after Stage E)

1. ~~**Richer `/api/v1/search/ip`**~~ — **Done:** response includes `findings_grouped` (tool → `cve_id` → findings); flat `findings` unchanged (`internal/api/`).
2. **`web/` UI** — Vanilla JS (or other) consuming `/api/v1/*` (Stage D may already mount static files; evolve UI here).
3. **Hardening** — Resumable scan state, retries, optional PostgreSQL adapter, API auth if exposed, stricter DOM intel in `cveintel` stage.
4. **Parser polish (optional)** — Malformed nmap XML edge cases, duplicate-job `findings` semantics (unique key does not include `cve_id`).

## Design notes for planners

- Only **client-server remote service** recon is intended when `strategy=staged`.
- CVEs classified as library-only, CI/CD (GitHub Actions, workflows), or no service surface → `strategy=non_network`, `steps: []`.

## OpenAI

- Env: `OPENAI_API_KEY` in `.env` (see `.env.example`).
- Server flag: `ENABLE_LLM=true` (see `README.md`).
