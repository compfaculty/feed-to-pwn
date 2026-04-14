# feed-to-pwn

<p align="center">
  <img src="docs/UI1.png" alt="feed-to-pwn dashboard banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/go-1.25+-00ADD8?logo=go" alt="Go version badge" />
  <img src="https://img.shields.io/badge/platform-Windows%20host-0078D4" alt="Platform badge" />
  <img src="https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite" alt="SQLite badge" />
  <img src="https://img.shields.io/badge/API-read%2Fsearch%20only-6f42c1" alt="API behavior badge" />
  <img src="https://img.shields.io/badge/status-lab%20ready-2ea043" alt="Status badge" />
</p>

Automated CVE-to-recon pipeline with a long-running Go service, SQLite persistence, and a read/search API for authorized lab operations.

**Project docs:** [Plan](docs/PLAN.md) · [Product spec](docs/PRD.md) · [Security policy](docs/SECURITY.md) · [Contributing](docs/CONTRIBUTING.md)

**Quick navigation:** [Quick Start](#quick-start-5-minutes) · [Configuration](#backend-service-cmdserver) · [API](#search--read-api-examples) · [Testing](#testing)

## Highlights

- Continuous feed polling with staged recon plan updates and durable scan job dispatching.
- Multi-signal confidence model (`confirmed` vs `context`) to reduce false positives.
- Tool-chain orchestration across `masscan`, `httpx`, `nmap`, and `nuclei` with optional `vulscan`.
- Read-only HTTP API and optional dashboard mounted at `/app/` for operator workflows.

This repository now contains a **single long-running server** (`cmd/server`) that:

- polls the high/critical CVE Atom feed,
- follows each CVE detail URL and enriches intel,
- builds staged recon plans (optionally refined via OpenAI),
- runs recon tools (`masscan`, `httpx`, `nmap`, `nuclei`) against a targets file,
- persists intel, plans, scan jobs/events, and host service cache in SQLite.

Tools (`masscan`, `httpx`, `nmap`, `nuclei`) must be on `PATH` for real execution.
Optional: install `vulscan` NSE scripts for Nmap to add template-independent vulnerability candidate signals.

## Quick Start (5 minutes)

Prerequisites:
- Go `1.25+`
- `masscan`, `httpx`, `nmap`, `nuclei` on `PATH` (optional: `vulscan` scripts)

```powershell
Copy-Item ".env.example" ".env"
Set-Content -Path "docs/targets.txt" -Value "127.0.0.1`n192.168.56.0/24"
go run ./cmd/server
```

Smoke checks:
- `GET http://127.0.0.1:8080/health`
- `GET http://127.0.0.1:8080/api/v1/stats`

## Build

```powershell
go build ./...
```

## Secrets (.env)

- The server auto-loads `.env` at startup.
- Use `.env.example` as template, then place real secrets in `.env`.
- Existing OS environment variables take precedence over `.env`.

## Backend service (`cmd/server`)

Long-running HTTP API with SQLite persistence, feed polling, plan builds, and scan jobs that call `executor.ExecutePlan`. Optional `./web/` static UI is mounted under `/app/` when that directory exists.

```powershell
go run ./cmd/server
```

Loads `.env` first, then optional `ENV_FILE` if set to another path. Core environment variables:

| Variable | Default | Role |
|----------|---------|------|
| `LISTEN` | `:8080` | HTTP listen address |
| `DB_PATH` | `feed-to-pwn.db` | SQLite file path |
| `FEED_URL` | high Atom URL | Feed for background sync |
| `POLL_INTERVAL` | `10m` | Feed poll ticker |
| `HTTP_TIMEOUT` | `20s` | Feed HTTP client timeout |
| `TARGETS_PATH` | `docs/targets.txt` | Default targets file for scan jobs |
| `ENV_FILE` | `.env` | Optional extra dotenv file loaded after `.env` |
| `ENABLE_LLM` | off | Set `true` / `1` for OpenAI refinement (`OPENAI_API_KEY`) |
| `LLM_TIMEOUT` | `25s` | Per-CVE planner timeout when LLM enabled |
| `HOST_CACHE_TTL` | `48h` | Per-`(ip,port)` httpx/masscan reuse window |
| `SCAN_CONCURRENCY` | auto | Auto-tuned executor batch concurrency (env value ignored). Derived from `runtime.NumCPU()` on startup. |
| `SCAN_JOB_WORKERS` | auto | Auto-tuned scan job workers (env value ignored). Derived from `runtime.NumCPU()` on startup. |
| `RATE_LIMIT_PPS` | `0` | Optional masscan rate cap |
| `BATCH_SIZE` | `1000` | Targets per batch list file |
| `ARTIFACT_DIR` | (empty) | Per-CVE artifact dirs for executor |
| `WEB_DIR` | `web` | Static files directory checked at startup |
| `NUCLEI_STRICT_FINGERPRINT` | on (`1` / `true` / empty) | When on, a Nuclei match is stored only if CVE intel has `product`/`vendor` tokens that appear in the job’s httpx fingerprint for that host, or if intel has no product/vendor and strict is off (`0` / `false` / `off` / `no` restores legacy “template match only” behavior). |
| `ENABLE_VULSCAN` | off | Enable Nmap Vulscan enrichment stage (candidate/context evidence source) |
| `VULSCAN_SCRIPT` | `vulscan/vulscan.nse` | NSE script path/name passed to Nmap when Vulscan is enabled |
| `VULSCAN_CONFIDENCE_WEIGHT` | `0.25` | Relative weight of Vulscan candidate evidence in confirmation scoring |
| `SCAN_MAX_ATTEMPTS` | `2` | Maximum attempts per scan job before final `failed` state |
| `SCAN_RETRY_DELAY` | `5s` | Delay before retry-eligible jobs are returned to dispatcher pickup |
| `VERBOSE` | off | `1/true/yes` enables verbose logs; `2` also enables DB traces |
| `VERBOSE_DB` | off | Enables DB trace logging (also enables verbose logs) |

Smoke: `GET http://127.0.0.1:8080/health`.

Scan workflow (fully automatic; no HTTP triggers):

- The server **polls FEED_URL on a timer** and upserts intel + plans (fingerprint hints from the feed).
- When a **staged plan changes**, the server **automatically creates and enqueues** a scan job for the changed CVE IDs (uses `TARGETS_PATH`).
- The server runs a **durable dispatcher**: it periodically loads `pending` scan jobs from SQLite and enqueues them (survives restarts / temporary queue saturation).
- Jobs that fail before reaching `SCAN_MAX_ATTEMPTS` are returned to `pending` and retried; jobs stuck in `running` across restart are requeued to `pending` on boot.
- **HTTP API is read/search only** (below); there is no manual poll or manual scan enqueue.

**Search / read API (examples)**

- `GET /health`, `GET /api/v1/stats`
- `GET /api/v1/cves`, `GET /api/v1/cves/{id}`, `GET /api/v1/plans/{cve_id}`
- `GET /api/v1/search/cve?value=CVE-...`, `GET /api/v1/search/ip?value=...` (services + `findings` [confirmed], `context_signals` [candidate evidence], and `cves_confirmed`)
- `GET /api/v1/findings?ip=...` or `?cve_id=...`, `GET /api/v1/cves/{id}/findings`
- `GET /api/v1/hosts` — `cve_ids` is **nuclei-only** (confirmed-after-gating); httpx/masscan/nmap findings are excluded from that column
- `GET /api/v1/scan-jobs?limit=50` — recent jobs with status/attempt counters

## Testing

```powershell
go test ./...
```

## Output schema (per CVE)

- `cve_id`
- `title`
- `description`
- `published_at`
- `detail_url`
- `vendor`
- `product`
- `affected_versions`
- `protocols`
- `ports`
- `service_fingerprints`
- `vuln_type`
- `attack_vector`
- `references`

## Current extraction strategy

- Atom entry parse (`title`, `published`, `link`)
- Detail page parse (`meta` description + visible HTML text)
- Heuristic normalization for:
  - vendor/product candidates
  - protocol/port defaults
  - vulnerability type classification
  - reference URL cleanup

Intel and planner stages are isolated so extraction quality can be tuned before correlator/storage work.

## Vulscan (planned integration)

`vulscan` extends Nmap service/version output with vulnerability database lookups and can help with newly disclosed vulnerabilities that do not yet have a Nuclei template. In this project it is treated as a **candidate signal**, not proof.

- Suggested install/reference: `vulscan/vulscan.nse`
- Typical invocation shape: `nmap -sV --script=vulscan/vulscan.nse <target>`
- Important: version-string/database matching can create false positives if used alone, so feed-to-pwn requires corroborating evidence before moving a record to `confirmed`.

