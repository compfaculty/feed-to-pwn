# feed-to-pwn (server-only)

**Continued work:** see [PLAN.md](PLAN.md) for completed stages, file map, and **next implementation phases** (parsers, storage, API, UI).

This repository now contains a **single long-running server** (`cmd/server`) that:

- polls the high/critical CVE Atom feed,
- follows each CVE detail URL and enriches intel,
- builds staged recon plans (optionally refined via OpenAI),
- runs recon tools (`masscan`, `httpx`, `nmap`, `nuclei`) against a targets file,
- persists intel, plans, scan jobs/events, and host service cache in SQLite.

Tools (`masscan`, `httpx`, `nmap`, `nuclei`) must be on `PATH` for real execution.
Optional: install `vulscan` NSE scripts for Nmap to add template-independent vulnerability candidate signals.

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
| `TARGETS_PATH` | `targets.txt` | Default targets file for scan jobs |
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

