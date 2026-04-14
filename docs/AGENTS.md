# AGENTS — instructions for humans and AI (feed-to-pwn)

Use this file at the start of a Cursor chat: `@docs/AGENTS.md` (optionally with `@docs/PLAN.md`).

## Project

- **Module:** `feed-to-pwn` (Go 1.25+ per `go.mod`).
- **Primary binary:** [`cmd/server`](cmd/server) — long-running HTTP API, feed polling, scan jobs, SQLite.
- **Secondary:** [`cmd/recon`](cmd/recon) — standalone recon entrypoint if present; most lab use is the server.

## Build and test (from repo root)

On the **Windows host**, use **PowerShell** only (no Bash snippets for local commands).

```powershell
go build ./...
go test ./...
```

Run the server:

```powershell
go run ./cmd/server
```

Smoke: `GET http://127.0.0.1:8080/health` (see [`README.md`](README.md) for env and API).

## Where things live

| Area | Path |
|------|------|
| HTTP API | `internal/api/` |
| Config / env | `internal/server/config.go`, `internal/config/dotenv.go` |
| SQLite + migrations | `internal/storage/` |
| Feed + intel | `internal/feed/`, `internal/intel/` |
| Plans | `internal/planner/` |
| Tool execution | `internal/executor/` |
| Correlation / findings | `internal/parser/` |
| Background workers | `internal/worker/` |
| Static UI | `web/` (mounted under `/app/` when present) |

## Product and planning docs

- **[PRD.md](PRD.md)** — what we are building (MVP, V2, non-goals).
- **[PLAN.md](PLAN.md)** — implementation phases, file map, current sprint stories, smoke checklist.
- **[README.md](../README.md)** — operator runbook, env table, API examples.

## Invariants (do not break without an explicit story)

1. **Lab / authorized use only** — assume isolated lab; no production hardening unless a story says so.
2. **Scan workflow** — feed poll and plan changes drive scan jobs automatically; the documented HTTP API is **read/search oriented** (no ad-hoc “start scan” unless a story adds it).
3. **Secrets** — never commit real keys; use `.env` (see `.env.example`). Prefer env over hardcoding.
4. **External tools** — `masscan`, `httpx`, `nmap`, `nuclei` (and optional rustscan paths) are expected on `PATH` for real runs; tests should stay hermetic where they already are.
5. **Scope of edits** — change only what the task requires; match existing style and patterns in the touched packages.

## AI workflow hint

For each task: state **goal**, **acceptance criteria**, **allowed packages/files**, and **verify** with `go test ./...` plus README smoke steps.
