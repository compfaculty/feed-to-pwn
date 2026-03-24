# feed-to-pwn (Phase 1: CVE Intel CLI)

This repository now contains the Phase 1 CLI that:

- polls the high/critical CVE Atom feed,
- follows each CVE detail URL,
- emits normalized recon input JSON for the next Recon Planner stage.

## Build

```powershell
go build ./...
```

## Secrets (.env)

- The CLI auto-loads `.env` at startup.
- Use `.env.example` as template, then place real secrets in `.env`.
- Existing OS environment variables take precedence over `.env`.

## Run once

```powershell
go run ./cmd/cveintel --once --feed "https://cvefeed.io/rssfeed/severity/high.atom" --pretty=true
```

## Run continuously (10-minute polling default)

```powershell
go run ./cmd/cveintel --feed "https://cvefeed.io/rssfeed/severity/high.atom" --poll-interval=10m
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

This is intentionally isolated as a standalone Phase 1 deliverable so intel quality can be tuned before planner/executor implementation.

