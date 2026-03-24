# feed-to-pwn (Phase 1 + Recon Planner Validation)

This repository now contains:

- polls the high/critical CVE Atom feed,
- follows each CVE detail URL,
- emits normalized recon input JSON for the next Recon Planner stage (`cveintel-cli`),
- generates staged recon plans from intel JSON (`recon-planner`).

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

Dedicated intel CLI entrypoint:

```powershell
go run ./cmd/cveintel-cli --once --feed "https://cvefeed.io/rssfeed/severity/high.atom" --pretty=true
```

## Run continuously (10-minute polling default)

```powershell
go run ./cmd/cveintel --feed "https://cvefeed.io/rssfeed/severity/high.atom" --poll-interval=10m
```

## Recon planner CLI

Read intel file and write plan file:

```powershell
go run ./cmd/recon-planner --in intel.json --out plan.json --pretty=true
```

Pipe mode:

```powershell
go run ./cmd/cveintel-cli --once --pretty=false | go run ./cmd/recon-planner --stdin --pretty=true
```

Optional LLM refinement:

```powershell
go run ./cmd/recon-planner --in intel.json --enable-llm --pretty=true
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

