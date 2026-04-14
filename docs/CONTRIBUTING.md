# Contributing

## Prerequisites

- Go `1.25+`
- Windows host commands should use PowerShell.
- Scanner tools for full runtime behavior: `masscan`, `httpx`, `nmap`, `nuclei` (optional `vulscan` scripts).

## Local Setup

```powershell
Copy-Item ".env.example" ".env"
go build ./...
go test ./...
```

## Development Workflow

1. Create a focused branch from `master`.
2. Keep changes scoped to the story/task.
3. Run formatting and tests before opening a PR.
4. Update docs when behavior/config/api changes.

## Code Style

- Follow existing package patterns and error handling.
- Keep public API behavior documented in `README.md`.
- Do not commit secrets (`.env`, real API keys) or runtime DB artifacts.

## Pull Request Checklist

- [ ] Tests pass: `go test ./...`
- [ ] New/changed behavior is covered by tests.
- [ ] Docs updated (`README.md`, `PLAN.md`, `PRD.md` as needed).
- [ ] No secrets or runtime artifacts are staged.
- [ ] Commit messages are clear and scoped.
