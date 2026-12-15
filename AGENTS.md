# Cennad

Privacy-first, AI-triaged email system (`cennad.wales`) built with an Elixir/OTP/Phoenix 1.8 proxy & triage server (`server/`) and a universal Swift 6 / SwiftUI client for macOS and iOS (`apple/`).

## Layout

- `server/` — Elixir 1.19 / OTP 28 / Phoenix 1.8 server (ephemeral IMAP proxy, true-origin header forensics, spy-pixel & tracker stripping, pluggable multi-provider & user-synced AI triage, per-user OTP trees, AES-256-GCM `Vault`, Postgres RLS).
- `apple/` — Universal macOS 15+ & iOS 18+ SwiftUI client (`XcodeGen` + `GRDB.swift` 7 + SQLite FTS5).

## Server Commands (`cd server`)

- `mix setup` — install dependencies, create and migrate database, seed defaults
- `mix phx.server` — start Phoenix server on `http://localhost:4050` (LiveDashboard at `http://localhost:4050/dashboard`)
- `mix precommit` — compile with `--warnings-as-errors`, check unused deps, format, and run ExUnit
- `mix test.fullstack` — boot live Bandit + PostgreSQL + `FakeImapServer` and execute the Swift 6 `CennadCoreTests` full-stack wire & cross-tenant safety suite
- `./scripts/release-docker.sh <version>` (from repo root) — build and push the multi-arch `robotmay/cennad` server image (`linux/amd64,linux/arm64`) to Docker Hub

## Apple Client Commands (`cd apple`)

- `cd CennadCore && swift test` — run Swift 6 `GRDB`/SQLite/FTS5, CSP, offline outbox, and data-safety tests
- `xcodegen generate` — regenerate `Cennad.xcodeproj` from `project.yml`
- `xcodebuild -project Cennad.xcodeproj -scheme Cennad_macOS -destination 'platform=macOS,arch=arm64' build` — build macOS app
- `xcodebuild -project Cennad.xcodeproj -scheme Cennad_iOS -destination 'generic/platform=iOS Simulator' build` — build iOS app + Notification Service Extension

## Security & Architecture Guardrails

- **Never persist raw email bodies or attachments in PostgreSQL or Oban job args.** Message bodies live upstream on IMAP and locally in each client's SQLite cache; the server handles bodies strictly in memory inside per-user OTP trees.
- **Process isolation & crash scrubbing:** Every IMAP, MIME, and triage worker runs under `Cennad.Runtime.UserSupervisor` with `Process.flag(:sensitive, true)` so crash dumps never leak message content or credentials.
- **Mandatory tenant scoping:** Every tenant-owned database query must pass `user_id: user_id` (enforced by `Cennad.Repo.prepare_query/3` and PostgreSQL Row-Level Security).
- **Encryption at rest:** All upstream IMAP/SMTP credentials, push tokens, sensitive message envelope fields, and triage feedback embeddings use `Cennad.Vault` (`AES-256-GCM`).
