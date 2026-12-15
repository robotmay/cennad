# Cennad

Privacy-first email client and AI triage engine for macOS and iOS (`cennad.wales`).

- **True Origin Forensics:** Surfaces verified DKIM signing domains, SPF/DMARC alignment, envelope `Return-Path`, relay hops, and `Reply-To` or display-name spoofing warnings directly in the reader header.
- **Zero Server Body Storage:** Elixir connects to upstream IMAP providers via isolated per-user OTP supervision trees, parses MIME + strips trackers + classifies mail in RAM, and streams clean JSON to local device SQLite (`GRDB` + FTS5).
- **Anti-Tracking Telemetry:** Strips 1×1 spy pixels, CSS beacons, and link tracking wrappers before rendering, logging offending tracker networks and sender domains for privacy stats and 1-tap blocking rules.
- **Pluggable & User-Synced AI Triage:** Provider-agnostic OpenAI-compatible (`/v1/chat/completions`) and Anthropic (`/v1/messages`) triage adapters, configurable either server-wide (`LLM_*`) or per-user in Settings (Vault-encrypted and synced across Mac and iOS), combining a `Sent`-derived trusted contact graph, prompt-injection hardening, dynamic few-shot memory, and a user-editable Triage Playbook.

## Self-Hosting

Cennad is designed to run against your own self-hosted Elixir & PostgreSQL server behind an HTTPS reverse proxy, using either the prebuilt multi-arch Docker Hub image ([`robotmay/cennad`](https://hub.docker.com/r/robotmay/cennad), `linux/amd64` and `linux/arm64`) or building directly from `server/`:

1. Copy `.env.example` to `.env` and populate `POSTGRES_PASSWORD`, `PHX_HOST`, `SECRET_KEY_BASE`, `VAULT_KEY`, `BLIND_INDEX_KEY`, and `CENNAD_ALLOW_REGISTRATION=true` for initial account creation.
2. Start PostgreSQL and the Phoenix server with `docker compose up -d`.
3. Once your account is registered, set `CENNAD_ALLOW_REGISTRATION=false` and run `docker compose up -d`.

See [afternoonrobot.co.uk/apps/cennad/help/self-hosting](https://afternoonrobot.co.uk/apps/cennad/help/self-hosting) for the full setup and configuration reference. To publish updated server images from this repository, run `./scripts/release-docker.sh <version>`.

## Contributing & License

Pull requests require accepting the [Contributor License Agreement](CLA.md) — see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and test instructions.

Cennad is licensed under the GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)). Official signed builds of the macOS and iOS apps are distributed on the App Store by Afternoon Robot.
