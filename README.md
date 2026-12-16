<div align="center">

<img src="docs/screenshots/icon.png" alt="Cennad icon" width="84" />

# Cennad

**A privacy-focused email client and AI triage server for macOS, iPhone, and iPad.**

[![Licence: AGPL-3.0](https://img.shields.io/badge/Licence-AGPL--3.0-22272e.svg)](LICENSE)
[![Docker Hub](https://img.shields.io/badge/Docker%20Hub-robotmay%2Fcennad-0db7ed.svg)](https://hub.docker.com/r/robotmay/cennad)
[![Documentation](https://img.shields.io/badge/Docs-afternoonrobot.co.uk-e85d3a.svg)](https://www.afternoonrobot.co.uk/apps/cennad)
[![App Store](https://img.shields.io/badge/App%20Store-Coming%20Soon-6b7280.svg)](https://www.afternoonrobot.co.uk/apps/cennad)

</div>

Cennad (Welsh for *messenger*) pairs native SwiftUI apps for macOS and iOS with a self-hosted Elixir and PostgreSQL proxy server that you run yourself. Your mail stays untouched on your existing IMAP provider, message bodies are cached locally in SQLite so search works offline, and the server only ever handles MIME parsing, tracker stripping, and AI triage in memory.

![Cennad Unified Inbox and Newsletter Reader on macOS](docs/screenshots/macos-inbox.png)

## What it actually does

Most "AI email" apps ask you to hand your IMAP credentials and full mailbox history over to someone else's cloud. Cennad keeps the moving parts under your own roof:

- **Proper header checks:** Rather than taking the sender's display name at face value, Cennad shows you the verified DKIM signing domain, SPF and DMARC alignment, envelope `Return-Path`, and relay hops, and flags mismatched `Reply-To` headers, spoofed display names, or disguised links right in the message header.
- **Tracker stripping:** 1×1 spy pixels, CSS beacons, and click-tracking link wrappers are stripped in memory before any HTML touches a strict Content-Security-Policy `WebView`. Remote images stay blocked by default behind an optional blind proxy, and you can quarantine noisy senders or tracking vendors in one tap.
- **No email bodies in the database:** Raw message bodies and attachments are never written to PostgreSQL or Oban job queues. Per-user OTP supervision trees (`Process.flag(:sensitive, true)`) parse and sanitise mail in RAM and stream deltas straight to SQLite (`GRDB` + FTS5) on your devices.
- **Optional AI with local fallbacks:** Server-side AI is not required. Without an API key on the server, clients default to on-device Apple Intelligence (macOS 26 / iOS 26+) alongside deterministic header rules, `Sent` contact matching, and local heuristics on older devices or when AI is turned off. Adding an AI provider on the server or per user in Settings unlocks instant background sorting whilst your devices are asleep, automatic updates to your plain-English sorting guide, few-shot vector memory, and translation on any device. Point it at **Hetzner Inference** (`https://inference.hetzner.com/v1`, EU-hosted open-weight models) for a more-private option, or any OpenAI-compatible (`/v1/chat/completions`) or Anthropic (`/v1/messages`) endpoint.
- **Fast offline search and extras:** Full-text SQLite FTS5 search, threaded conversations, encrypted cross-device drafts, an offline outbox, RFC 8058 one-tap unsubscribe, and optional S3-backed large file shares so you don't clog up inboxes with giant attachments.
- **Local MCP on macOS:** An optional sandboxed App Group Unix socket bridge lets local AI tools search metadata, inspect PDFs, and stage unsent drafts, without ever being able to send an email behind your back.
- **Notifications (coming in v1.1):** v1.0 syncs in real time whilst the app is open and updates your unread badge count, without background push or banner notifications yet. Full notification support for macOS and iOS is planned for v1.1.

## Forensics and Tracker Shield

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/screenshots/macos-forensics.png" alt="Cennad phishing and provenance forensics in Quarantine" /><br />
      <sub><strong>Header forensics</strong> - failed DKIM/DMARC, Reply-To mismatches, and disguised link alerts in Quarantine.</sub>
    </td>
    <td width="50%" align="center">
      <img src="docs/screenshots/macos-tracker-shield.png" alt="Cennad Tracker Shield telemetry and deterministic blocking rules" /><br />
      <sub><strong>Tracker Shield</strong> - vendor telemetry, domain blocking, and deterministic quarantine rules.</sub>
    </td>
  </tr>
</table>

## Self-Hosting Quick Start

Prebuilt multi-arch Docker images (`linux/amd64` and `linux/arm64`) live on Docker Hub at [`robotmay/cennad`](https://hub.docker.com/r/robotmay/cennad).

1. Copy `.env.example` to `.env` and generate fresh keys:

   ```bash
   cp .env.example .env
   openssl rand -hex 64     # SECRET_KEY_BASE
   openssl rand -base64 32  # VAULT_KEY
   openssl rand -base64 32  # BLIND_INDEX_KEY
   ```

2. Fill in `POSTGRES_PASSWORD`, `PHX_HOST`, `SECRET_KEY_BASE`, `VAULT_KEY`, and `BLIND_INDEX_KEY`, and set `CENNAD_ALLOW_REGISTRATION=true` temporarily so you can create your account, then bring everything up:

   ```bash
   docker compose up -d
   ```

3. Stick a HTTPS reverse proxy (Caddy, Nginx, Traefik, or Coolify) in front of port `4000`, open Cennad on macOS or iOS to sign up, then flip `CENNAD_ALLOW_REGISTRATION=false` and run `docker compose up -d` again to close public registration.

Server-side AI is optional: leave the `LLM_*` variables blank and your Apple devices will use on-device Apple Intelligence and deterministic local header rules. If you want background sorting whilst devices sleep, set `HETZNER_AI_API_KEY` (EU-hosted Hetzner Inference) or configure `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_API_KEY`, and `LLM_MODEL`.

There is a fuller [Self-Hosting Guide](https://www.afternoonrobot.co.uk/apps/cennad/help/self-hosting), [AI Triage Guide](https://www.afternoonrobot.co.uk/apps/cennad/help/ai-triage), and [Configuration Reference](https://www.afternoonrobot.co.uk/apps/cennad/help/configuration) over on `afternoonrobot.co.uk`.

## Repository Layout and Development

| Path | Contents |
|---|---|
| `server/` | Elixir 1.19 / OTP 28 / Phoenix 1.8 proxy server, PostgreSQL migrations, RLS policies, and ExUnit suite |
| `apple/` | Universal macOS 15+ & iOS 18+ Swift 6 / SwiftUI app, Notification Service Extension, and `CennadCore` package |
| `scripts/` | Multi-arch Docker build and release script ([`release-docker.sh`](scripts/release-docker.sh)) |

```bash
# Server setup and checks
cd server
mix setup
mix phx.server
mix precommit

# Apple core package checks
cd apple/CennadCore
swift test

# Publish multi-arch Docker Hub image (amd64 + arm64)
./scripts/release-docker.sh <version>
```

## Contributing and Licence

Pull requests are welcome. Contributors need to accept the [Individual Contributor Licence Agreement](CLA.md) - see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and the security invariants the server expects.

Cennad is licensed under the GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)). Official signed builds of the macOS and iOS apps are distributed on the App Store by Afternoon Robot.
