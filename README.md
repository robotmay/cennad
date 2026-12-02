# Cennad

Privacy-first email client and AI triage engine for macOS and iOS (`cennad.wales`).

- **True Origin Forensics:** Surfaces verified DKIM signing domains, SPF/DMARC alignment, envelope `Return-Path`, relay hops, and `Reply-To` or display-name spoofing warnings directly in the reader header.
- **Zero Server Body Storage:** Elixir connects to upstream IMAP providers via isolated per-user OTP supervision trees, parses MIME + strips trackers + classifies mail in RAM, and streams clean JSON to local device SQLite (`GRDB` + FTS5).
- **Anti-Tracking Telemetry:** Strips 1×1 spy pixels, CSS beacons, and link tracking wrappers before rendering, logging offending tracker networks and sender domains for privacy stats and 1-tap blocking rules.
- **Pluggable EU AI Triage:** Provider-agnostic OpenAI-compatible triage adapter targeting Hetzner's zero-retention EU Inference API (`GLM 5.3 Flash` / `Kolibri 1` / `GLM 5.3` + `BGE M3` embeddings), combining a `Sent`-derived trusted contact graph, dynamic few-shot memory, and a user-editable Triage Playbook.
