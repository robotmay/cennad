# Contributing to Cennad

Contributions to Cennad are welcome across the Elixir/Phoenix server (`server/`), the Swift core package (`apple/CennadCore/`), and documentation.

## 1. Contributor Licence Agreement (CLA)

Before any pull request can be merged, you must accept the [Cennad Individual Contributor Licence Agreement](CLA.md). Add the following confirmation to your pull request description:

```text
I have read and agree to the Cennad Contributor Licence Agreement (CLA.md).
```

This allows Cennad to stay open source under **AGPL-3.0** (`LICENSE`) while shipping official signed builds of the macOS and iOS apps on the App Store.

## 2. Architecture & Security Invariants

Please keep these core guarantees intact across every change:

- **Zero server body storage:** Raw email bodies and attachments must never be written to PostgreSQL or Oban job arguments. Mail parsing, HTML sanitisation, tracker stripping, and triage execute strictly in memory inside per-user OTP supervision trees (`Cennad.Runtime.UserSupervisor`).
- **Process crash scrubbing:** IMAP, MIME, and triage worker processes run with `Process.flag(:sensitive, true)` so crash reports never expose message content or credentials.
- **Tenant isolation:** Every tenant-owned database query must explicitly scope `user_id: user_id` (`Cennad.Repo` query enforcement + PostgreSQL Row-Level Security).
- **Encryption at rest:** Upstream IMAP/SMTP credentials, push tokens, sensitive message envelope fields, and triage embeddings are encrypted with `Cennad.Vault` (`AES-256-GCM`).

## 3. Running Checks Before Opening a PR

**Server (`server/`):**

```bash
cd server
mix precommit
```

**Apple Core Package (`apple/CennadCore/`):**

```bash
cd apple/CennadCore
swift test
```
