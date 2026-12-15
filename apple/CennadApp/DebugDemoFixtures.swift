#if DEBUG
import Foundation
import CennadCore
#if os(macOS)
import AppKit
import WebKit
#endif

@MainActor
enum DebugDemoFixtures {
    static var isDemoScreenshotsEnabled: Bool {
        ProcessInfo.processInfo.environment["CENNAD_DEMO_SCREENSHOTS"] == "1"
    }

    static var requestedScreen: String {
        ProcessInfo.processInfo.environment["CENNAD_DEMO_SCREEN"] ?? "inbox"
    }

    static func makeEngine() -> SyncEngine {
        let store = try! MailStore()
        let creds = InMemoryCredentialStore()
        let serverURL = "https://mail.cennad.example"
        try? creds.saveToken("demo-token", forServer: serverURL)

        let user = CennadUser(id: "demo-user-1", email: "alex@cambria.example", syncSeq: 42)
        try? store.saveCurrentUser(user)

        let decoder = JSONDecoder()

        let accountsJSON = """
        [
          {
            "id": "acc-personal",
            "label": "Personal",
            "email_address": "alex@cambria.example",
            "imap_host": "imap.fastmail.com",
            "imap_port": 993,
            "smtp_host": "smtp.fastmail.com",
            "smtp_port": 465,
            "status": "active",
            "backfill_status": "completed",
            "backfill_done": 1840,
            "backfill_total": 1840,
            "identities": [
              {
                "id": "id-main",
                "display_name": "Alex Morgan",
                "email": "alex@cambria.example",
                "signature": "Best,\\nAlex",
                "is_default": true
              }
            ]
          }
        ]
        """
        if let accounts = try? decoder.decode([MailAccountRecord].self, from: Data(accountsJSON.utf8)) {
            try? store.saveAccounts(accounts)
        }

        let categories: [CategoryRecord] = [
            CategoryRecord(
                id: "cat-personal",
                slug: "personal",
                name: "People",
                icon: "person.2.fill",
                color: "blue",
                aiDescription: "Direct emails from real people, clients, and collaborators.",
                notifyPolicy: "push",
                moveToJunk: false,
                isSystem: true,
                sortOrder: 1
            ),
            CategoryRecord(
                id: "cat-transactional",
                slug: "transactional",
                name: "Receipts & Orders",
                icon: "doc.text.fill",
                color: "teal",
                aiDescription: "Invoices, shipping updates, tickets, and account confirmations.",
                notifyPolicy: "silent_badge",
                moveToJunk: false,
                isSystem: true,
                sortOrder: 2
            ),
            CategoryRecord(
                id: "cat-newsletters",
                slug: "newsletters",
                name: "Newsletters",
                icon: "newspaper.fill",
                color: "indigo",
                aiDescription: "Subscribed digests, editorial issues, and independent blogs.",
                notifyPolicy: "none",
                moveToJunk: false,
                isSystem: true,
                sortOrder: 3
            ),
            CategoryRecord(
                id: "cat-notifications",
                slug: "notifications",
                name: "Notifications",
                icon: "bell.fill",
                color: "amber",
                aiDescription: "Automated alerts, CI builds, calendar reminders, and app updates.",
                notifyPolicy: "silent_badge",
                moveToJunk: false,
                isSystem: true,
                sortOrder: 4
            ),
            CategoryRecord(
                id: "cat-quarantine",
                slug: "quarantine",
                name: "Quarantine",
                icon: "shield.slash.fill",
                color: "red",
                aiDescription: "Suspicious senders, unauthenticated mail, phishing, and cold outreach.",
                notifyPolicy: "none",
                moveToJunk: true,
                isSystem: true,
                sortOrder: 5
            )
        ]
        try? store.saveCategories(categories)

        let now = Date()
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime]

        func ts(_ minutesAgo: TimeInterval) -> String {
            iso.string(from: now.addingTimeInterval(-minutesAgo * 60))
        }

        let messagesJSON = """
        [
          {
            "id": "msg-demo-1",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9042,
            "uid_validity": 1,
            "message_id_header": "<shoot-itinerary-2026@cymrustudio.example>",
            "thread_key": "<shoot-itinerary-2026@cymrustudio.example>",
            "flags": [],
            "internal_date": "\(ts(14))",
            "size_bytes": 14820,
            "has_attachments": true,
            "envelope": {
              "subject": "Studio shoot itinerary & Cardiff train times",
              "from_name": "Ffion Evans",
              "from_address": "ffion@cymrustudio.example",
              "from_domain": "cymrustudio.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "ffion@cymrustudio.example",
              "preview": "Hi Alex, I've locked in the studio keys for 09:30 on Thursday and attached the updated Cardiff schedule."
            },
            "category_id": "cat-personal",
            "category_slug": "personal",
            "priority": "high",
            "spam_score": 0.01,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Known collaborator from Sent history with direct scheduling details.",
            "provenance": {
              "from_name": "Ffion Evans",
              "from_address": "ffion@cymrustudio.example",
              "from_domain": "cymrustudio.example",
              "return_path": "ffion@cymrustudio.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["cymrustudio.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["mx1.cymrustudio.example", "mx.fastmail.com"],
              "is_bulk_or_automated": false
            },
            "tracker_count": 0,
            "sync_seq": 42
          },
          {
            "id": "msg-demo-4",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9041,
            "uid_validity": 1,
            "message_id_header": "<dispatch-142@sundaydispatch.example>",
            "thread_key": "<dispatch-142@sundaydispatch.example>",
            "flags": [],
            "internal_date": "\(ts(48))",
            "size_bytes": 28400,
            "has_attachments": false,
            "envelope": {
              "subject": "Issue #142: Quiet software, local-first tools & coastal trails",
              "from_name": "The Sunday Dispatch",
              "from_address": "editorial@sundaydispatch.example",
              "from_domain": "sundaydispatch.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "bounces@sundaydispatch.example",
              "preview": "Three essays on software built to last, owning your personal archive, and walking the Pembrokeshire path."
            },
            "category_id": "cat-newsletters",
            "category_slug": "newsletters",
            "priority": "normal",
            "spam_score": 0.04,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Subscribed editorial newsletter with List-Unsubscribe header.",
            "provenance": {
              "from_name": "The Sunday Dispatch",
              "from_address": "editorial@sundaydispatch.example",
              "from_domain": "sundaydispatch.example",
              "return_path": "bounces@sundaydispatch.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["sundaydispatch.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["mail.sundaydispatch.example", "mx.fastmail.com"],
              "sending_esp": "Postmark",
              "is_bulk_or_automated": true
            },
            "tracker_count": 4,
            "unsubscribe_info": {"url": "https://sundaydispatch.example/unsubscribe?id=demo", "one_click": true},
            "sync_seq": 41
          },
          {
            "id": "msg-demo-3",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9040,
            "uid_validity": 1,
            "message_id_header": "<ba472-gate@cambria-air.example>",
            "thread_key": "<ba472-gate@cambria-air.example>",
            "flags": [],
            "internal_date": "\(ts(95))",
            "size_bytes": 11200,
            "has_attachments": false,
            "envelope": {
              "subject": "Gate update & boarding pass for Flight BA472",
              "from_name": "Cymru Air Travel",
              "from_address": "updates@cambria-air.example",
              "from_domain": "cambria-air.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "updates@cambria-air.example",
              "preview": "Boarding opens at 17:15 from Gate A14. Your mobile pass and seat 6A confirmation are ready."
            },
            "category_id": "cat-transactional",
            "category_slug": "transactional",
            "priority": "urgent",
            "spam_score": 0.01,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Time-sensitive flight gate update for today's departure.",
            "provenance": {
              "from_name": "Cymru Air Travel",
              "from_address": "updates@cambria-air.example",
              "from_domain": "cambria-air.example",
              "return_path": "updates@cambria-air.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["cambria-air.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["smtp.cambria-air.example", "mx.fastmail.com"],
              "is_bulk_or_automated": true
            },
            "tracker_count": 1,
            "sync_seq": 40
          },
          {
            "id": "msg-demo-2",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9039,
            "uid_validity": 1,
            "message_id_header": "<proofs-autumn@cambriadesign.example>",
            "thread_key": "<proofs-autumn@cambriadesign.example>",
            "flags": ["\\\\Seen", "\\\\Flagged"],
            "internal_date": "\(ts(210))",
            "size_bytes": 9600,
            "has_attachments": false,
            "envelope": {
              "subject": "Re: Final print proofs for autumn exhibition",
              "from_name": "Tomos Pritchard",
              "from_address": "tomos@cambriadesign.example",
              "from_domain": "cambriadesign.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "tomos@cambriadesign.example",
              "preview": "Just reviewed the warm cotton rag proofs under daylight — colour balance on the coastal series looks spot on."
            },
            "category_id": "cat-personal",
            "category_slug": "personal",
            "priority": "normal",
            "spam_score": 0.0,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Reply from trusted contact in your Sent graph.",
            "provenance": {
              "from_name": "Tomos Pritchard",
              "from_address": "tomos@cambriadesign.example",
              "from_domain": "cambriadesign.example",
              "return_path": "tomos@cambriadesign.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["cambriadesign.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["mx.cambriadesign.example", "mx.fastmail.com"],
              "is_bulk_or_automated": false
            },
            "tracker_count": 0,
            "sync_seq": 39
          },
          {
            "id": "msg-demo-5",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9038,
            "uid_validity": 1,
            "message_id_header": "<inv-11842@nordcloud.example>",
            "thread_key": "<inv-11842@nordcloud.example>",
            "flags": ["\\\\Seen"],
            "internal_date": "\(ts(420))",
            "size_bytes": 42100,
            "has_attachments": true,
            "envelope": {
              "subject": "Invoice #2026-11842 — £12.40",
              "from_name": "NordCloud Billing",
              "from_address": "billing@nordcloud.example",
              "from_domain": "nordcloud.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "billing@nordcloud.example",
              "preview": "Your monthly cloud server invoice for December 2026 is attached as PDF. Payment settled automatically."
            },
            "category_id": "cat-transactional",
            "category_slug": "transactional",
            "priority": "normal",
            "spam_score": 0.01,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Monthly hosting invoice with PDF attachment.",
            "provenance": {
              "from_name": "NordCloud Billing",
              "from_address": "billing@nordcloud.example",
              "from_domain": "nordcloud.example",
              "return_path": "billing@nordcloud.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["nordcloud.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["mail.nordcloud.example", "mx.fastmail.com"],
              "is_bulk_or_automated": true
            },
            "tracker_count": 0,
            "sync_seq": 38
          },
          {
            "id": "msg-demo-6",
            "account_id": "acc-personal",
            "mailbox": "INBOX",
            "uid": 9037,
            "uid_validity": 1,
            "message_id_header": "<ci-deploy-green@forge.example>",
            "thread_key": "<ci-deploy-green@forge.example>",
            "flags": ["\\\\Seen"],
            "internal_date": "\(ts(680))",
            "size_bytes": 6200,
            "has_attachments": false,
            "envelope": {
              "subject": "[cennad] Release v1.0.0 build #48 passed all 144 checks",
              "from_name": "Forge CI",
              "from_address": "notifications@forge.example",
              "from_domain": "forge.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "notifications@forge.example",
              "preview": "All server ExUnit and Swift 6 core tests succeeded in 24s on main."
            },
            "category_id": "cat-notifications",
            "category_slug": "notifications",
            "priority": "low",
            "spam_score": 0.0,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Automated CI build notification.",
            "provenance": {
              "from_name": "Forge CI",
              "from_address": "notifications@forge.example",
              "from_domain": "forge.example",
              "return_path": "notifications@forge.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["forge.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "verified",
              "warnings": [],
              "relays": ["smtp.forge.example", "mx.fastmail.com"],
              "is_bulk_or_automated": true
            },
            "tracker_count": 0,
            "sync_seq": 37
          },
          {
            "id": "msg-demo-7",
            "account_id": "acc-personal",
            "mailbox": "Junk",
            "uid": 4102,
            "uid_validity": 1,
            "message_id_header": "<urgent-verify-8921@fast-drop-mail.example>",
            "thread_key": "<urgent-verify-8921@fast-drop-mail.example>",
            "flags": [],
            "internal_date": "\(ts(32))",
            "size_bytes": 16900,
            "has_attachments": false,
            "envelope": {
              "subject": "Urgent: Verify your PayVault account within 24 hours",
              "from_name": "PayVault Security",
              "from_address": "alerts@payvau1t-verify-notice.example",
              "from_domain": "payvau1t-verify-notice.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [{"name": "Support Desk", "address": "collect@fast-drop-mail.example"}],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "bounce@bulk-relay-99.example",
              "preview": "We noticed unusual sign-in activity on your account. Confirm your billing details immediately to avoid suspension."
            },
            "category_id": "cat-quarantine",
            "category_slug": "quarantine",
            "priority": "low",
            "spam_score": 0.98,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Failed DKIM/DMARC, Reply-To mismatch, lookalike domain, and disguised phishing link.",
            "provenance": {
              "from_name": "PayVault Security",
              "from_address": "alerts@payvau1t-verify-notice.example",
              "from_domain": "payvau1t-verify-notice.example",
              "return_path": "bounce@bulk-relay-99.example",
              "return_path_aligned": false,
              "reply_to_addresses": ["collect@fast-drop-mail.example"],
              "reply_to_mismatch": true,
              "auth": {"spf": "fail", "dkim": "fail", "dkim_domains": [], "dkim_aligned": false, "dmarc": "fail"},
              "trust_level": "suspicious",
              "warnings": [
                "Reply-To domain (fast-drop-mail.example) does not match From domain",
                "DKIM & DMARC authentication failed",
                "Visible link text disguises a different destination domain"
              ],
              "relays": ["vps-203.bulk-relay-99.example", "mx.fastmail.com"],
              "disguised_links": [
                {
                  "visible_domain": "payvault.example",
                  "actual_domain": "login-check.fast-drop-mail.example",
                  "href": "https://login-check.fast-drop-mail.example/session"
                }
              ],
              "is_bulk_or_automated": false
            },
            "tracker_count": 2,
            "sync_seq": 36
          },
          {
            "id": "msg-demo-8",
            "account_id": "acc-personal",
            "mailbox": "Junk",
            "uid": 4101,
            "uid_validity": 1,
            "message_id_header": "<seq-9941@growthpulse-outbound.example>",
            "thread_key": "<seq-9941@growthpulse-outbound.example>",
            "flags": ["\\\\Seen"],
            "internal_date": "\(ts(155))",
            "size_bytes": 8400,
            "has_attachments": false,
            "envelope": {
              "subject": "Re: Quick question about your Q1 roadmap",
              "from_name": "Jordan Vance",
              "from_address": "jordan@growthpulse-outbound.example",
              "from_domain": "growthpulse-outbound.example",
              "to": [{"name": "Alex Morgan", "address": "alex@cambria.example"}],
              "cc": [],
              "reply_to": [],
              "delivered_to": ["alex@cambria.example"],
              "return_path": "jordan@growthpulse-outbound.example",
              "preview": "Hey Alex — saw your team is scaling fast and wanted to bump this to the top of your inbox."
            },
            "category_id": "cat-quarantine",
            "category_slug": "quarantine",
            "priority": "low",
            "spam_score": 0.91,
            "triage_status": "triaged",
            "ai_model": "GLM 5.3 Flash",
            "ai_reasoning": "Cold outreach sequencer footprint (Instantly) with fake Re: thread prefix and open-tracking pixel.",
            "provenance": {
              "from_name": "Jordan Vance",
              "from_address": "jordan@growthpulse-outbound.example",
              "from_domain": "growthpulse-outbound.example",
              "return_path": "jordan@growthpulse-outbound.example",
              "return_path_aligned": true,
              "reply_to_mismatch": false,
              "auth": {"spf": "pass", "dkim": "pass", "dkim_domains": ["growthpulse-outbound.example"], "dkim_aligned": true, "dmarc": "pass"},
              "trust_level": "caution",
              "warnings": ["Fake 'Re:' prefix without matching In-Reply-To header"],
              "relays": ["seq4.instantly-relay.example", "mx.fastmail.com"],
              "sending_esp": "Instantly",
              "cold_outreach_signals": ["fake_reply_prefix", "open_tracking_pixel"],
              "is_bulk_or_automated": true
            },
            "tracker_count": 3,
            "sync_seq": 35
          }
        ]
        """

        if let wireMessages = try? decoder.decode([MessageWireDTO].self, from: Data(messagesJSON.utf8)) {
            try? store.upsertMessagesFromWire(wireMessages, newSyncSeq: 42)
        }

        let newsletterHTML = """
        <div style="font-family: -apple-system, Georgia, serif; max-width: 620px; margin: 0 auto; color: #1f2937; line-height: 1.65;">
          <p style="font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: #4f46e5; font-family: -apple-system, sans-serif; font-weight: 600; margin-bottom: 6px;">The Sunday Dispatch · Issue #142</p>
          <h1 style="font-size: 24px; line-height: 1.25; margin: 0 0 16px; color: #111827;">Quiet software, local-first tools &amp; coastal trails</h1>
          <p>Good morning — this week we’re looking at tools that respect your attention: software that stores its archive on your own disk, strips invisible ad-tech beacons before rendering a pixel, and never sells your inbox to a data broker.</p>
          <div style="background: #f3f4f6; border-left: 3px solid #4f46e5; padding: 12px 16px; margin: 18px 0; border-radius: 6px;">
            <strong style="font-family: -apple-system, sans-serif; font-size: 13px; color: #111827;">Field Note:</strong>
            <span style="font-size: 14px;"> Three open-tracking pixels and five UTM click-wrappers were stripped from this edition before it hit your screen.</span>
          </div>
          <h2 style="font-size: 17px; margin: 22px 0 8px; color: #111827;">1. Walking the Pembrokeshire Headlands</h2>
          <p>Starting early from St Davids, the cliff path stays quiet until noon. Pack a windproof shell, a thermos of strong tea, and leave notifications on silent for a few hours.</p>
          <p style="margin-top: 20px;"><a href="https://sundaydispatch.example/issues/142" style="color: #4f46e5; font-weight: 600;">Read the full essay online →</a></p>
        </div>
        """

        let ffionHTML = """
        <div style="font-family: -apple-system, sans-serif; color: #1f2937; line-height: 1.6;">
          <p>Hi Alex,</p>
          <p>I've locked in the studio keys for <strong>09:30 on Thursday</strong> and attached the updated Cardiff schedule PDF.</p>
          <ul>
            <li><strong>08:15</strong> — Depart Swansea (Platform 2)</li>
            <li><strong>09:12</strong> — Arrive Cardiff Central</li>
            <li><strong>09:30</strong> — Lighting &amp; tether check in Studio B</li>
          </ul>
          <p>Let me know if you need the freight lift open for the backdrop stands.</p>
          <p>Best,<br>Ffion</p>
        </div>
        """

        let phishingHTML = """
        <div style="font-family: -apple-system, sans-serif; color: #1f2937; line-height: 1.6;">
          <h2 style="color: #b91c1c; margin-top: 0;">Immediate Action Required</h2>
          <p>We detected an unauthorized sign-in attempt on your PayVault account from a new device. Your payouts have been temporarily paused.</p>
          <p>Please verify your billing card and password within 24 hours using the secure link below:</p>
          <p><a href="https://login-check.fast-drop-mail.example/session" style="color: #2563eb;">https://payvault.example/security-verify</a></p>
          <p style="font-size: 12px; color: #6b7280;">PayVault Security Team</p>
        </div>
        """

        let bodies: [HydratedBodyDTO] = [
            HydratedBodyDTO(
                messageId: "msg-demo-1",
                textPlain: "Hi Alex,\n\nI've locked in the studio keys for 09:30 on Thursday and attached the updated Cardiff schedule PDF.\n\nBest,\nFfion",
                htmlSanitized: ffionHTML,
                attachments: [
                    AttachmentItem(partId: "2", filename: "Cardiff_Schedule.pdf", contentType: "application/pdf", sizeBytes: 248_900)
                ]
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-4",
                textPlain: "The Sunday Dispatch — Issue #142: Quiet software, local-first tools & coastal trails.",
                htmlSanitized: newsletterHTML,
                remoteImageCount: 2,
                blockedBeaconCount: 3,
                unwrappedLinkCount: 5,
                attachments: []
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-3",
                textPlain: "Boarding opens at 17:15 from Gate A14. Your mobile pass and seat 6A confirmation are ready.",
                htmlSanitized: "<p>Boarding opens at <strong>17:15</strong> from <strong>Gate A14</strong>. Your mobile pass and seat <strong>6A</strong> confirmation are ready.</p>",
                blockedBeaconCount: 1
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-2",
                textPlain: "Just reviewed the warm cotton rag proofs under daylight — colour balance on the coastal series looks spot on.",
                htmlSanitized: "<p>Just reviewed the warm cotton rag proofs under daylight — colour balance on the coastal series looks spot on.</p><p>Tomos</p>"
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-5",
                textPlain: "Your monthly cloud server invoice #2026-11842 (£12.40) for December 2026 is attached.",
                htmlSanitized: "<p>Your monthly cloud server invoice <strong>#2026-11842 (£12.40)</strong> for December 2026 is attached.</p>",
                attachments: [
                    AttachmentItem(partId: "2", filename: "NordCloud_2026_11842.pdf", contentType: "application/pdf", sizeBytes: 94_320)
                ]
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-6",
                textPlain: "All server ExUnit and Swift 6 core tests succeeded in 24s on main.",
                htmlSanitized: "<p><strong>Release v1.0.0 build #48</strong> passed all 144 checks in 24s on <code>main</code>.</p>"
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-7",
                textPlain: "Immediate Action Required: Verify your PayVault account within 24 hours.",
                htmlSanitized: phishingHTML,
                blockedBeaconCount: 1,
                unwrappedLinkCount: 1,
                disguisedLinks: [
                    DisguisedLinkWarning(
                        visibleDomain: "payvault.example",
                        actualDomain: "login-check.fast-drop-mail.example",
                        href: "https://login-check.fast-drop-mail.example/session"
                    )
                ]
            ),
            HydratedBodyDTO(
                messageId: "msg-demo-8",
                textPlain: "Hey Alex — saw your team is scaling fast and wanted to bump this to the top of your inbox.",
                htmlSanitized: "<p>Hey Alex — saw your team is scaling fast and wanted to bump this to the top of your inbox.</p>",
                blockedBeaconCount: 2,
                unwrappedLinkCount: 1
            )
        ]
        try? store.saveHydratedBodies(bodies)

        let statsJSON = """
        {
          "total_blocked": 148,
          "by_kind": {
            "open_pixel": 64,
            "click_wrapper": 52,
            "css_beacon": 19,
            "tracking_param": 13
          },
          "top_vendors": [
            {"vendor": "Mailtrack", "count": 41},
            {"vendor": "HubSpot", "count": 33},
            {"vendor": "Klaviyo", "count": 28},
            {"vendor": "SendGrid", "count": 25},
            {"vendor": "Instantly", "count": 21}
          ],
          "top_offending_senders": [
            {"sender_domain": "growthpulse-outbound.example", "count": 29},
            {"sender_domain": "sundaydispatch.example", "count": 18},
            {"sender_domain": "retail-deals.example", "count": 16},
            {"sender_domain": "saas-digest.example", "count": 12}
          ]
        }
        """

        let rulesJSON = """
        [
          {"id": "rule-1", "rule_type": "tracker_vendor", "pattern": "Instantly", "action": "quarantine"},
          {"id": "rule-2", "rule_type": "domain", "pattern": "fast-drop-mail.example", "action": "quarantine"},
          {"id": "rule-3", "rule_type": "tracker_vendor", "pattern": "Mailtrack", "action": "quarantine"}
        ]
        """

        let playbookJSON = """
        {
          "id": "pb-demo",
          "version": 4,
          "markdown": "## Personal Triage Playbook\\n\\n### Priority & People\\n- Direct emails from collaborators, studio contacts, and replies to my Sent threads stay in **People**.\\n- Flight updates, travel gate alerts, and urgent delivery notices are marked **Urgent**.\\n\\n### Automated & Reading\\n- Subscribed editorial digests with `List-Unsubscribe` go to **Newsletters**.\\n- Cloud hosting invoices, receipts, and parcel updates go to **Receipts & Orders**.\\n\\n### Quarantine Signals\\n- Any message failing DKIM + DMARC or showing a Reply-To domain mismatch is quarantined immediately.\\n- Cold sales outreach with open-tracking pixels or fake `Re:` prefixes goes to **Quarantine**.",
          "overrides_since_distill": 6,
          "distilled_by_model": "GLM 5.3"
        }
        """

        if let rules = try? decoder.decode([BlockingRuleDTO].self, from: Data(rulesJSON.utf8)) {
            try? store.saveBlockingRules(rules)
        }
        if let pb = try? decoder.decode(TriagePlaybookDTO.self, from: Data(playbookJSON.utf8)) {
            try? store.savePlaybook(pb)
        }

        let engine = SyncEngine(store: store, credentials: creds, serverURLString: serverURL)
        engine.isDemoMode = true
        engine.markReadBehavior = "manual"
        engine.currentUser = user
        if let stats = try? decoder.decode(PrivacyStatsResponse.self, from: Data(statsJSON.utf8)) {
            engine.privacyStats = stats
        }
        if let rules = try? decoder.decode([BlockingRuleDTO].self, from: Data(rulesJSON.utf8)) {
            engine.blockingRules = rules
        }
        if let pb = try? decoder.decode(TriagePlaybookDTO.self, from: Data(playbookJSON.utf8)) {
            engine.playbook = pb
        }
        engine.reloadFromLocalStore()

        switch requestedScreen {
        case "inbox_list":
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = nil
            engine.selectedMessageIds = []
        case "phishing":
            engine.selectMailboxFilter(categorySlug: "quarantine", priorityOnly: false)
            engine.selectedMessageId = "msg-demo-7"
        case "reader":
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = "msg-demo-4"
        default:
            engine.selectMailboxFilter(categorySlug: nil, priorityOnly: false)
            engine.selectedMessageId = "msg-demo-4"
        }

        return engine
    }

    static func scheduleMacOSSnapshotIfRequested() {
        #if os(macOS)
        guard let postURLString = ProcessInfo.processInfo.environment["CENNAD_DEMO_SNAPSHOT_POST_URL"],
              !postURLString.isEmpty,
              let postURL = URL(string: postURLString) else { return }
        Task { @MainActor in
            try? await Task.sleep(for: .seconds(2.0))
            guard let window = NSApp.windows.first(where: { $0.isVisible && $0.level == .normal }) ?? NSApp.windows.first else {
                NSApp.terminate(nil)
                return
            }
            let lightAppearance = NSAppearance(named: .aqua)
            NSApp.appearance = lightAppearance
            window.appearance = lightAppearance
            window.setFrame(NSRect(x: 80, y: 80, width: 1440, height: 900), display: true)
            window.makeKeyAndOrderFront(nil)
            window.layoutIfNeeded()
            try? await Task.sleep(for: .seconds(1.8))

            guard let rootView = window.contentView?.superview ?? window.contentView else {
                NSApp.terminate(nil)
                return
            }
            let bounds = rootView.bounds
            let targetW = 2880
            let targetH = 1800

            guard let cacheRep = rootView.bitmapImageRepForCachingDisplay(in: bounds) else {
                NSApp.terminate(nil)
                return
            }
            rootView.cacheDisplay(in: bounds, to: cacheRep)

            let sidebarScrollViews = findSidebarScrollViews(in: rootView, rootView: rootView)

            var webSnapshots: [(NSRect, NSImage)] = []
            for webView in findWebViews(in: rootView) {
                let cfg = WKSnapshotConfiguration()
                if let snap = try? await webView.takeSnapshot(configuration: cfg) {
                    let rectInRoot = webView.convert(webView.bounds, to: rootView)
                    webSnapshots.append((rectInRoot, snap))
                }
            }

            let outRep = NSBitmapImageRep(
                bitmapDataPlanes: nil,
                pixelsWide: targetW,
                pixelsHigh: targetH,
                bitsPerSample: 8,
                samplesPerPixel: 4,
                hasAlpha: true,
                isPlanar: false,
                colorSpaceName: .deviceRGB,
                bytesPerRow: 0,
                bitsPerPixel: 0
            )!
            outRep.size = NSSize(width: targetW, height: targetH)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: outRep)
            NSColor.windowBackgroundColor.setFill()
            NSRect(x: 0, y: 0, width: targetW, height: targetH).fill()

            let scaleX = CGFloat(targetW) / max(1, bounds.width)
            let scaleY = CGFloat(targetH) / max(1, bounds.height)
            let windowImg = NSImage(size: bounds.size)
            windowImg.addRepresentation(cacheRep)
            windowImg.draw(in: NSRect(x: 0, y: 0, width: targetW, height: targetH))

            for scrollView in sidebarScrollViews {
                if let docView = scrollView.documentView {
                    let visRect = docView.visibleRect.isEmpty ? docView.bounds : docView.visibleRect
                    guard !visRect.isEmpty else { continue }
                    let docInRoot = docView.convert(visRect, to: rootView)
                    let docDst = NSRect(
                        x: docInRoot.origin.x * scaleX,
                        y: docInRoot.origin.y * scaleY,
                        width: docInRoot.width * scaleX,
                        height: docInRoot.height * scaleY
                    )

                    NSGraphicsContext.saveGraphicsState()
                    NSBezierPath(rect: docDst).addClip()
                    NSColor(calibratedWhite: 0.96, alpha: 1.0).setFill()
                    docDst.fill()

                    var selectedRowRectsInRoot: [NSRect] = []
                    if let tableView = docView as? NSTableView {
                        tableView.selectionHighlightStyle = .none
                        for rowIndex in 0..<tableView.numberOfRows {
                            if let rowView = tableView.rowView(atRow: rowIndex, makeIfNecessary: false),
                               rowView.isSelected {
                                rowView.isEmphasized = false
                                rowView.selectionHighlightStyle = .none
                                rowView.subviews.forEach { sub in
                                    if sub is NSVisualEffectView {
                                        sub.isHidden = true
                                    }
                                }
                                let rInRoot = rowView.convert(rowView.bounds, to: rootView)
                                selectedRowRectsInRoot.append(rInRoot)
                            }
                        }
                        tableView.layoutSubtreeIfNeeded()
                    }
                    hideVisualEffectViews(in: docView)

                    for rInRoot in selectedRowRectsInRoot {
                        let pillRect = NSRect(
                            x: (rInRoot.origin.x + 10) * scaleX,
                            y: (rInRoot.origin.y + 1) * scaleY,
                            width: max(0, rInRoot.width - 20) * scaleX,
                            height: max(0, rInRoot.height - 2) * scaleY
                        )
                        NSColor.black.withAlphaComponent(0.08).setFill()
                        NSBezierPath(roundedRect: pillRect, xRadius: 14, yRadius: 14).fill()
                    }

                    if let docRep = docView.bitmapImageRepForCachingDisplay(in: visRect) {
                        docView.cacheDisplay(in: visRect, to: docRep)
                        let docImg = NSImage(size: visRect.size)
                        docImg.addRepresentation(docRep)
                        docImg.draw(in: docDst, from: .zero, operation: .sourceOver, fraction: 1.0)
                    }
                    NSGraphicsContext.restoreGraphicsState()
                }
            }

            for (rect, snap) in webSnapshots {
                let dst = NSRect(
                    x: rect.origin.x * scaleX,
                    y: rect.origin.y * scaleY,
                    width: rect.width * scaleX,
                    height: rect.height * scaleY
                )
                snap.draw(in: dst, from: .zero, operation: .sourceOver, fraction: 1.0)
            }
            NSGraphicsContext.restoreGraphicsState()

            if let cg = outRep.cgImage {
                let rgbSpace = CGColorSpaceCreateDeviceRGB()
                if let ctx = CGContext(
                    data: nil,
                    width: targetW,
                    height: targetH,
                    bitsPerComponent: 8,
                    bytesPerRow: targetW * 4,
                    space: rgbSpace,
                    bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue
                ) {
                    ctx.draw(cg, in: CGRect(x: 0, y: 0, width: targetW, height: targetH))
                    if let flatCG = ctx.makeImage() {
                        let flatRep = NSBitmapImageRep(cgImage: flatCG)
                        if let png = flatRep.representation(using: .png, properties: [:]) {
                            var req = URLRequest(url: postURL)
                            req.httpMethod = "POST"
                            req.setValue("image/png", forHTTPHeaderField: "Content-Type")
                            _ = try? await URLSession.shared.upload(for: req, from: png)
                        }
                    }
                }
            }
            NSApp.terminate(nil)
        }
        #endif
    }

    #if os(macOS)
    private static func hideVisualEffectViews(in view: NSView) {
        if view is NSVisualEffectView || String(describing: type(of: view)).contains("GlassEffect") {
            view.isHidden = true
            return
        }
        for sub in view.subviews {
            hideVisualEffectViews(in: sub)
        }
    }

    private static func findSidebarScrollViews(in view: NSView, rootView: NSView) -> [NSScrollView] {
        var result: [NSScrollView] = []
        if view is WKWebView {
            return result
        }
        if let sv = view as? NSScrollView {
            let frame = sv.convert(sv.bounds, to: rootView)
            if frame.minX < 80 && frame.width > 140 && frame.width < 360 && frame.height > 300 {
                result.append(sv)
            }
        }
        for sub in view.subviews {
            result.append(contentsOf: findSidebarScrollViews(in: sub, rootView: rootView))
        }
        return result
    }

    private static func findWebViews(in view: NSView) -> [WKWebView] {
        var result: [WKWebView] = []
        if let wv = view as? WKWebView {
            result.append(wv)
        }
        for sub in view.subviews {
            result.append(contentsOf: findWebViews(in: sub))
        }
        return result
    }
    #endif
}
#endif
