import SwiftUI
import CennadCore

struct MessageReaderView: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    let onReply: (StoredMessage) -> Void

    @State private var preferPlainText: Bool = false
    @State private var showProvenanceDetails: Bool = false
    @State private var unsubscribeStatus: String?

    private var resolvedImages: [String: String] {
        engine.loadedRemoteImages[message.id] ?? [:]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ProvenanceHeaderBanner(
                engine: engine,
                message: message,
                showDetails: $showProvenanceDetails,
                unsubscribeStatus: $unsubscribeStatus
            )

            Divider()

            // Remote content image gate
            if message.remoteImageCount > 0 && resolvedImages.isEmpty && !preferPlainText {
                HStack(spacing: 10) {
                    Image(systemName: "eye.slash")
                        .foregroundStyle(.secondary)
                    Text("\(message.remoteImageCount) remote image(s) blocked to hide your IP.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Load via Blind Proxy") {
                        Task { await engine.loadRemoteImages(for: message.id) }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(.quaternary.opacity(0.35))
                Divider()
            }

            // Body reader (Sanitized WKWebView vs Plain Text)
            Group {
                if !message.isHydrated {
                    ProgressView("Fetching message over IMAP…")
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if preferPlainText || (message.htmlSanitized ?? "").isEmpty {
                    ScrollView {
                        Text(message.textPlain ?? message.preview)
                            .font(.system(.body, design: .default))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                    }
                } else if let html = message.htmlSanitized {
                    HardenedWebView(
                        sanitizedHTML: html,
                        resolvedProxyImages: resolvedImages
                    )
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            if !message.attachments.isEmpty {
                Divider()
                AttachmentStripView(engine: engine, messageId: message.id, attachments: message.attachments)
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    onReply(message)
                } label: {
                    Label("Reply", systemImage: "arrowshape.turn.up.left")
                }
                .keyboardShortcut("r", modifiers: [.command])

                Button {
                    preferPlainText.toggle()
                } label: {
                    Label(
                        preferPlainText ? "Show HTML" : "Plain Text",
                        systemImage: preferPlainText ? "richtext.page" : "doc.plaintext"
                    )
                }

                Menu {
                    ForEach(engine.categories) { cat in
                        Button {
                            Task {
                                let verdict = cat.moveToJunk ? "junk" : "keep"
                                await engine.markVerdict(
                                    messageId: message.id,
                                    verdict: verdict,
                                    categorySlug: cat.slug
                                )
                            }
                        } label: {
                            Label(cat.name, systemImage: cat.icon)
                        }
                    }
                } label: {
                    Label("Move / Train AI", systemImage: "tray.and.arrow.down")
                }

                Button(role: .destructive) {
                    Task {
                        await engine.markVerdict(
                            messageId: message.id,
                            verdict: "junk",
                            categorySlug: "quarantine"
                        )
                    }
                } label: {
                    Label("Junk", systemImage: "shield.slash")
                }
            }
        }
    }
}

private struct ProvenanceHeaderBanner: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage
    @Binding var showDetails: Bool
    @Binding var unsubscribeStatus: String?

    private var prov: MessageProvenance { message.provenance }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(message.subject)
                .font(.title3.weight(.semibold))
                .textSelection(.enabled)

            // True Origin Row: Display name + raw address + verified DKIM domain + ESP
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if let name = message.fromName, !name.isEmpty {
                    Text(name)
                        .font(.subheadline.weight(.semibold))
                }
                Text("<\(message.fromAddress)>")
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)

                Spacer()

                Button {
                    showDetails.toggle()
                } label: {
                    HStack(spacing: 4) {
                        ProvenanceTrustDot(trustLevel: prov.trustLevel)
                        Text(trustLabel)
                            .font(.caption.weight(.medium))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(trustColor.opacity(0.15), in: Capsule())
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 12) {
                if let dkimDomains = prov.auth?.dkimDomains, !dkimDomains.isEmpty {
                    Text("DKIM: \(dkimDomains.joined(separator: ", "))")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                if let esp = prov.sendingEsp {
                    Text("Via \(esp)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if message.trackerCount > 0 {
                    Label("\(message.trackerCount) tracker(s) stripped", systemImage: "shield.lefthalf.filled")
                        .font(.caption)
                        .foregroundStyle(.teal)
                }

                Spacer()

                if let unsub = message.unsubscribeInfo, unsub.oneClick == true {
                    if let status = unsubscribeStatus {
                        Text(status)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Button("1-Click Unsubscribe") {
                            Task {
                                do {
                                    try await engine.triggerOneClickUnsubscribe(messageId: message.id)
                                    unsubscribeStatus = "Unsubscribed"
                                } catch {
                                    unsubscribeStatus = "Unsubscribe failed"
                                }
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            }

            // Prominent Spoofing / Reply-To / Disguised-Link Warnings
            if !prov.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(prov.warnings, id: \.self) { warning in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(prov.trustLevel == "suspicious" ? .red : .orange)
                            Text(warning)
                                .font(.caption.weight(.medium))
                        }
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    (prov.trustLevel == "suspicious" ? Color.red : Color.orange).opacity(0.14),
                    in: RoundedRectangle(cornerRadius: 6)
                )
            }

            if showDetails {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Return-Path: \(prov.returnPath ?? "none")")
                    Text("SPF: \(prov.auth?.spf ?? "none") · DKIM: \(prov.auth?.dkim ?? "none") · DMARC: \(prov.auth?.dmarc ?? "none")")
                    if let relays = prov.relays, !relays.isEmpty {
                        Text("Relays: \(relays.joined(separator: " → "))")
                    }
                    if let aiModel = message.aiModel {
                        Text("AI Verdict (\(aiModel)): \(message.categorySlug) · \(message.aiReasoning ?? "")")
                    }
                    HStack(spacing: 8) {
                        Button("Quarantine Domain (\(message.fromDomain))") {
                            Task {
                                try? await engine.addBlockingRule(
                                    ruleType: "domain",
                                    pattern: message.fromDomain
                                )
                            }
                        }
                        .controlSize(.mini)

                        if let esp = prov.sendingEsp {
                            Button("Block Tracker Vendor (\(esp))") {
                                Task {
                                    try? await engine.addBlockingRule(
                                        ruleType: "tracker_vendor",
                                        pattern: esp
                                    )
                                }
                            }
                            .controlSize(.mini)
                        }
                    }
                    .padding(.top, 4)
                }
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .padding(8)
                .background(.quaternary.opacity(0.3), in: RoundedRectangle(cornerRadius: 6))
            }
        }
        .padding(16)
    }

    private var trustLabel: String {
        switch prov.trustLevel {
        case "verified": return "Verified Origin"
        case "suspicious": return "Suspicious Origin"
        default: return "Unaligned / Caution"
        }
    }

    private var trustColor: Color {
        switch prov.trustLevel {
        case "verified": return .green
        case "suspicious": return .red
        default: return .orange
        }
    }
}

private struct AttachmentStripView: View {
    @Bindable var engine: SyncEngine
    let messageId: String
    let attachments: [AttachmentItem]
    @State private var savedNotice: String?

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                ForEach(attachments) { att in
                    Button {
                        Task {
                            if let data = try? await engine.downloadAttachment(messageId: messageId, partId: att.partId) {
                                let tmpURL = FileManager.default.temporaryDirectory.appendingPathComponent(att.filename)
                                try? data.write(to: tmpURL)
                                savedNotice = "Saved \(att.filename)"
                                #if os(macOS)
                                NSWorkspace.shared.activateFileViewerSelecting([tmpURL])
                                #endif
                            }
                        }
                    } label: {
                        Label("\(att.filename) (\(ByteCountFormatter.string(fromByteCount: Int64(att.sizeBytes), countStyle: .file)))", systemImage: "paperclip")
                            .font(.caption)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                if let notice = savedNotice {
                    Text(notice)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
    }
}
