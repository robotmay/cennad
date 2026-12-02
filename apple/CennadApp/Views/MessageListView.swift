import SwiftUI
import CennadCore

struct MessageListView: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        List(selection: $engine.selectedMessageId) {
            ForEach(engine.messages) { msg in
                MessageRowView(message: msg)
                    .tag(msg.id)
                    .swipeActions(edge: .trailing, allowsFullSwipe: true) {
                        if msg.categorySlug != "quarantine" {
                            Button(role: .destructive) {
                                Task {
                                    await engine.markVerdict(
                                        messageId: msg.id,
                                        verdict: "junk",
                                        categorySlug: "quarantine"
                                    )
                                }
                            } label: {
                                Label("Junk", systemImage: "shield.slash")
                            }
                        } else {
                            Button {
                                Task {
                                    await engine.markVerdict(
                                        messageId: msg.id,
                                        verdict: "keep",
                                        categorySlug: "personal"
                                    )
                                }
                            } label: {
                                Label("Not Junk", systemImage: "checkmark.shield")
                            }
                            .tint(.green)
                        }
                    }
                    .swipeActions(edge: .leading) {
                        Button {
                            Task { await engine.setRead(msg.id, read: msg.isUnread) }
                        } label: {
                            Label(
                                msg.isUnread ? "Read" : "Unread",
                                systemImage: msg.isUnread ? "envelope.open" : "envelope.badge"
                            )
                        }
                        .tint(.blue)
                    }
            }
        }
        .searchable(text: $engine.searchQuery, prompt: "Search subject, sender, or body")
        .onChange(of: engine.searchQuery) { _, _ in
            engine.reloadFromLocalStore()
        }
        .onChange(of: engine.selectedMessageId) { _, newId in
            guard let newId else { return }
            Task {
                await engine.ensureMessageHydrated(newId)
                if let msg = try? engine.store.getMessage(id: newId), msg.isUnread {
                    await engine.setRead(newId, read: true)
                }
            }
        }
        .navigationTitle(currentTitle)
    }

    private var currentTitle: String {
        if engine.showPriorityOnly { return "Urgent & Priority" }
        guard let slug = engine.selectedCategorySlug else { return "All Non-Junk" }
        return engine.categories.first(where: { $0.slug == slug })?.name ?? slug.capitalized
    }
}

private struct MessageRowView: View {
    let message: StoredMessage

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.timeStyle = .short
        f.dateStyle = .none
        return f
    }()

    private static let sameYearDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.setLocalizedDateFormatFromTemplate("d MMM")
        return f
    }()

    private static let fullDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .none
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            // Line 1: Sender (single line) + status badges & timestamp
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                if message.isUnread {
                    Circle()
                        .fill(.blue)
                        .frame(width: 8, height: 8)
                }

                Text(senderPrimaryLabel)
                    .font(.system(size: 14, weight: message.isUnread ? .semibold : .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                if let domainHint = senderDomainSubtitle {
                    Text(domainHint)
                        .font(.system(size: 12))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }

                Spacer(minLength: 6)

                if message.priority == "urgent" {
                    Image(systemName: "bolt.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(.orange)
                }

                if message.hasAttachments {
                    Image(systemName: "paperclip")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }

                ProvenanceTrustDot(trustLevel: message.provenance.trustLevel)

                Text(formattedTimestamp)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }

            // Line 2: Subject (prominent)
            Text(displaySubject)
                .font(.system(size: 13.5, weight: message.isUnread ? .semibold : .regular))
                .foregroundStyle(.primary)
                .lineLimit(1)

            // Line 3: Blurb / Body excerpt (2 lines)
            if !displayBlurb.isEmpty {
                Text(displayBlurb)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 6)
        .padding(.horizontal, 2)
    }

    private var senderPrimaryLabel: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            return name
        }
        return message.fromAddress
    }

    private var senderDomainSubtitle: String? {
        guard let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty,
              !message.fromDomain.isEmpty,
              !name.lowercased().contains(message.fromDomain.lowercased()) else {
            return nil
        }
        return "@\(message.fromDomain)"
    }

    private var displaySubject: String {
        let trimmed = message.subject.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "(No Subject)" : trimmed
    }

    private var displayBlurb: String {
        let p = message.preview.trimmingCharacters(in: .whitespacesAndNewlines)
        if !p.isEmpty { return p }
        guard let plain = message.textPlain else { return "" }
        return plain
            .replacingOccurrences(of: #"\s+"#, with: " ", options: .regularExpression)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var formattedTimestamp: String {
        let cal = Calendar.current
        if cal.isDateInToday(message.receivedAt) {
            return Self.timeFormatter.string(from: message.receivedAt)
        }
        if cal.isDate(message.receivedAt, equalTo: Date(), toGranularity: .year) {
            return Self.sameYearDateFormatter.string(from: message.receivedAt)
        }
        return Self.fullDateFormatter.string(from: message.receivedAt)
    }
}

struct ProvenanceTrustDot: View {
    let trustLevel: String

    var body: some View {
        let (icon, color): (String, Color) = {
            switch trustLevel {
            case "verified": return ("checkmark.seal.fill", .green)
            case "suspicious": return ("exclamationmark.triangle.fill", .red)
            default: return ("exclamationmark.circle", .orange)
            }
        }()

        Image(systemName: icon)
            .font(.system(size: 11))
            .foregroundStyle(color)
    }
}
