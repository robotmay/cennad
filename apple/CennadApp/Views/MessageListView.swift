import SwiftUI
import CennadCore

struct MessageListView: View {
    @Bindable var engine: SyncEngine
    @Binding var showingCompose: Bool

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
        guard let slug = engine.selectedCategorySlug else { return "Inbox" }
        return engine.categories.first(where: { $0.slug == slug })?.name ?? slug.capitalized
    }
}

private struct MessageRowView: View {
    let message: StoredMessage

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                if message.isUnread {
                    Circle()
                        .fill(.blue)
                        .frame(width: 8, height: 8)
                }
                Text(message.fromName ?? message.fromAddress)
                    .font(.subheadline.weight(message.isUnread ? .semibold : .regular))
                    .lineLimit(1)

                Spacer()

                if message.priority == "urgent" {
                    Image(systemName: "bolt.fill")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                if message.trackerCount > 0 {
                    Label("\(message.trackerCount)", systemImage: "shield.lefthalf.filled")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                ProvenanceTrustDot(trustLevel: message.provenance.trustLevel)
            }

            // Always show the real underlying sender address — never hide behind display name
            Text(message.fromAddress)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)

            Text(message.subject)
                .font(.subheadline.weight(message.isUnread ? .medium : .regular))
                .lineLimit(1)

            if !message.preview.isEmpty {
                Text(message.preview)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
        }
        .padding(.vertical, 3)
    }
}

struct ProvenanceTrustDot: View {
    let trustLevel: String

    var body: some View {
        let (icon, color): (String, Color) = {
            switch trustLevel {
            case "verified": return ("checkmark.seal.fill", .green)
            case "suspicious": return ("exclamationmark.triangle.fill", .red)
            default: return ("questionmark.Diamond", .orange)
            }
        }()

        Image(systemName: icon == "questionmark.Diamond" ? "exclamationmark.circle" : icon)
            .font(.caption)
            .foregroundStyle(color)
    }
}
