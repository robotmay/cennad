import SwiftUI
import CennadCore
#if os(macOS)
import AppKit
#elseif os(iOS)
import UIKit
#endif

struct MessageListView: View {
    @Bindable var engine: SyncEngine
    let onCompose: (ComposeDraft) -> Void
    let onReclassify: (StoredMessage) -> Void

    @State private var markReadTask: Task<Void, Never>?

    private var myAccountAddresses: Set<String> {
        Set(engine.accounts.map { $0.emailAddress.lowercased() })
    }

    var body: some View {
        List(selection: $engine.selectedMessageId) {
            ForEach(engine.messages) { msg in
                MessageRowView(
                    message: msg,
                    previewLines: engine.listPreviewLines,
                    showDomainHint: engine.showSenderDomainHint
                )
                    .tag(msg.id)
                    .contextMenu {
                        messageContextMenu(for: msg)
                    }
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
            markReadTask?.cancel()
            guard let newId else { return }
            let behavior = engine.markReadBehavior
            markReadTask = Task {
                await engine.ensureMessageHydrated(newId)
                guard behavior != "manual", !Task.isCancelled else { return }
                if behavior == "delay_2s" {
                    try? await Task.sleep(for: .seconds(2))
                    guard !Task.isCancelled, engine.selectedMessageId == newId else { return }
                }
                if let msg = try? engine.store.getMessage(id: newId), msg.isUnread {
                    await engine.setRead(newId, read: true)
                }
            }
        }
        .navigationTitle(currentTitle)
    }

    @ViewBuilder
    private func messageContextMenu(for msg: StoredMessage) -> some View {
        Button {
            Task {
                await engine.ensureMessageHydrated(msg.id)
                let hydrated = (try? engine.store.getMessage(id: msg.id)) ?? msg
                onCompose(.reply(to: hydrated, includeQuote: engine.quoteOriginalOnReply))
            }
        } label: {
            Label("Reply", systemImage: "arrowshape.turn.up.left")
        }

        Button {
            Task {
                await engine.ensureMessageHydrated(msg.id)
                let hydrated = (try? engine.store.getMessage(id: msg.id)) ?? msg
                onCompose(.replyAll(to: hydrated, myAddresses: myAccountAddresses, includeQuote: engine.quoteOriginalOnReply))
            }
        } label: {
            Label("Reply All", systemImage: "arrowshape.turn.up.left.2")
        }

        Button {
            Task {
                await engine.ensureMessageHydrated(msg.id)
                let hydrated = (try? engine.store.getMessage(id: msg.id)) ?? msg
                onCompose(.forward(of: hydrated))
            }
        } label: {
            Label("Forward", systemImage: "arrowshape.turn.up.right")
        }

        Divider()

        Button {
            Task { await engine.setRead(msg.id, read: msg.isUnread) }
        } label: {
            Label(
                msg.isUnread ? "Mark as Read" : "Mark as Unread",
                systemImage: msg.isUnread ? "envelope.open" : "envelope.badge"
            )
        }

        Button {
            Task { await engine.toggleFlagged(msg.id) }
        } label: {
            Label(
                msg.isFlagged ? "Remove Flag" : "Flag",
                systemImage: msg.isFlagged ? "flag.slash" : "flag"
            )
        }

        Divider()

        Button {
            onReclassify(msg)
        } label: {
            Label("Reclassify Message…", systemImage: "arrow.triangle.branch")
        }

        Menu {
            ForEach(engine.categories) { cat in
                Button {
                    Task {
                        let verdict = cat.moveToJunk ? "junk" : "keep"
                        await engine.markVerdict(
                            messageId: msg.id,
                            verdict: verdict,
                            categorySlug: cat.slug
                        )
                    }
                } label: {
                    if cat.slug == msg.categorySlug {
                        Label("\(cat.name) (Current)", systemImage: "checkmark")
                    } else {
                        Label(cat.name, systemImage: cat.icon)
                    }
                }
            }
        } label: {
            Label("Move to Category", systemImage: "folder")
        }

        Divider()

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
                Label("Mark as Junk", systemImage: "shield.slash")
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
                Label("Move to Inbox (Not Junk)", systemImage: "checkmark.shield")
            }
        }

        if !msg.fromDomain.isEmpty {
            Button(role: .destructive) {
                Task {
                    try? await engine.addBlockingRule(ruleType: "domain", pattern: msg.fromDomain)
                    await engine.markVerdict(messageId: msg.id, verdict: "junk", categorySlug: "quarantine")
                }
            } label: {
                Label("Block @\(msg.fromDomain)", systemImage: "hand.raised")
            }
        }

        Divider()

        Button {
            copyToClipboard(msg.fromAddress)
        } label: {
            Label("Copy Sender Address", systemImage: "doc.on.doc")
        }
    }

    private func copyToClipboard(_ value: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        #elseif os(iOS)
        UIPasteboard.general.string = value
        #endif
    }

    private var currentTitle: String {
        if engine.showPriorityOnly { return "Urgent & Priority" }
        guard let slug = engine.selectedCategorySlug else { return "All Non-Junk" }
        return engine.categories.first(where: { $0.slug == slug })?.name ?? slug.capitalized
    }
}

// MARK: - Reclassify Message Sheet

struct ReclassifyMessageSheet: View {
    @Bindable var engine: SyncEngine
    let message: StoredMessage

    @Environment(\.dismiss) private var dismiss

    @State private var selectedCategorySlug: String = ""
    @State private var selectedPriority: String = "normal"
    @State private var explanationNote: String = ""
    @State private var isSubmitting: Bool = false

    private var currentCategory: CategoryRecord? {
        engine.categories.first(where: { $0.slug == message.categorySlug })
    }

    private var currentCategoryName: String {
        currentCategory?.name ?? message.categorySlug.capitalized
    }

    private var currentCategoryColor: Color {
        CategoryPalette.swiftUIColor(for: currentCategory?.color ?? "blue")
    }

    private var selectedCategory: CategoryRecord? {
        engine.categories.first(where: { $0.slug == selectedCategorySlug })
    }

    private var senderSummary: String {
        if let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines),
           !name.isEmpty,
           name.lowercased() != message.fromAddress.lowercased() {
            return "\(name) · \(message.fromAddress)"
        }
        return message.fromAddress
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            Text("Reclassify Message")
                .font(.system(size: 19, weight: .semibold))

            // Clean, structured summary card (Message + Current Sorting)
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    Text(message.cleanSubject)
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                    Text(senderSummary)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Divider()

                HStack(spacing: 8) {
                    Text("Currently sorted as")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)

                    Spacer()

                    HStack(spacing: 5) {
                        Image(systemName: currentCategory?.icon ?? "folder")
                            .font(.system(size: 11, weight: .semibold))
                        Text(currentCategoryName)
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .foregroundStyle(currentCategoryColor)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(currentCategoryColor.opacity(0.14), in: Capsule())

                    Text("\(message.priority.capitalized) Priority")
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(message.priority == "urgent" ? .orange : .secondary)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(
                            (message.priority == "urgent" ? Color.orange : Color.secondary).opacity(0.12),
                            in: Capsule()
                        )
                }

                if let reason = cleanedCurrentReason {
                    Text(reason)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.28), in: RoundedRectangle(cornerRadius: 10))
            .overlay {
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(Color.secondary.opacity(0.18), lineWidth: 1)
            }

            // Category Selection
            VStack(alignment: .leading, spacing: 8) {
                Text("Move to Category")
                    .font(.system(size: 14, weight: .semibold))

                LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
                    ForEach(engine.categories) { cat in
                        let isSelected = (selectedCategorySlug == cat.slug)
                        let accent = CategoryPalette.swiftUIColor(for: cat.color)

                        Button {
                            selectedCategorySlug = cat.slug
                            if cat.moveToJunk {
                                selectedPriority = "low"
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: cat.icon)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(accent)
                                    .frame(width: 22)
                                Text(cat.name)
                                    .font(.system(size: 13.5, weight: isSelected ? .semibold : .regular))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Spacer()
                                if isSelected {
                                    Image(systemName: "checkmark.circle.fill")
                                        .font(.system(size: 14))
                                        .foregroundStyle(accent)
                                }
                            }
                            .padding(.horizontal, 11)
                            .padding(.vertical, 9)
                            .background(
                                isSelected ? accent.opacity(0.15) : Color.secondary.opacity(0.08),
                                in: RoundedRectangle(cornerRadius: 8)
                            )
                            .overlay {
                                if isSelected {
                                    RoundedRectangle(cornerRadius: 8)
                                        .strokeBorder(accent, lineWidth: 1.5)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            // Priority Override
            HStack(spacing: 12) {
                Text("Priority")
                    .font(.system(size: 14, weight: .semibold))
                Spacer()
                Picker("Priority", selection: $selectedPriority) {
                    Text("Urgent").tag("urgent")
                    Text("Normal").tag("normal")
                    Text("Low").tag("low")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(width: 220)
                .disabled(selectedCategory?.moveToJunk == true)
            }

            // Optional Sorting Note
            VStack(alignment: .leading, spacing: 6) {
                Text("Sorting Note (Optional)")
                    .font(.system(size: 14, weight: .semibold))
                Text("Cennad saves this email's subject and content snippet alongside your choice so only similar messages from this sender are matched — not every email they send.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                ZStack(alignment: .topLeading) {
                    if explanationNote.isEmpty {
                        Text("e.g. Monthly statement notifications aren't urgent, though payout failures from this sender still are.")
                            .font(.system(size: 13.5))
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 9)
                            .allowsHitTesting(false)
                    }

                    TextEditor(text: $explanationNote)
                        .font(.system(size: 13.5))
                        .scrollContentBackground(.hidden)
                        .padding(5)
                }
                .frame(minHeight: 82, maxHeight: 110)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
                }
            }

            Divider()

            HStack {
                Button("Cancel") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                Button("Save Changes") {
                    Task { await submitCorrection() }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isSubmitting || selectedCategorySlug.isEmpty)
            }
        }
        .padding(24)
        .frame(minWidth: 500, idealWidth: 540)
        .onAppear {
            selectedCategorySlug = message.categorySlug
            selectedPriority = message.priority
        }
    }

    private var cleanedCurrentReason: String? {
        guard let raw = message.aiReasoning?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    private func submitCorrection() async {
        isSubmitting = true
        defer { isSubmitting = false }

        let targetCat = selectedCategory
        let verdict = (targetCat?.moveToJunk == true || selectedCategorySlug == "quarantine") ? "junk" : "keep"
        let trimmedNote = explanationNote.trimmingCharacters(in: .whitespacesAndNewlines)
        let excerpt = String(message.readablePlainTextBody.prefix(320))

        await engine.markVerdict(
            messageId: message.id,
            verdict: verdict,
            categorySlug: selectedCategorySlug,
            userNote: trimmedNote.isEmpty ? nil : trimmedNote,
            bodyExcerpt: excerpt,
            priority: selectedPriority,
            recordInGuide: true
        )
        dismiss()
    }
}

// MARK: - Message List Row

private struct MessageRowView: View {
    let message: StoredMessage
    var previewLines: Int = 2
    var showDomainHint: Bool = true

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

                if message.isFlagged {
                    Image(systemName: "flag.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(.orange)
                }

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

            // Line 3: Blurb / Body excerpt
            if previewLines > 0 && !displayBlurb.isEmpty {
                Text(displayBlurb)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(previewLines)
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
        guard showDomainHint,
              let name = message.fromName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !name.isEmpty,
              !message.fromDomain.isEmpty,
              !name.lowercased().contains(message.fromDomain.lowercased()) else {
            return nil
        }
        return "@\(message.fromDomain)"
    }

    private var displaySubject: String {
        message.cleanSubject
    }

    private var displayBlurb: String {
        message.cleanListPreview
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
