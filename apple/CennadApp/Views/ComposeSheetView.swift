import SwiftUI
import UniformTypeIdentifiers
import CennadCore

private enum ComposeFocusField: Hashable {
    case to
    case cc
    case bcc
    case subject
    case body
}

private struct AttachedFileItem: Identifiable, Sendable {
    let id = UUID()
    let filename: String
    let sizeBytes: Int
    let payload: CennadAPIClient.OutboundAttachmentPayload
}

/// Apple Mail-style borderless message composer.
/// Opens as a standalone, resizable window on macOS (`WindowGroup(id: "compose")`)
/// and as a native sheet on iOS.
public struct ComposeMessageView: View {
    @Bindable var engine: SyncEngine
    let initialDraft: ComposeDraft

    @Environment(\.dismiss) private var dismiss
    @FocusState private var focusedField: ComposeFocusField?

    @State private var selectedAccountId: String = ""
    @State private var toTokens: [String] = []
    @State private var toInput: String = ""
    @State private var ccTokens: [String] = []
    @State private var ccInput: String = ""
    @State private var bccTokens: [String] = []
    @State private var bccInput: String = ""
    @State private var showCcBcc: Bool = false
    @State private var subject: String = ""
    @State private var bodyText: String = ""
    @State private var attachedFiles: [AttachedFileItem] = []

    @State private var showFileImporter: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var isSending: Bool = false
    @State private var didDiscardOrSend: Bool = false
    @State private var draftSaveTask: Task<Void, Never>?
    @State private var errorMessage: String?

    public init(engine: SyncEngine, draft: ComposeDraft) {
        self.engine = engine
        self.initialDraft = draft
    }

    private var windowTitle: String {
        let trimmed = subject.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "New Message" : trimmed
    }

    private var allEffectiveRecipients: [String] {
        toTokens
            + ComposeDraft.parseRecipientTokens(toInput)
            + ccTokens
            + ComposeDraft.parseRecipientTokens(ccInput)
            + bccTokens
            + ComposeDraft.parseRecipientTokens(bccInput)
    }

    private var canSend: Bool {
        !isSending && !selectedAccountId.isEmpty && !allEffectiveRecipients.isEmpty
    }

    private var canvasBackground: Color {
        #if os(macOS)
        Color(nsColor: .textBackgroundColor)
        #else
        Color(uiColor: .systemBackground)
        #endif
    }

    public var body: some View {
        VStack(spacing: 0) {
            // Header stack (Apple Mail hairline rows)
            VStack(spacing: 0) {
                RecipientHeaderRow(
                    label: "To:",
                    tokens: $toTokens,
                    inputText: $toInput,
                    focusedField: $focusedField,
                    field: .to,
                    nextField: showCcBcc ? .cc : .subject,
                    suggestionsProvider: { q in engine.suggestContacts(for: q) },
                    trailingAccessory: {
                        if !showCcBcc {
                            Button("Cc / Bcc") {
                                withAnimation(.easeInOut(duration: 0.15)) {
                                    showCcBcc = true
                                }
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                        }
                    }
                )

                HeaderHairline()

                if showCcBcc {
                    RecipientHeaderRow(
                        label: "Cc:",
                        tokens: $ccTokens,
                        inputText: $ccInput,
                        focusedField: $focusedField,
                        field: .cc,
                        nextField: .bcc,
                        suggestionsProvider: { q in engine.suggestContacts(for: q) },
                        trailingAccessory: { EmptyView() }
                    )

                    HeaderHairline()

                    RecipientHeaderRow(
                        label: "Bcc:",
                        tokens: $bccTokens,
                        inputText: $bccInput,
                        focusedField: $focusedField,
                        field: .bcc,
                        nextField: .subject,
                        suggestionsProvider: { q in engine.suggestContacts(for: q) },
                        trailingAccessory: { EmptyView() }
                    )

                    HeaderHairline()
                }

                // Subject row
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    HeaderFieldLabel("Subject:")
                    TextField("", text: $subject)
                        .textFieldStyle(.plain)
                        .font(.system(size: 13.5))
                        .focused($focusedField, equals: .subject)
                        .onSubmit {
                            focusedField = .body
                        }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 9)

                HeaderHairline()

                // From row
                HStack(alignment: .center, spacing: 8) {
                    HeaderFieldLabel("From:")
                    if engine.accounts.isEmpty {
                        Text("No IMAP/SMTP account connected")
                            .font(.system(size: 13))
                            .foregroundStyle(.red)
                    } else {
                        Picker("From", selection: $selectedAccountId) {
                            ForEach(engine.accounts) { acc in
                                Text("\(acc.label) — \(acc.emailAddress)").tag(acc.id)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .buttonStyle(.borderless)
                        .fixedSize()
                    }
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 7)

                HeaderHairline()
            }

            // Inline error banner (only if send failed)
            if let errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text(errorMessage)
                        .font(.system(size: 12.5))
                        .foregroundStyle(.red)
                    Spacer()
                    Button {
                        self.errorMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                            .font(.caption)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.red.opacity(0.10))
                Divider()
            }

            // Inline attachment strip (only shown when files are attached)
            if !attachedFiles.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(attachedFiles) { file in
                            HStack(spacing: 6) {
                                Image(systemName: "doc.fill")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                                Text(file.filename)
                                    .font(.system(size: 12.5, weight: .medium))
                                    .lineLimit(1)
                                Text(ByteCountFormatter.string(fromByteCount: Int64(file.sizeBytes), countStyle: .file))
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                Button {
                                    attachedFiles.removeAll { $0.id == file.id }
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .font(.system(size: 12))
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)
                            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                }
                Divider()
            }

            // Full-bleed Apple Mail message body canvas
            TextEditor(text: $bodyText)
                .font(.system(size: 14))
                .scrollContentBackground(.hidden)
                .focused($focusedField, equals: .body)
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(canvasBackground)
        .overlay {
            if isDropTargeted {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [6]))
                    .padding(6)
                    .allowsHitTesting(false)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            attachURLs(urls)
            return true
        } isTargeted: { targeted in
            isDropTargeted = targeted
        }
        .navigationTitle(windowTitle)
        .toolbar {
            #if os(iOS)
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }
            #endif

            ToolbarItem(placement: .navigation) {
                Button {
                    Task { await sendNow() }
                } label: {
                    Label("Send", systemImage: "paperplane")
                }
                .help("Send Message (⌘⇧D)")
                .keyboardShortcut("d", modifiers: [.command, .shift])
                .disabled(!canSend)
            }

            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showCcBcc.toggle()
                    }
                } label: {
                    Label("Cc / Bcc", systemImage: "list.bullet.indent")
                }
                .help("Show or Hide Cc & Bcc Fields")

                Button {
                    showFileImporter = true
                } label: {
                    Label("Attach", systemImage: "paperclip")
                }
                .help("Attach Files (⌘⇧A)")
                .keyboardShortcut("a", modifiers: [.command, .shift])

                Button(role: .destructive) {
                    discardDraft()
                } label: {
                    Label("Discard Draft", systemImage: "trash")
                }
                .help("Discard Draft")
            }
        }
        .fileImporter(
            isPresented: $showFileImporter,
            allowedContentTypes: [.item],
            allowsMultipleSelection: true
        ) { result in
            if case .success(let urls) = result {
                attachURLs(urls)
            }
        }
        .onAppear(perform: hydrateFromDraft)
        .onChange(of: subject) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: bodyText) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: toTokens) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: ccTokens) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: bccTokens) { _, _ in scheduleAutoSaveDraft() }
        .onDisappear {
            draftSaveTask?.cancel()
            flushAutoSaveDraft()
        }
    }

    private func hydrateFromDraft() {
        selectedAccountId = initialDraft.accountId ?? engine.accounts.first?.id ?? ""
        toTokens = initialDraft.toRecipients
        ccTokens = initialDraft.ccRecipients
        bccTokens = initialDraft.bccRecipients
        showCcBcc = !initialDraft.ccRecipients.isEmpty || !initialDraft.bccRecipients.isEmpty
        subject = initialDraft.subject

        let sig = engine.defaultSignature.trimmingCharacters(in: .whitespacesAndNewlines)
        if sig.isEmpty || initialDraft.bodyText.contains("-- \n\(sig)") {
            bodyText = initialDraft.bodyText
        } else if initialDraft.bodyText.isEmpty {
            bodyText = "\n\n-- \n\(sig)"
        } else {
            bodyText = "\n\n-- \n\(sig)\(initialDraft.bodyText)"
        }

        DispatchQueue.main.async {
            focusedField = initialDraft.isReply ? .body : .to
        }
    }

    private func buildCurrentDraft() -> ComposeDraft {
        ComposeDraft(
            id: initialDraft.id,
            accountId: selectedAccountId.isEmpty ? nil : selectedAccountId,
            toRecipients: toTokens + ComposeDraft.parseRecipientTokens(toInput),
            ccRecipients: ccTokens + ComposeDraft.parseRecipientTokens(ccInput),
            bccRecipients: bccTokens + ComposeDraft.parseRecipientTokens(bccInput),
            subject: subject,
            bodyText: bodyText,
            inReplyTo: initialDraft.inReplyTo,
            references: initialDraft.references,
            isReply: initialDraft.isReply
        )
    }

    private func scheduleAutoSaveDraft() {
        guard !didDiscardOrSend else { return }
        draftSaveTask?.cancel()
        draftSaveTask = Task {
            try? await Task.sleep(for: .milliseconds(550))
            guard !Task.isCancelled else { return }
            flushAutoSaveDraft()
        }
    }

    private func flushAutoSaveDraft() {
        guard !didDiscardOrSend else { return }
        let snapshot = buildCurrentDraft()
        if snapshot.isMeaningfullyNonEmpty {
            engine.saveDraft(snapshot)
        }
    }

    private func discardDraft() {
        didDiscardOrSend = true
        draftSaveTask?.cancel()
        engine.deleteDraft(id: initialDraft.id)
        dismiss()
    }

    private func attachURLs(_ urls: [URL]) {
        for url in urls {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if let data = try? Data(contentsOf: url) {
                let name = url.lastPathComponent
                let payload = CennadAPIClient.OutboundAttachmentPayload(
                    filename: name,
                    contentType: "application/octet-stream",
                    data: data
                )
                attachedFiles.append(AttachedFileItem(filename: name, sizeBytes: data.count, payload: payload))
            }
        }
    }

    private func commitPendingInputs() {
        let pendingTo = ComposeDraft.parseRecipientTokens(toInput)
        if !pendingTo.isEmpty {
            toTokens.append(contentsOf: pendingTo)
            toInput = ""
        }
        let pendingCc = ComposeDraft.parseRecipientTokens(ccInput)
        if !pendingCc.isEmpty {
            ccTokens.append(contentsOf: pendingCc)
            ccInput = ""
        }
        let pendingBcc = ComposeDraft.parseRecipientTokens(bccInput)
        if !pendingBcc.isEmpty {
            bccTokens.append(contentsOf: pendingBcc)
            bccInput = ""
        }
    }

    private func sendNow() async {
        commitPendingInputs()
        guard !toTokens.isEmpty || !ccTokens.isEmpty || !bccTokens.isEmpty else { return }

        isSending = true
        errorMessage = nil
        defer { isSending = false }

        let payload = CennadAPIClient.SendEmailPayload(
            accountId: selectedAccountId,
            to: toTokens,
            cc: ccTokens,
            bcc: bccTokens,
            subject: subject,
            textBody: bodyText,
            inReplyTo: initialDraft.inReplyTo,
            references: initialDraft.references,
            attachments: attachedFiles.map(\.payload)
        )

        do {
            try await engine.sendOutboundEmail(payload)
            didDiscardOrSend = true
            draftSaveTask?.cancel()
            engine.deleteDraft(id: initialDraft.id)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Apple Mail Header Row Subviews

private struct HeaderFieldLabel: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text)
            .font(.system(size: 13.5))
            .foregroundStyle(.secondary)
            .frame(width: 56, alignment: .trailing)
    }
}

private struct HeaderHairline: View {
    var body: some View {
        Divider()
            .padding(.leading, 16)
    }
}

private struct RecipientHeaderRow<Trailing: View>: View {
    let label: String
    @Binding var tokens: [String]
    @Binding var inputText: String
    var focusedField: FocusState<ComposeFocusField?>.Binding
    let field: ComposeFocusField
    let nextField: ComposeFocusField
    let suggestionsProvider: (String) -> [ContactSuggestion]
    @ViewBuilder let trailingAccessory: () -> Trailing

    private var matchingSuggestions: [ContactSuggestion] {
        let trimmed = inputText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let existing = Set(tokens.map { $0.lowercased() })
        return suggestionsProvider(trimmed).filter { !existing.contains($0.address) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 8) {
                HeaderFieldLabel(label)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(Array(tokens.enumerated()), id: \.offset) { idx, addr in
                            HStack(spacing: 4) {
                                Text(addr)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.primary)
                                Button {
                                    tokens.remove(at: idx)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9, weight: .bold))
                                        .foregroundStyle(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.accentColor.opacity(0.15), in: Capsule())
                        }

                        TextField("", text: $inputText)
                            .textFieldStyle(.plain)
                            .font(.system(size: 13.5))
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.emailAddress)
                            #endif
                            .focused(focusedField, equals: field)
                            .frame(minWidth: 180)
                            .onChange(of: inputText) { _, newVal in
                                if newVal.contains(",") || newVal.contains(";") {
                                    let parsed = ComposeDraft.parseRecipientTokens(newVal)
                                    if !parsed.isEmpty {
                                        tokens.append(contentsOf: parsed)
                                    }
                                    inputText = ""
                                }
                            }
                            .onSubmit {
                                if let topMatch = matchingSuggestions.first, !inputText.contains("@") {
                                    tokens.append(topMatch.address)
                                    inputText = ""
                                } else {
                                    let parsed = ComposeDraft.parseRecipientTokens(inputText)
                                    if !parsed.isEmpty {
                                        tokens.append(contentsOf: parsed)
                                        inputText = ""
                                    } else {
                                        focusedField.wrappedValue = nextField
                                    }
                                }
                            }
                    }
                }

                trailingAccessory()
            }

            if focusedField.wrappedValue == field && !matchingSuggestions.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(matchingSuggestions) { item in
                            Button {
                                tokens.append(item.address)
                                inputText = ""
                            } label: {
                                HStack(spacing: 4) {
                                    Image(systemName: "person.crop.circle")
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                    Text(item.displayLabel)
                                        .font(.system(size: 12))
                                        .foregroundStyle(.primary)
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 4)
                                .background(.quaternary.opacity(0.55), in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.leading, 64)
                    .padding(.bottom, 2)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
    }
}
