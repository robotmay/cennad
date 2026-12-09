import SwiftUI
import UniformTypeIdentifiers
import CennadCore
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

private enum ComposeFocusField: Hashable {
    case to
    case cc
    case bcc
    case subject
}

private struct AttachedFileItem: Identifiable, Sendable {
    let id = UUID()
    var filename: String
    var contentType: String
    var sizeBytes: Int64
    var isCloudShare: Bool
    let localFileURL: URL?
    var inlinePayload: CennadAPIClient.OutboundAttachmentPayload?
    var draftAttachment: DraftAttachment?
    var uploadedShareId: String?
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
    @State private var selectedIdentityId: String? = nil
    @State private var selectedFromAddress: String = ""
    @State private var selectedFromName: String = ""
    @State private var selectedSenderKey: String = ""
    @State private var activeSignatureApplied: String = ""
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
    @State private var useCloudLinksForAll: Bool = false

    @State private var showFileImporter: Bool = false
    @State private var isDropTargeted: Bool = false
    @State private var isSending: Bool = false
    @State private var isUploadingCloudShares: Bool = false
    @State private var uploadProgressLabel: String = ""
    @State private var uploadProgressFraction: Double = 0
    @State private var cloudUploadTask: Task<Void, Never>? = nil
    @State private var didDiscardOrSend: Bool = false
    @State private var didHydrateDraft: Bool = false
    @State private var bodyFocusToken: Int = 0
    @State private var draftSaveTask: Task<Void, Never>?
    @State private var errorMessage: String?

    public init(engine: SyncEngine, draft: ComposeDraft) {
        self.engine = engine
        self.initialDraft = draft
    }

    private struct SenderOption: Identifiable, Hashable {
        let accountId: String
        let identity: MailIdentity
        var id: String { "\(accountId)|\(identity.email.lowercased())" }
    }

    private var senderOptions: [SenderOption] {
        engine.accounts.flatMap { acc in
            acc.effectiveIdentities.map { SenderOption(accountId: acc.id, identity: $0) }
        }
    }

    private var selectedSenderOption: SenderOption? {
        senderOptions.first(where: { $0.id == selectedSenderKey })
    }

    private var effectiveSignature: String {
        if let customSig = selectedSenderOption?.identity.signature?.trimmingCharacters(in: .whitespacesAndNewlines),
           !customSig.isEmpty {
            return selectedSenderOption?.identity.signature ?? customSig
        }
        return engine.defaultSignature
    }

    private var windowTitle: String {
        let trimmed = subject.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "New Message" : trimmed
    }

    private var allAttachmentsAreCloudShares: Bool {
        !attachedFiles.isEmpty && attachedFiles.allSatisfy(\.isCloudShare)
    }

    private var canRevertAnyToInline: Bool {
        attachedFiles.contains {
            $0.localFileURL != nil && $0.sizeBytes < engine.fileSharingConfig.thresholdBytes
        }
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
        !isSending && !isUploadingCloudShares && !selectedAccountId.isEmpty && !allEffectiveRecipients.isEmpty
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
                            #if os(iOS)
                            .font(.system(size: 14))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            #else
                            .font(.system(size: 12))
                            #endif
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
                HStack(alignment: .center, spacing: 8) {
                    HeaderFieldLabel("Subject:")
                    TextField("", text: $subject)
                        .textFieldStyle(.plain)
                        #if os(iOS)
                        .font(.system(size: 16))
                        #else
                        .font(.system(size: 13.5))
                        #endif
                        .focused($focusedField, equals: .subject)
                        .onSubmit {
                            focusedField = nil
                            bodyFocusToken += 1
                        }
                }
                .padding(.horizontal, 16)
                #if os(iOS)
                .padding(.vertical, 12)
                #else
                .padding(.vertical, 9)
                #endif

                HeaderHairline()

                // From row
                HStack(alignment: .center, spacing: 8) {
                    HeaderFieldLabel("From:")
                    if engine.accounts.isEmpty {
                        Text("No IMAP/SMTP account connected")
                            #if os(iOS)
                            .font(.system(size: 15))
                            #else
                            .font(.system(size: 13))
                            #endif
                            .foregroundStyle(.red)
                    } else {
                        #if os(iOS)
                        Menu {
                            Picker("From", selection: $selectedSenderKey) {
                                ForEach(senderOptions) { opt in
                                    Text(opt.identity.formattedLabel).tag(opt.id)
                                }
                            }
                        } label: {
                            HStack(spacing: 4) {
                                Text(selectedSenderOption?.identity.formattedLabel ?? selectedFromAddress)
                                    .font(.system(size: 16))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Image(systemName: "chevron.up.chevron.down")
                                    .font(.system(size: 11, weight: .semibold))
                                    .foregroundStyle(.secondary)
                            }
                        }
                        #else
                        Picker("From", selection: $selectedSenderKey) {
                            ForEach(senderOptions) { opt in
                                Text(opt.identity.formattedLabel).tag(opt.id)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .buttonStyle(.borderless)
                        .fixedSize()
                        #endif
                    }
                    Spacer()
                }
                .onChange(of: selectedSenderKey) { _, newKey in
                    applySenderSelection(key: newKey)
                }
                .padding(.horizontal, 16)
                #if os(iOS)
                .padding(.vertical, 12)
                #else
                .padding(.vertical, 7)
                #endif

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
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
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

            // Inline cloud upload progress banner
            if isUploadingCloudShares {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 8) {
                        Image(systemName: "icloud.and.arrow.up")
                            .foregroundStyle(Color.accentColor)
                        Text(uploadProgressLabel)
                            .font(.system(size: 12.5, weight: .medium))
                            .lineLimit(1)
                        Spacer()
                        Text("\(Int(uploadProgressFraction * 100))%")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                        Button("Cancel", role: .cancel) {
                            cloudUploadTask?.cancel()
                            isUploadingCloudShares = false
                        }
                        .font(.system(size: 12))
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    ProgressView(value: uploadProgressFraction)
                        .progressViewStyle(.linear)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 8)
                .background(Color.accentColor.opacity(0.08))
                Divider()
            }

            // Inline attachment strip (only shown when files are attached)
            if !attachedFiles.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(attachedFiles) { file in
                                HStack(spacing: 6) {
                                    Image(systemName: file.isCloudShare ? "icloud.and.arrow.up" : "doc.fill")
                                        .font(.system(size: 12))
                                        .foregroundStyle(file.isCloudShare ? Color.accentColor : Color.secondary)
                                    Text(file.filename)
                                        .font(.system(size: 12.5, weight: .medium))
                                        .lineLimit(1)
                                    let sizeLabel = ByteCountFormatter.string(fromByteCount: file.sizeBytes, countStyle: .file)
                                    Text(file.isCloudShare ? (file.sizeBytes > 0 ? "Link · \(sizeLabel)" : "Link") : sizeLabel)
                                        .font(.system(size: 11))
                                        .foregroundStyle(file.isCloudShare ? Color.accentColor : Color.secondary)
                                    Button {
                                        attachedFiles.removeAll { $0.id == file.id }
                                        scheduleAutoSaveDraft()
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.system(size: 12))
                                            .foregroundStyle(.secondary)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(
                                    file.isCloudShare ? Color.accentColor.opacity(0.10) : Color.secondary.opacity(0.12),
                                    in: RoundedRectangle(cornerRadius: 6)
                                )
                                .contextMenu {
                                    if engine.fileSharingConfig.enabled
                                        && (!file.isCloudShare || file.localFileURL != nil)
                                        && file.sizeBytes < engine.fileSharingConfig.thresholdBytes {
                                        Button(file.isCloudShare ? "Attach Directly to Email" : "Send as Download Link") {
                                            toggleCloudShare(for: file.id)
                                        }
                                    }
                                    Button("Remove", role: .destructive) {
                                        attachedFiles.removeAll { $0.id == file.id }
                                        scheduleAutoSaveDraft()
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.top, 8)
                        .padding(.bottom, engine.fileSharingConfig.enabled ? 4 : 8)
                    }
                    if engine.fileSharingConfig.enabled {
                        HStack(spacing: 8) {
                            Toggle("Send all as cloud links", isOn: Binding(
                                get: { allAttachmentsAreCloudShares },
                                set: { setAllCloudLinks($0) }
                            ))
                            .labelsHidden()
                            .toggleStyle(.switch)
                            .controlSize(.mini)
                            .disabled(allAttachmentsAreCloudShares && !canRevertAnyToInline)

                            Text("Send all as cloud links")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(allAttachmentsAreCloudShares ? .primary : .secondary)
                                .onTapGesture {
                                    guard !(allAttachmentsAreCloudShares && !canRevertAnyToInline) else { return }
                                    setAllCloudLinks(!allAttachmentsAreCloudShares)
                                }

                            Spacer(minLength: 8)

                            let totalBytes = attachedFiles.reduce(Int64(0)) { $0 + $1.sizeBytes }
                            let totalLabel = totalBytes > 0
                                ? ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)
                                : nil
                            if attachedFiles.contains(where: \.isCloudShare) {
                                Text(totalLabel.map { "\($0) · \(engine.fileSharingConfig.defaultTtlDays)-day links" } ?? "\(engine.fileSharingConfig.defaultTtlDays)-day links")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            } else if let totalLabel {
                                Text("\(totalLabel) attached")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.bottom, 7)
                    }
                }
                Divider()
            }

            // Full-bleed Apple Mail message body canvas (places cursor at index 0 above quoted replies!)
            ComposeBodyEditor(
                text: $bodyText,
                placeCursorAtTopOnFirstFocus: initialDraft.isReply || !engine.defaultSignature.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                focusTrigger: bodyFocusToken
            )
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
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .toolbar {
            #if os(iOS)
            // iOS: Cancel at far top-left, Send at far top-right, secondary tools in bottom bar
            ToolbarItem(placement: .cancellationAction) {
                Button("Cancel") { dismiss() }
            }

            ToolbarItem(placement: .confirmationAction) {
                Button {
                    sendNow()
                } label: {
                    HStack(spacing: 5) {
                        Text("Send")
                            .fontWeight(.semibold)
                        Image(systemName: "arrow.up.circle.fill")
                    }
                }
                .disabled(!canSend)
            }

            ToolbarItemGroup(placement: .bottomBar) {
                Button {
                    withAnimation(.easeInOut(duration: 0.15)) {
                        showCcBcc.toggle()
                    }
                } label: {
                    Label("Cc / Bcc", systemImage: "list.bullet.indent")
                }

                Button {
                    showFileImporter = true
                } label: {
                    Label("Attach", systemImage: "paperclip")
                }

                Spacer()

                Button(role: .destructive) {
                    discardDraft()
                } label: {
                    Label("Discard Draft", systemImage: "trash")
                }
            }
            #else
            // macOS: Send at far left (.navigation), secondary tools & Discard Draft on right
            ToolbarItem(placement: .navigation) {
                Button {
                    sendNow()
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
            #endif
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
        .task {
            let needsBackfill = attachedFiles.contains {
                $0.uploadedShareId != nil && ($0.sizeBytes == 0 || $0.filename == "Shared attachment")
            }
            guard needsBackfill else { return }
            await engine.refreshFileShares()
            var changed = false
            for idx in attachedFiles.indices {
                guard let shareId = attachedFiles[idx].uploadedShareId,
                      let share = engine.sharedFiles.first(where: { $0.id == shareId }) else { continue }
                if attachedFiles[idx].filename != share.filename
                    || attachedFiles[idx].sizeBytes != share.sizeBytes
                    || attachedFiles[idx].contentType != share.contentType {
                    attachedFiles[idx].filename = share.filename
                    attachedFiles[idx].contentType = share.contentType
                    attachedFiles[idx].sizeBytes = share.sizeBytes
                    attachedFiles[idx].draftAttachment?.filename = share.filename
                    attachedFiles[idx].draftAttachment?.contentType = share.contentType
                    attachedFiles[idx].draftAttachment?.sizeBytes = Int(share.sizeBytes)
                    changed = true
                }
            }
            if changed {
                scheduleAutoSaveDraft()
            }
        }
        .onChange(of: subject) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: bodyText) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: toTokens) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: ccTokens) { _, _ in scheduleAutoSaveDraft() }
        .onChange(of: bccTokens) { _, _ in scheduleAutoSaveDraft() }
        .onDisappear {
            cloudUploadTask?.cancel()
            draftSaveTask?.cancel()
            flushAutoSaveDraft()
        }
    }

    private func hydrateFromDraft() {
        guard !didHydrateDraft else { return }
        didHydrateDraft = true

        let targetAccount = engine.accounts.first(where: { $0.id == initialDraft.accountId }) ?? engine.accounts.first
        let targetIdentity: MailIdentity? = {
            guard let acc = targetAccount else { return nil }
            if let idId = initialDraft.identityId,
               let match = acc.effectiveIdentities.first(where: { $0.id == idId }) {
                return match
            }
            if let addr = initialDraft.fromAddress?.lowercased(),
               let match = acc.effectiveIdentities.first(where: { $0.email.lowercased() == addr }) {
                return match
            }
            return acc.defaultIdentity
        }()

        selectedAccountId = targetAccount?.id ?? ""
        selectedIdentityId = targetIdentity?.id
        selectedFromAddress = targetIdentity?.email ?? targetAccount?.emailAddress ?? ""
        selectedFromName = targetIdentity?.displayName ?? targetAccount?.label ?? ""
        if let accId = targetAccount?.id, !selectedFromAddress.isEmpty {
            selectedSenderKey = "\(accId)|\(selectedFromAddress.lowercased())"
        }

        toTokens = initialDraft.toRecipients
        ccTokens = initialDraft.ccRecipients
        bccTokens = initialDraft.bccRecipients
        showCcBcc = !initialDraft.ccRecipients.isEmpty || !initialDraft.bccRecipients.isEmpty
        subject = initialDraft.subject

        let rawSig = effectiveSignature
        let trimmedSig = rawSig.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedSig.isEmpty || initialDraft.bodyText.contains(trimmedSig) {
            bodyText = initialDraft.bodyText
        } else if initialDraft.bodyText.isEmpty {
            bodyText = "\n\n\(rawSig)"
        } else if initialDraft.bodyText.hasPrefix("\n") {
            bodyText = "\n\n\(rawSig)\(initialDraft.bodyText)"
        } else if initialDraft.isReply, let quoteIdx = initialDraft.bodyText.range(of: "\n\nOn ") {
            var updated = initialDraft.bodyText
            updated.insert(contentsOf: "\n\n\(rawSig)", at: quoteIdx.lowerBound)
            bodyText = updated
        } else {
            bodyText = "\(initialDraft.bodyText)\n\n\(rawSig)"
        }
        activeSignatureApplied = rawSig

        var hydratedAttachments: [AttachedFileItem] = []
        for att in initialDraft.attachments {
            if let shareId = att.uploadedShareId, !shareId.isEmpty {
                let localURL: URL? = (!att.localPath.isEmpty && FileManager.default.fileExists(atPath: att.localPath))
                    ? URL(fileURLWithPath: att.localPath)
                    : nil
                hydratedAttachments.append(
                    AttachedFileItem(
                        filename: att.filename,
                        contentType: att.contentType,
                        sizeBytes: Int64(att.sizeBytes),
                        isCloudShare: true,
                        localFileURL: localURL,
                        inlinePayload: nil,
                        draftAttachment: att,
                        uploadedShareId: shareId
                    )
                )
                continue
            }

            let url = URL(fileURLWithPath: att.localPath)
            guard FileManager.default.fileExists(atPath: url.path) else { continue }
            let useCloud = att.isCloudShare
                || (engine.fileSharingConfig.enabled && Int64(att.sizeBytes) >= engine.fileSharingConfig.thresholdBytes)
            let payload: CennadAPIClient.OutboundAttachmentPayload?
            if useCloud {
                payload = nil
            } else {
                guard let data = try? Data(contentsOf: url) else { continue }
                payload = CennadAPIClient.OutboundAttachmentPayload(
                    filename: att.filename,
                    contentType: att.contentType,
                    data: data
                )
            }
            hydratedAttachments.append(
                AttachedFileItem(
                    filename: att.filename,
                    contentType: att.contentType,
                    sizeBytes: Int64(att.sizeBytes),
                    isCloudShare: useCloud,
                    localFileURL: url,
                    inlinePayload: payload,
                    draftAttachment: att
                )
            )
        }
        attachedFiles = hydratedAttachments
        useCloudLinksForAll = !hydratedAttachments.isEmpty
            && hydratedAttachments.allSatisfy(\.isCloudShare)
            && hydratedAttachments.contains(where: { $0.sizeBytes < engine.fileSharingConfig.thresholdBytes })

        DispatchQueue.main.async {
            if initialDraft.isReply && !initialDraft.toRecipients.isEmpty {
                focusedField = nil
                bodyFocusToken += 1
            } else {
                focusedField = .to
            }
        }
    }

    private func applySenderSelection(key: String) {
        guard let opt = senderOptions.first(where: { $0.id == key }) else { return }
        let oldSig = activeSignatureApplied
        selectedAccountId = opt.accountId
        selectedIdentityId = opt.identity.id.hasPrefix("login-") ? nil : opt.identity.id
        selectedFromAddress = opt.identity.email
        selectedFromName = opt.identity.displayName

        let newSig = effectiveSignature
        if oldSig != newSig {
            let trimmedOld = oldSig.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedNew = newSig.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedOld.isEmpty, let range = bodyText.range(of: oldSig) {
                bodyText.replaceSubrange(range, with: newSig)
            } else if trimmedOld.isEmpty && !trimmedNew.isEmpty && !bodyText.contains(trimmedNew) {
                if bodyText.isEmpty {
                    bodyText = "\n\n\(newSig)"
                } else {
                    bodyText = "\n\n\(newSig)\(bodyText)"
                }
            }
            activeSignatureApplied = newSig
        }
    }

    private func buildCurrentDraft() -> ComposeDraft {
        ComposeDraft(
            id: initialDraft.id,
            accountId: selectedAccountId.isEmpty ? nil : selectedAccountId,
            identityId: selectedIdentityId,
            fromAddress: selectedFromAddress.isEmpty ? nil : selectedFromAddress,
            fromName: selectedFromName.isEmpty ? nil : selectedFromName,
            toRecipients: toTokens + ComposeDraft.parseRecipientTokens(toInput),
            ccRecipients: ccTokens + ComposeDraft.parseRecipientTokens(ccInput),
            bccRecipients: bccTokens + ComposeDraft.parseRecipientTokens(bccInput),
            subject: subject,
            bodyText: bodyText,
            inReplyTo: initialDraft.inReplyTo,
            references: initialDraft.references,
            isReply: initialDraft.isReply,
            attachments: attachedFiles.compactMap(\.draftAttachment)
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
        if snapshot.isMeaningfullyNonEmpty(ignoringSignature: effectiveSignature) {
            engine.saveDraft(snapshot)
        }
    }

    private func discardDraft() {
        cloudUploadTask?.cancel()
        didDiscardOrSend = true
        draftSaveTask?.cancel()
        engine.deleteDraft(id: initialDraft.id)
        dismiss()
    }

    private func toggleCloudShare(for id: UUID) {
        guard let idx = attachedFiles.firstIndex(where: { $0.id == id }) else { return }
        let current = attachedFiles[idx]
        let nextCloud = !current.isCloudShare
        if !nextCloud {
            let existingInline = attachedFiles
                .filter { !$0.isCloudShare && $0.id != id }
                .reduce(Int64(0)) { $0 + $1.sizeBytes }
            guard current.sizeBytes < engine.fileSharingConfig.thresholdBytes,
                  (existingInline + current.sizeBytes) <= engine.fileSharingConfig.thresholdBytes,
                  let localURL = current.localFileURL,
                  let data = try? Data(contentsOf: localURL) else {
                errorMessage = "'\(current.filename)' is too large or unavailable locally to attach directly."
                return
            }
            useCloudLinksForAll = false
            attachedFiles[idx].inlinePayload = CennadAPIClient.OutboundAttachmentPayload(
                filename: current.filename,
                contentType: current.contentType,
                data: data
            )
        } else {
            attachedFiles[idx].inlinePayload = nil
        }
        attachedFiles[idx].isCloudShare = nextCloud
        attachedFiles[idx].draftAttachment?.isCloudShare = nextCloud
        scheduleAutoSaveDraft()
    }

    private func setAllCloudLinks(_ enabled: Bool) {
        useCloudLinksForAll = enabled
        errorMessage = nil
        if enabled {
            for idx in attachedFiles.indices {
                attachedFiles[idx].isCloudShare = true
                attachedFiles[idx].inlinePayload = nil
                attachedFiles[idx].draftAttachment?.isCloudShare = true
            }
        } else {
            var runningInlineBytes: Int64 = 0
            let threshold = engine.fileSharingConfig.thresholdBytes
            for idx in attachedFiles.indices {
                let item = attachedFiles[idx]
                if !item.isCloudShare {
                    runningInlineBytes += item.sizeBytes
                    continue
                }
                guard item.sizeBytes < threshold,
                      (runningInlineBytes + item.sizeBytes) <= threshold,
                      let localURL = item.localFileURL,
                      let data = try? Data(contentsOf: localURL) else {
                    continue
                }
                attachedFiles[idx].inlinePayload = CennadAPIClient.OutboundAttachmentPayload(
                    filename: item.filename,
                    contentType: item.contentType,
                    data: data
                )
                attachedFiles[idx].isCloudShare = false
                attachedFiles[idx].draftAttachment?.isCloudShare = false
                runningInlineBytes += item.sizeBytes
            }
        }
        scheduleAutoSaveDraft()
    }

    private func attachURLs(_ urls: [URL]) {
        var didAttach = false
        var runningInlineBytes: Int64 = attachedFiles
            .filter { !$0.isCloudShare }
            .reduce(0) { $0 + $1.sizeBytes }
        let inlineLimitFallback: Int64 = 20 * 1024 * 1024

        for url in urls {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }

            let resolvedURL = url.resolvingSymlinksInPath()
            let resourceValues = try? resolvedURL.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            let rawSize = Int64(resourceValues?.fileSize
                ?? ((try? FileManager.default.attributesOfItem(atPath: resolvedURL.path)[.size] as? NSNumber)?.intValue ?? 0))
            let name = resolvedURL.lastPathComponent

            guard rawSize > 0 else {
                errorMessage = "Cannot attach empty file '\(name)'."
                continue
            }

            let fsCfg = engine.fileSharingConfig
            if fsCfg.enabled {
                if rawSize > fsCfg.maxFileBytes {
                    let limitStr = ByteCountFormatter.string(fromByteCount: fsCfg.maxFileBytes, countStyle: .file)
                    errorMessage = "'\(name)' exceeds the maximum file share limit (\(limitStr))."
                    continue
                }
            } else if rawSize > inlineLimitFallback {
                errorMessage = "'\(name)' exceeds the 20 MB email limit and server file sharing is not enabled."
                continue
            }

            let shouldCloudShare = fsCfg.enabled
                && (useCloudLinksForAll || rawSize >= fsCfg.thresholdBytes || (runningInlineBytes + rawSize) > fsCfg.thresholdBytes)

            do {
                let staged = try engine.stageDraftAttachment(
                    draftId: initialDraft.id,
                    sourceURL: resolvedURL,
                    isCloudShare: shouldCloudShare
                )
                let stagedURL = URL(fileURLWithPath: staged.localPath)
                let inlinePayload: CennadAPIClient.OutboundAttachmentPayload?
                if shouldCloudShare {
                    inlinePayload = nil
                } else {
                    let data = try Data(contentsOf: stagedURL)
                    inlinePayload = CennadAPIClient.OutboundAttachmentPayload(
                        filename: staged.filename,
                        contentType: staged.contentType,
                        data: data
                    )
                    runningInlineBytes += rawSize
                }
                attachedFiles.append(
                    AttachedFileItem(
                        filename: staged.filename,
                        contentType: staged.contentType,
                        sizeBytes: Int64(staged.sizeBytes),
                        isCloudShare: shouldCloudShare,
                        localFileURL: stagedURL,
                        inlinePayload: inlinePayload,
                        draftAttachment: staged
                    )
                )
                didAttach = true
            } catch {
                errorMessage = "Failed to attach '\(name)': \(error.localizedDescription)"
            }
        }
        if didAttach {
            scheduleAutoSaveDraft()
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

    private func sendNow() {
        commitPendingInputs()
        guard !isUploadingCloudShares,
              !toTokens.isEmpty || !ccTokens.isEmpty || !bccTokens.isEmpty else { return }

        errorMessage = nil
        let pendingCloud = attachedFiles.filter { $0.isCloudShare && $0.uploadedShareId == nil }
        if pendingCloud.isEmpty {
            enqueueAndClose()
            return
        }

        isUploadingCloudShares = true
        cloudUploadTask = Task { @MainActor in
            do {
                for item in pendingCloud {
                    try Task.checkCancellation()
                    guard let localURL = item.localFileURL else { continue }
                    uploadProgressLabel = "Uploading \"\(item.filename)\"…"
                    uploadProgressFraction = 0
                    let uploaded = try await engine.uploadFileShare(
                        fileURL: localURL,
                        filename: item.filename,
                        contentType: item.contentType
                    ) { frac in
                        Task { @MainActor in
                            uploadProgressFraction = frac
                        }
                    }
                    if let idx = attachedFiles.firstIndex(where: { $0.id == item.id }) {
                        attachedFiles[idx].uploadedShareId = uploaded.id
                        attachedFiles[idx].draftAttachment?.uploadedShareId = uploaded.id
                    }
                }
                isUploadingCloudShares = false
                enqueueAndClose()
            } catch is CancellationError {
                isUploadingCloudShares = false
                uploadProgressLabel = ""
                uploadProgressFraction = 0
            } catch {
                isUploadingCloudShares = false
                errorMessage = error.localizedDescription
            }
        }
    }

    private func enqueueAndClose() {
        let inlinePayloads = attachedFiles.filter { !$0.isCloudShare }.compactMap(\.inlinePayload)
        let sharedIds = attachedFiles.filter { $0.isCloudShare }.compactMap(\.uploadedShareId)

        let payload = CennadAPIClient.SendEmailPayload(
            accountId: selectedAccountId,
            identityId: selectedIdentityId,
            fromAddress: selectedFromAddress.isEmpty ? nil : selectedFromAddress,
            fromName: selectedFromName.isEmpty ? nil : selectedFromName,
            to: toTokens,
            cc: ccTokens,
            bcc: bccTokens,
            subject: subject,
            textBody: bodyText,
            inReplyTo: initialDraft.inReplyTo,
            references: initialDraft.references,
            attachments: inlinePayloads,
            sharedAttachmentIds: sharedIds
        )

        didDiscardOrSend = true
        draftSaveTask?.cancel()
        engine.enqueueOutboundEmail(payload, replacingDraftId: initialDraft.id)
        dismiss()
    }
}

// MARK: - Apple Mail Header Row Subviews

private struct HeaderFieldLabel: View {
    let text: String
    init(_ text: String) { self.text = text }

    var body: some View {
        #if os(iOS)
        Text(text)
            .font(.system(size: 16))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: true, vertical: false)
        #else
        Text(text)
            .font(.system(size: 13.5))
            .foregroundStyle(.secondary)
            .frame(width: 56, alignment: .trailing)
        #endif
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
                                    #if os(iOS)
                                    .font(.system(size: 14))
                                    #else
                                    .font(.system(size: 12.5))
                                    #endif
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
                            #if os(iOS)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            #else
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            #endif
                            .background(Color.accentColor.opacity(0.15), in: Capsule())
                        }

                        TextField("", text: $inputText)
                            .textFieldStyle(.plain)
                            #if os(iOS)
                            .font(.system(size: 16))
                            #else
                            .font(.system(size: 13.5))
                            #endif
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            .keyboardType(.emailAddress)
                            #endif
                            .focused(focusedField, equals: field)
                            #if os(iOS)
                            .frame(minWidth: 90)
                            #else
                            .frame(minWidth: 180)
                            #endif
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
                    #if os(iOS)
                    .padding(.leading, 0)
                    #else
                    .padding(.leading, 64)
                    #endif
                    .padding(.bottom, 2)
                }
            }
        }
        .padding(.horizontal, 16)
        #if os(iOS)
        .padding(.vertical, 11)
        #else
        .padding(.vertical, 7)
        #endif
    }
}

// MARK: - Native Body Editor with Top-of-Quote Initial Cursor Placement

#if os(iOS)
private struct ComposeBodyEditor: UIViewRepresentable {
    @Binding var text: String
    let placeCursorAtTopOnFirstFocus: Bool
    let focusTrigger: Int

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeUIView(context: Context) -> UITextView {
        let tv = UITextView()
        tv.font = .systemFont(ofSize: 16.5)
        tv.textColor = .label
        tv.backgroundColor = .clear
        tv.textContainer.lineFragmentPadding = 0
        tv.textContainerInset = UIEdgeInsets(top: 14, left: 16, bottom: 24, right: 16)
        tv.alwaysBounceVertical = true
        tv.keyboardDismissMode = .interactive
        tv.smartQuotesType = .no
        tv.delegate = context.coordinator
        tv.text = text
        if placeCursorAtTopOnFirstFocus {
            tv.selectedRange = NSRange(location: 0, length: 0)
            Self.scrollToTop(tv)
        }
        return tv
    }

    private static func scrollToTop(_ textView: UITextView) {
        let topOffset = CGPoint(x: 0, y: -textView.adjustedContentInset.top)
        if textView.contentOffset != topOffset {
            textView.setContentOffset(topOffset, animated: false)
        }
    }

    func updateUIView(_ uiView: UITextView, context: Context) {
        context.coordinator.parent = self

        if uiView.text != text {
            uiView.text = text
            if placeCursorAtTopOnFirstFocus && !context.coordinator.userDidEdit {
                let top = NSRange(location: 0, length: 0)
                uiView.selectedRange = top
                Self.scrollToTop(uiView)
            }
        }

        if focusTrigger != context.coordinator.lastFocusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            let shouldPlaceTop = placeCursorAtTopOnFirstFocus && !context.coordinator.didPlaceInitialTopCursor
            context.coordinator.focusEditor(uiView, placeAtTop: shouldPlaceTop)
        }
    }

    @MainActor
    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: ComposeBodyEditor
        var lastFocusTrigger: Int = 0
        var didPlaceInitialTopCursor: Bool = false
        var userDidEdit: Bool = false

        init(parent: ComposeBodyEditor) {
            self.parent = parent
        }

        func focusEditor(_ textView: UITextView, placeAtTop: Bool, attempt: Int = 0) {
            guard textView.window != nil else {
                if attempt < 6 {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) { [weak self, weak textView] in
                        guard let self, let textView else { return }
                        self.focusEditor(textView, placeAtTop: placeAtTop, attempt: attempt + 1)
                    }
                }
                return
            }

            if placeAtTop {
                didPlaceInitialTopCursor = true
                let top = NSRange(location: 0, length: 0)
                textView.selectedRange = top
                ComposeBodyEditor.scrollToTop(textView)
            }

            _ = textView.becomeFirstResponder()

            if placeAtTop && !userDidEdit {
                DispatchQueue.main.async { [weak self, weak textView] in
                    guard let self, let textView, !self.userDidEdit else { return }
                    let top = NSRange(location: 0, length: 0)
                    textView.selectedRange = top
                    ComposeBodyEditor.scrollToTop(textView)
                }
            }
        }

        func textViewDidBeginEditing(_ textView: UITextView) {
            guard parent.placeCursorAtTopOnFirstFocus, !didPlaceInitialTopCursor, !userDidEdit else { return }
            didPlaceInitialTopCursor = true
            DispatchQueue.main.async { [weak self, weak textView] in
                guard let self, let textView, !self.userDidEdit else { return }
                let top = NSRange(location: 0, length: 0)
                textView.selectedRange = top
                ComposeBodyEditor.scrollToTop(textView)
            }
        }

        func textViewDidChange(_ textView: UITextView) {
            userDidEdit = true
            didPlaceInitialTopCursor = true
            let updated = textView.text ?? ""
            if parent.text != updated {
                parent.text = updated
            }
        }
    }
}
#elseif os(macOS)
private struct ComposeBodyEditor: NSViewRepresentable {
    @Binding var text: String
    let placeCursorAtTopOnFirstFocus: Bool
    let focusTrigger: Int

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSTextView.scrollableTextView()
        scrollView.drawsBackground = false
        scrollView.borderType = .noBorder
        scrollView.hasVerticalScroller = true

        if let textView = scrollView.documentView as? NSTextView {
            textView.font = .systemFont(ofSize: 14.5)
            textView.textColor = .textColor
            textView.drawsBackground = false
            textView.isRichText = false
            textView.allowsUndo = true
            textView.isAutomaticQuoteSubstitutionEnabled = false
            textView.isAutomaticDashSubstitutionEnabled = false
            textView.textContainerInset = NSSize(width: 12, height: 12)
            textView.delegate = context.coordinator
            textView.string = text
            if placeCursorAtTopOnFirstFocus {
                textView.setSelectedRange(NSRange(location: 0, length: 0))
                Self.scrollToTop(textView)
            }
        }

        return scrollView
    }

    private static func scrollToTop(_ textView: NSTextView) {
        if let scrollView = textView.enclosingScrollView {
            scrollView.contentView.scroll(to: .zero)
            scrollView.reflectScrolledClipView(scrollView.contentView)
        } else {
            textView.scroll(.zero)
        }
    }

    func updateNSView(_ nsView: NSScrollView, context: Context) {
        context.coordinator.parent = self
        guard let textView = nsView.documentView as? NSTextView else { return }

        if textView.string != text {
            textView.string = text
            if placeCursorAtTopOnFirstFocus && !context.coordinator.userDidEdit {
                let top = NSRange(location: 0, length: 0)
                textView.setSelectedRange(top)
                Self.scrollToTop(textView)
            }
        }

        if focusTrigger != context.coordinator.lastFocusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            let shouldPlaceTop = placeCursorAtTopOnFirstFocus && !context.coordinator.didPlaceInitialTopCursor
            context.coordinator.focusEditor(textView, placeAtTop: shouldPlaceTop)
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: ComposeBodyEditor
        var lastFocusTrigger: Int = 0
        var didPlaceInitialTopCursor: Bool = false
        var userDidEdit: Bool = false

        init(parent: ComposeBodyEditor) {
            self.parent = parent
        }

        func focusEditor(_ textView: NSTextView, placeAtTop: Bool, attempt: Int = 0) {
            guard let window = textView.window else {
                if attempt < 6 {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self, weak textView] in
                        guard let self, let textView else { return }
                        self.focusEditor(textView, placeAtTop: placeAtTop, attempt: attempt + 1)
                    }
                }
                return
            }

            window.makeFirstResponder(textView)

            if placeAtTop && !userDidEdit {
                didPlaceInitialTopCursor = true
                let top = NSRange(location: 0, length: 0)
                textView.setSelectedRange(top)
                ComposeBodyEditor.scrollToTop(textView)
                DispatchQueue.main.async { [weak self, weak textView] in
                    guard let self, let textView, !self.userDidEdit else { return }
                    let top = NSRange(location: 0, length: 0)
                    textView.setSelectedRange(top)
                    ComposeBodyEditor.scrollToTop(textView)
                }
            }
        }

        func textDidChange(_ notification: Notification) {
            guard let textView = notification.object as? NSTextView else { return }
            userDidEdit = true
            didPlaceInitialTopCursor = true
            let updated = textView.string
            if parent.text != updated {
                parent.text = updated
            }
        }
    }
}
#endif
