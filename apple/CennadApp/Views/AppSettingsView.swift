import SwiftUI
import CennadCore
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#else
import UIKit
#endif

#if os(macOS)
private enum MacSettingsSection: String, CaseIterable, Identifiable, Hashable {
    case account
    case aiSorting
    case reading
    case appearance
    case composing
    case aiAccess

    var id: Self { self }

    var title: String {
        switch self {
        case .account: return "Account"
        case .aiSorting: return "AI Sorting"
        case .reading: return "Reading"
        case .appearance: return "Appearance"
        case .composing: return "Composing"
        case .aiAccess: return "AI Access"
        }
    }

    var systemImage: String {
        switch self {
        case .account: return "person.crop.circle"
        case .aiSorting: return "sparkles"
        case .reading: return "envelope.open"
        case .appearance: return "rectangle.split.3x1"
        case .composing: return "square.and.pencil"
        case .aiAccess: return "cpu"
        }
    }
}
#endif

public struct AppSettingsView: View {
    @Bindable var engine: SyncEngine
    #if os(macOS)
    @State private var selectedSection: MacSettingsSection? = .account
    #else
    @Environment(\.dismiss) private var dismiss
    #endif

    public init(engine: SyncEngine) {
        self.engine = engine
    }

    public var body: some View {
        #if os(macOS)
        HStack(spacing: 0) {
            List(selection: $selectedSection) {
                ForEach(MacSettingsSection.allCases) { section in
                    Label(section.title, systemImage: section.systemImage)
                        .tag(section)
                }
            }
            .listStyle(.sidebar)
            .frame(width: 185)

            Divider()

            Group {
                switch selectedSection ?? .account {
                case .account:
                    SecuritySettingsPane(engine: engine)
                case .aiSorting:
                    AISortingSettingsPane(engine: engine)
                case .reading:
                    ReadingSettingsPane(engine: engine)
                case .appearance:
                    AppearanceSettingsPane(engine: engine)
                case .composing:
                    ComposingSettingsPane(engine: engine)
                case .aiAccess:
                    MCPAccessSettingsPane(engine: engine)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(width: 740, height: 580)
        #else
        NavigationStack {
            Form {
                AccountOverviewSection(engine: engine)
                AISortingSettingsSections(engine: engine)
                ReadingSettingsSections(engine: engine)
                AppearanceSettingsSections(engine: engine)
                ComposingSettingsSections(engine: engine)
                SecuritySettingsSections(engine: engine)
            }
            .scrollDismissesKeyboard(.interactively)
            .navigationTitle("Settings")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        #endif
    }
}

// MARK: - Reading Tab

private struct ReadingSettingsPane: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Form {
            ReadingSettingsSections(engine: engine)
        }
        .formStyle(.grouped)
    }
}

private struct ReadingSettingsSections: View {
    @Bindable var engine: SyncEngine

    private var overrideCount: Int {
        engine.senderPlainTextPreferences.count
    }

    var body: some View {
        Section {
            Picker("Default Message Format", selection: $engine.defaultMessageFormat) {
                Text("Rich HTML").tag("html")
                Text("Plain Text").tag("plain")
            }

            Picker("Reader Text Size", selection: $engine.readerTextSize) {
                Text("Compact (14 pt)").tag(14)
                Text("Standard (16 pt)").tag(16)
                Text("Large (18 pt)").tag(18)
                Text("Extra Large (20 pt)").tag(20)
            }

            Picker("Mark Messages as Read", selection: $engine.markReadBehavior) {
                Text("Immediately on Selection").tag("immediately")
                Text("After 2 Seconds").tag("delay_2s")
                Text("Manually Only").tag("manual")
            }

            Toggle("Organize Messages by Conversation Thread", isOn: $engine.groupByThread)
        } header: {
            Text("Message Display")
        } footer: {
            Text("Default format applies whenever you have not chosen a specific HTML or Plain Text override for that sender.")
        }

        Section {
            Picker("Translate Into", selection: $engine.translationTargetLanguage) {
                Text("Automatic (\(TranslationLanguageOption.displayName(for: "system")))")
                    .tag("system")
                Divider()
                ForEach(TranslationLanguageOption.manualOptions) { option in
                    Text(option.label).tag(option.code)
                }
            }
        } header: {
            Text("Translation")
        } footer: {
            Text("Defaults to your device's primary language. Translations use your configured AI provider (Server AI, Custom Provider, or Apple Intelligence when offline).")
        }

        Section {
            Picker("Remote Images", selection: $engine.remoteImagePolicy) {
                Text("Ask Before Loading").tag("ask")
                Text("Load Automatically via Proxy").tag("auto_proxy")
            }

            Picker("Inline Attachment Previews", selection: $engine.attachmentAutoLoadLimitMB) {
                Text("Automatically up to 20 MB").tag(20)
                Text("Automatically up to 5 MB").tag(5)
                Text("Manual Click Only").tag(0)
            }
        } header: {
            Text("Privacy & Attachments")
        } footer: {
            Text("Remote images are always fetched through Cennad's blind image proxy so senders never see your IP address or device details.")
        }

        Section("Per-Sender Format Overrides") {
            LabeledContent("Saved Overrides") {
                HStack(spacing: 10) {
                    Text(overrideCount == 0
                         ? "None"
                         : (overrideCount == 1 ? "1 sender" : "\(overrideCount) senders"))
                        .foregroundStyle(.secondary)

                    if overrideCount > 0 {
                        Button("Reset All") {
                            engine.clearAllSenderFormatPreferences()
                        }
                        .controlSize(.small)
                    }
                }
            }
        }
    }
}

// MARK: - Appearance Tab

private struct AppearanceSettingsPane: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Form {
            AppearanceSettingsSections(engine: engine)
        }
        .formStyle(.grouped)
    }
}

private struct AppearanceSettingsSections: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Section {
            Toggle("Show Unread Message Counts", isOn: $engine.showUnreadCounts)
        } header: {
            Text("Badges & Counts")
        } footer: {
            Text("When turned off, unread message count badges are hidden across the sidebar and app icon.")
        }

        Section {
            Picker("List Preview Lines", selection: $engine.listPreviewLines) {
                Text("None").tag(0)
                Text("1 Line").tag(1)
                Text("2 Lines").tag(2)
                Text("3 Lines").tag(3)
            }

            Toggle("Show @domain Hint Beside Sender Name", isOn: $engine.showSenderDomainHint)
        } header: {
            Text("Message List")
        } footer: {
            Text("Preferences in Settings apply across all connected mail accounts and sync encrypted across your signed-in Mac and iOS devices.")
        }
    }
}

// MARK: - Composing Tab

private struct ComposingSettingsPane: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Form {
            ComposingSettingsSections(engine: engine)
        }
        .formStyle(.grouped)
    }
}

private struct ComposingSettingsSections: View {
    @Bindable var engine: SyncEngine
    @State private var signatureDraft: String = ""
    @State private var debounceTask: Task<Void, Never>?
    @State private var copiedShareId: String? = nil

    var body: some View {
        Section {
            Picker("Default Reply Action", selection: $engine.defaultReplyMode) {
                Text("Reply to Sender").tag("sender")
                Text("Reply All").tag("all")
            }

            Toggle("Quote Original Message in Replies", isOn: $engine.quoteOriginalOnReply)
        } header: {
            Text("Replies")
        } footer: {
            Text("Controls the toolbar Reply button and ⌘R shortcut. Both Reply and Reply All remain available in message context menus.")
        }

        Section {
            ZStack(alignment: .topLeading) {
                if signatureDraft.isEmpty {
                    Text("Optional signature appended to new messages and replies…")
                        .font(.system(size: 13))
                        .foregroundStyle(.tertiary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 8)
                        .allowsHitTesting(false)
                }

                TextEditor(text: $signatureDraft)
                    .font(.system(size: 13))
                    .scrollContentBackground(.hidden)
                    .padding(4)
                    .onChange(of: signatureDraft) { _, newValue in
                        debounceTask?.cancel()
                        debounceTask = Task {
                            try? await Task.sleep(for: .milliseconds(450))
                            guard !Task.isCancelled else { return }
                            if engine.defaultSignature != newValue {
                                engine.defaultSignature = newValue
                            }
                        }
                    }
            }
            .frame(minHeight: 96, maxHeight: 130)
        } header: {
            Text("Signature")
        }
        .onAppear {
            signatureDraft = engine.defaultSignature
        }
        .onChange(of: engine.defaultSignature) { _, syncedValue in
            if signatureDraft != syncedValue {
                signatureDraft = syncedValue
            }
        }
        .onDisappear {
            debounceTask?.cancel()
            if engine.defaultSignature != signatureDraft {
                engine.defaultSignature = signatureDraft
            }
        }

        if engine.fileSharingConfig.enabled {
            Section {
                HStack {
                    Text("Auto-Link Threshold")
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: engine.fileSharingConfig.thresholdBytes, countStyle: .file))
                        .foregroundStyle(.secondary)
                }

                HStack {
                    Text("Link Expiry")
                    Spacer()
                    Text("\(engine.fileSharingConfig.defaultTtlDays) days")
                        .foregroundStyle(.secondary)
                }

                if engine.sharedFiles.isEmpty {
                    Text("No active shared attachment links.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.sharedFiles) { share in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(share.filename)
                                    .font(.system(size: 13, weight: .medium))
                                    .lineLimit(1)
                                let sizeStr = ByteCountFormatter.string(fromByteCount: share.sizeBytes, countStyle: .file)
                                let expStr = share.parsedExpiresAt?.formatted(date: .abbreviated, time: .omitted) ?? share.expiresAt
                                Text("\(sizeStr) · \(share.downloadCount) downloads · Expires \(expStr)")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button(copiedShareId == share.id ? "Copied" : "Copy Link") {
                                #if os(macOS)
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(share.shareURL, forType: .string)
                                #else
                                UIPasteboard.general.string = share.shareURL
                                #endif
                                copiedShareId = share.id
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)

                            Button("Revoke", role: .destructive) {
                                Task { try? await engine.deleteFileShare(id: share.id) }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                Text("Large File Sharing")
            } footer: {
                Text("Attachments above the threshold upload to Cennad storage before sending and embed a secure download link.")
            }
            .task {
                await engine.refreshFileShares()
            }
        }
    }
}

// MARK: - Security & Active Sessions Tab

private struct SecuritySettingsPane: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Form {
            AccountOverviewSection(engine: engine)
            SecuritySettingsSections(engine: engine)
        }
        .formStyle(.grouped)
    }
}

private struct AccountOverviewSection: View {
    @Bindable var engine: SyncEngine
    #if os(iOS)
    @Environment(\.dismiss) private var dismiss
    #endif

    var body: some View {
        Section("Cennad Account") {
            if let user = engine.currentUser {
                LabeledContent("Signed in as") {
                    Text(user.email)
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                }

                LabeledContent("Sync Server") {
                    Text(engine.serverURLString)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .textSelection(.enabled)
                }

                LabeledContent("Connected Mailboxes") {
                    if engine.accounts.isEmpty {
                        Text("None")
                            .foregroundStyle(.secondary)
                    } else {
                        Text(engine.accounts.map(\.emailAddress).joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                }

                LabeledContent("Apple Contacts") {
                    switch engine.contactsAuthorizationState {
                    case .authorized, .limited:
                        Text("Active locally (\(engine.localContactsLoadedCount) with email · blind digests only)")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    case .notDetermined:
                        Button("Enable Contacts…") {
                            Task { await engine.requestContactsAccess() }
                        }
                        .controlSize(.small)
                    case .denied, .restricted:
                        Text("Disabled in System Settings")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack {
                    Spacer()
                    Button("Sign out of Cennad", role: .destructive) {
                        Task {
                            try? await engine.logoutAndRevoke()
                            #if os(iOS)
                            dismiss()
                            #endif
                        }
                    }
                }
            } else {
                Text("Not currently signed in to a Cennad account.")
                    .foregroundStyle(.secondary)
            }
        }

        Section {
            Picker("Backfill Classification Window", selection: $engine.backfillClassifyDays) {
                Text("Last 14 Days").tag(14)
                Text("Last 30 Days").tag(30)
                Text("Last 90 Days").tag(90)
                Text("Last 6 Months").tag(180)
                Text("Last Year").tag(365)
                Text("All Mail (No Limit)").tag(0)
            }

            Picker("Local Cache (This Device)", selection: $engine.localSyncWindowLimit) {
                #if os(iOS)
                Text("Latest 250 Messages").tag(250)
                Text("Latest 500 Messages (Default)").tag(500)
                Text("Latest 1,000 Messages").tag(1_000)
                Text("Latest 2,500 Messages").tag(2_500)
                #else
                Text("Latest 500 Messages").tag(500)
                Text("Latest 2,000 Messages (Default)").tag(2_000)
                Text("Latest 10,000 Messages").tag(10_000)
                Text("All Mail (Full Local Cache)").tag(0)
                #endif
            }

            Picker("Download Attachments (This Device)", selection: $engine.attachmentCacheMode) {
                Text("On Demand").tag("on_demand")
                Text("Recent Messages").tag("recent")
                Text("All Messages").tag("all")
            }

            LabeledContent("Local Storage") {
                HStack(spacing: 8) {
                    let totalBytes = engine.localStorageStats.databaseBytes + engine.localStorageStats.attachmentBytes
                    Text(
                        "\(ByteCountFormatter.string(fromByteCount: totalBytes, countStyle: .file)) · \(engine.localStorageStats.cachedBodyCount) bodies · \(engine.localStorageStats.cachedAttachmentCount) files"
                    )
                    .font(.footnote)
                    .foregroundStyle(.secondary)

                    Button("Clear Cache") {
                        Task { await engine.clearLocalContentCache() }
                    }
                    .controlSize(.small)
                }
            }
            .task {
                engine.refreshLocalStorageStats()
            }

            ForEach(engine.accounts.filter { $0.status == "active" }) { acc in
                LabeledContent(acc.label) {
                    if acc.backfillStatus == "running" {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Text(
                                acc.backfillPendingCount > 0
                                    ? "Backfilling (\(acc.backfillPendingCount) left)…"
                                    : "Backfilling…"
                            )
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        }
                    } else {
                        Button(
                            acc.backfillStatus == "awaiting_confirmation" && acc.backfillPendingCount > 0
                                ? "Backfill Older (\(acc.backfillPendingCount))"
                                : "Backfill Older Mail"
                        ) {
                            Task { try? await engine.triggerAccountBackfill(accountId: acc.id) }
                        }
                        .controlSize(.small)
                    }
                }
            }
        } header: {
            Text("Mailbox Sync & Sorting")
        } footer: {
            Text("Caps automatic category classification when importing mailbox history (default: 90 days). Messages older than this window are indexed headers-only without transferring bodies or running remote AI, while Local Cache controls how many messages stay synced on this device.")
        }
    }
}

// MARK: - AI Sorting Tab (Synced Encrypted LLM Configuration)

private struct AISortingSettingsPane: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        Form {
            AISortingSettingsSections(engine: engine)
        }
        .formStyle(.grouped)
    }
}

private struct AISortingSettingsSections: View {
    @Bindable var engine: SyncEngine

    @State private var mode: String = "on_device"
    @State private var provider: String = "openai_compatible"
    @State private var baseUrl: String = ""
    @State private var model: String = ""
    @State private var embeddingModel: String = ""
    @State private var apiKeyDraft: String = ""
    @State private var isSaving: Bool = false
    @State private var isTesting: Bool = false
    @State private var statusMessage: String?
    @State private var statusIsSuccess: Bool = false
    @State private var didLoadInitial: Bool = false
    @State private var globalContextDraft: String = ""
    @State private var globalContextDebounce: Task<Void, Never>?
    @State private var globalContextSavedFlash: Bool = false
    @FocusState private var isGlobalContextFocused: Bool

    private var defaultBaseUrlPlaceholder: String {
        provider == "anthropic" ? "https://api.anthropic.com/v1" : "https://api.openai.com/v1"
    }

    private var defaultModelPlaceholder: String {
        provider == "anthropic" ? "claude-haiku-4-5" : "gpt-4o-mini"
    }

    var body: some View {
        Section {
            Picker("Classification Mode", selection: $mode) {
                if engine.llmSettings.serverLlmAvailable {
                    Text("Server AI (Built-In)").tag("server_default")
                }

                Text("On-Device (Apple Intelligence)").tag("on_device")
                Text("Custom Provider (Synced)").tag("custom")
                Text("Off (Local Rules Only)").tag("disabled")
            }
            .onChange(of: mode) { _, newMode in
                guard didLoadInitial, newMode != engine.llmSettings.mode else { return }
                statusMessage = nil
                if newMode != "custom" {
                    Task { await saveModeImmediately(newMode) }
                }
            }

            if mode != "disabled" {
                let availability = engine.onDeviceAIAvailability
                if mode == "on_device" || availability.isAvailable {
                    Label(
                        mode == "on_device"
                            ? availability.statusSummary
                            : {
                                #if os(macOS)
                                return "Apple Intelligence is ready — this Mac automatically sorts backlog mail in the background."
                                #else
                                return "Apple Intelligence is available on this device for manual sorting."
                                #endif
                            }(),
                        systemImage: availability.isAvailable ? "apple.intelligence" : "info.circle"
                    )
                    .font(.footnote)
                    .foregroundStyle(availability.isAvailable ? .green : .orange)
                }

                if availability.isAvailable {
                    Button {
                        Task { await engine.runOnDeviceTriageIfNeeded(force: true) }
                    } label: {
                        HStack(spacing: 8) {
                            if engine.isRunningOnDeviceTriage {
                                ProgressView()
                                    .controlSize(.small)
                            }
                            Text(
                                engine.isRunningOnDeviceTriage
                                    ? (engine.onDeviceTriagePendingCount > 0
                                        ? "Sorting Pending Mail (\(engine.onDeviceTriagePendingCount) left)…"
                                        : "Sorting Pending Mail…")
                                    : "Sort Pending Mail Now"
                            )
                        }
                    }
                    .disabled(engine.isRunningOnDeviceTriage)

                    Button {
                        Task { _ = try? await engine.requeueAndResortExistingMail(includeAlreadySorted: true) }
                    } label: {
                        Text("Re-Sort Existing Inbox Mail")
                    }
                    .disabled(engine.isRunningOnDeviceTriage)
                }
            }

        } header: {
            Text("AI Sorting")
        } footer: {
            if engine.llmSettings.serverLlmAvailable {
                Text("Incoming mail uses your selected mode (Server AI, On-Device, or Custom Provider). Whenever Apple Intelligence is available on this Mac or iPhone, historical backlog mail is also sorted locally at zero cost.")
            } else {
                Text("On-Device uses Apple Intelligence locally on this Mac or iPhone with zero external AI calls, and Custom Provider encrypts your own API key in your Cennad vault. Historical backlog mail is automatically sorted locally whenever Apple Intelligence is available.")
            }
        }
        .onAppear {
            loadFromEngine()
            globalContextDraft = engine.globalTriageContext
            didLoadInitial = true
        }
        .onChange(of: engine.llmSettings) { _, _ in
            loadFromEngine()
        }
        .onChange(of: engine.globalTriageContext) { _, syncedValue in
            if !isGlobalContextFocused && globalContextDraft != syncedValue {
                globalContextDraft = syncedValue
            }
        }
        .onDisappear {
            globalContextDebounce?.cancel()
            flushGlobalContextSave()
        }

        Section {
            VStack(alignment: .leading, spacing: 8) {
                ZStack(alignment: .topLeading) {
                    if globalContextDraft.isEmpty {
                        Text("Optional context applied to every account (e.g. your role, recurring automated senders to treat as routine, or what counts as urgent for you)…")
                            .font(.system(size: 13))
                            .foregroundStyle(.tertiary)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 8)
                            .allowsHitTesting(false)
                    }

                    TextEditor(text: $globalContextDraft)
                        .font(.system(size: 13))
                        .scrollContentBackground(.hidden)
                        .focused($isGlobalContextFocused)
                        .padding(2)
                        .onChange(of: globalContextDraft) { _, newValue in
                            if newValue.count > 1500 {
                                globalContextDraft = String(newValue.prefix(1500))
                                return
                            }
                            globalContextSavedFlash = false
                        }
                }
                .frame(minHeight: 88, maxHeight: 140)

                HStack(spacing: 10) {
                    Text("\(globalContextDraft.count)/1500")
                        .font(.caption)
                        .monospacedDigit()
                        .foregroundStyle(.secondary)

                    if globalContextSavedFlash {
                        Label("Saved", systemImage: "checkmark.circle.fill")
                            .font(.caption)
                            .foregroundStyle(.green)
                    }

                    Spacer()

                    if !globalContextDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Button("Clear") {
                            globalContextDebounce?.cancel()
                            globalContextDraft = ""
                            engine.globalTriageContext = ""
                            globalContextSavedFlash = true
                        }
                        .controlSize(.small)
                    }

                    let hasUnsavedChanges = globalContextDraft.trimmingCharacters(in: .whitespacesAndNewlines) != engine.globalTriageContext
                    Button("Save") {
                        globalContextDebounce?.cancel()
                        flushGlobalContextSave(showFlash: true)
                        isGlobalContextFocused = false
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!hasUnsavedChanges)
                }
            }
            .padding(.vertical, 2)
        } header: {
            Text("Global AI Context")
        } footer: {
            Text("Applied across every connected mail account alongside any per-account context. Encrypted and synced across your signed-in devices.")
        }

        if mode == "custom" {
            Section {
                Picker("API Format", selection: $provider) {
                    Text("OpenAI-Compatible (/chat/completions)").tag("openai_compatible")
                    Text("Anthropic (/messages)").tag("anthropic")
                }
                .onChange(of: provider) { _, newProv in
                    if newProv == "anthropic" && (baseUrl.isEmpty || baseUrl == "https://api.openai.com/v1") {
                        baseUrl = "https://api.anthropic.com/v1"
                    } else if newProv == "openai_compatible" && baseUrl == "https://api.anthropic.com/v1" {
                        baseUrl = "https://api.openai.com/v1"
                    }
                }

                TextField("Base URL", text: $baseUrl, prompt: Text(defaultBaseUrlPlaceholder))
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif

                TextField("Model", text: $model, prompt: Text(defaultModelPlaceholder))
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif

                if provider == "openai_compatible" {
                    TextField(
                        "Embedding Model (Optional)",
                        text: $embeddingModel,
                        prompt: Text("e.g. text-embedding-3-small (or leave blank)")
                    )
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                }

                SecureField(
                    "API Key",
                    text: $apiKeyDraft,
                    prompt: Text(
                        engine.llmSettings.hasApiKey
                            ? "Saved in Vault (\(engine.llmSettings.apiKeyHint ?? "••••")) — leave blank to keep"
                            : "Paste API key"
                    )
                )

                if engine.llmSettings.hasApiKey {
                    HStack {
                        Text("Stored key: \(engine.llmSettings.apiKeyHint ?? "Saved")")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("Clear Saved Key", role: .destructive) {
                            Task { await clearSavedKey() }
                        }
                        .controlSize(.small)
                    }
                }

                if let statusMessage {
                    Text(statusMessage)
                        .font(.system(size: 12.5))
                        .foregroundStyle(statusIsSuccess ? .green : .red)
                        .textSelection(.enabled)
                }

                HStack(spacing: 10) {
                    Button(isTesting ? "Testing…" : "Test Connection") {
                        Task { await runConnectionTest() }
                    }
                    .disabled(isTesting || isSaving || (!engine.llmSettings.hasApiKey && apiKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty))

                    Spacer()

                    Button(isSaving ? "Saving…" : "Save & Sync") {
                        Task { await saveCustomSettings() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isSaving || isTesting)
                }
            } header: {
                Text("Custom Provider Endpoint")
            } footer: {
                Text("Supports any public HTTPS endpoint speaking the OpenAI Chat Completions or Anthropic Messages API format.")
            }
        }
    }

    private func loadFromEngine() {
        let s = engine.llmSettings
        mode = (s.mode == "server_default" && !s.serverLlmAvailable) ? "on_device" : s.mode
        provider = s.provider
        baseUrl = s.baseUrl
        model = s.model
        embeddingModel = s.embeddingModel
    }

    private func flushGlobalContextSave(showFlash: Bool = false) {
        let trimmed = globalContextDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalized = trimmed.isEmpty ? "" : String(trimmed.prefix(1500))
        if engine.globalTriageContext != normalized {
            engine.globalTriageContext = normalized
            if showFlash {
                globalContextSavedFlash = true
            }
        } else if showFlash {
            globalContextSavedFlash = true
        }
    }

    private func saveModeImmediately(_ newMode: String) async {
        do {
            try await engine.updateLLMSettings(UpdateLLMSettingsPayload(mode: newMode))
            statusIsSuccess = true
            statusMessage = nil
        } catch {
            statusIsSuccess = false
            statusMessage = error.localizedDescription
        }
    }

    private func saveCustomSettings() async {
        isSaving = true
        statusMessage = nil
        defer { isSaving = false }

        let trimmedKey = apiKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveUrl = baseUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultBaseUrlPlaceholder
            : baseUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveModel = model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultModelPlaceholder
            : model.trimmingCharacters(in: .whitespacesAndNewlines)

        do {
            try await engine.updateLLMSettings(
                UpdateLLMSettingsPayload(
                    mode: "custom",
                    provider: provider,
                    baseUrl: effectiveUrl,
                    model: effectiveModel,
                    embeddingModel: provider == "openai_compatible" ? embeddingModel.trimmingCharacters(in: .whitespacesAndNewlines) : "",
                    apiKey: trimmedKey.isEmpty ? nil : trimmedKey
                )
            )
            baseUrl = effectiveUrl
            model = effectiveModel
            apiKeyDraft = ""
            statusIsSuccess = true
            statusMessage = "Saved and synced across your devices."
        } catch {
            statusIsSuccess = false
            statusMessage = error.localizedDescription
        }
    }

    private func clearSavedKey() async {
        isSaving = true
        statusMessage = nil
        defer { isSaving = false }
        do {
            try await engine.updateLLMSettings(UpdateLLMSettingsPayload(clearApiKey: true))
            apiKeyDraft = ""
            statusIsSuccess = true
            statusMessage = "Cleared saved API key."
        } catch {
            statusIsSuccess = false
            statusMessage = error.localizedDescription
        }
    }

    private func runConnectionTest() async {
        isTesting = true
        statusMessage = nil
        defer { isTesting = false }

        let trimmedKey = apiKeyDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveUrl = baseUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultBaseUrlPlaceholder
            : baseUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveModel = model.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? defaultModelPlaceholder
            : model.trimmingCharacters(in: .whitespacesAndNewlines)

        do {
            let res = try await engine.testLLMConnection(
                provider: provider,
                baseUrl: effectiveUrl,
                model: effectiveModel,
                apiKey: trimmedKey.isEmpty ? nil : trimmedKey
            )
            statusIsSuccess = true
            statusMessage = "Connected (\(res.model))."
        } catch {
            statusIsSuccess = false
            statusMessage = error.localizedDescription
        }
    }
}

private struct SecuritySettingsSections: View {
    @Bindable var engine: SyncEngine

    @State private var currentPassword: String = ""
    @State private var newPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var isUpdatingPassword: Bool = false
    @State private var passwordFeedback: String?
    @State private var passwordIsSuccess: Bool = false
    @State private var showDeleteAccountSheet: Bool = false
    @State private var deleteAccountPassword: String = ""
    @State private var isDeletingAccount: Bool = false
    @State private var deleteAccountError: String?
    @State private var showServerGuide: Bool = false

    private var canUpdatePassword: Bool {
        !isUpdatingPassword
            && !currentPassword.isEmpty
            && newPassword.count >= 10
            && newPassword == confirmPassword
    }

    var body: some View {
        if engine.isAuthenticated {
            Section {
                SecureField("Current Password", text: $currentPassword)
                SecureField("New Password (10+ characters)", text: $newPassword)
                SecureField("Confirm New Password", text: $confirmPassword)

                if let passwordFeedback {
                    Text(passwordFeedback)
                        .font(.system(size: 12.5))
                        .foregroundStyle(passwordIsSuccess ? .green : .red)
                        .textSelection(.enabled)
                }

                HStack {
                    Spacer()
                    Button(isUpdatingPassword ? "Updating…" : "Update Password") {
                        Task { await submitPasswordChange() }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canUpdatePassword)
                }
            } header: {
                Text("Change Cennad Password")
            } footer: {
                Text("Updating your password keeps this device signed in and immediately revokes all other signed-in devices.")
            }

            Section {
                if engine.activeSessions.isEmpty {
                    HStack {
                        ProgressView().controlSize(.small)
                        Text("Loading signed-in devices…")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    }
                } else {
                    ForEach(engine.activeSessions) { session in
                        HStack(spacing: 10) {
                            Image(systemName: session.hasPushToken ? "iphone" : "laptopcomputer")
                                .foregroundStyle(.secondary)
                                .frame(width: 20)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(session.deviceName)
                                        .font(.system(size: 13.5, weight: .medium))
                                    if session.isCurrent {
                                        Text("This Device")
                                            .font(.system(size: 10.5, weight: .semibold))
                                            .foregroundStyle(.green)
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 1)
                                            .background(Color.green.opacity(0.14), in: Capsule())
                                    }
                                    if session.hasPushToken {
                                        Text("Push Active")
                                            .font(.system(size: 10.5, weight: .medium))
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                if let lastUsed = session.lastUsedAt {
                                    Text("Last active: \(String(lastUsed.prefix(16)).replacingOccurrences(of: "T", with: " "))")
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(.secondary)
                                }
                            }

                            Spacer()

                            if !session.isCurrent {
                                Button("Revoke", role: .destructive) {
                                    Task { try? await engine.revokeSession(id: session.id) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                Text("Signed-In Devices")
            }
            .task {
                await engine.refreshSessions()
            }

            Section {
                Button("Delete Account…", role: .destructive) {
                    deleteAccountPassword = ""
                    deleteAccountError = nil
                    showDeleteAccountSheet = true
                }
            } header: {
                Text("Account Deletion")
            } footer: {
                Text("Permanently deletes your Cennad server account, synced metadata, triage rules, and playbook. Emails on your upstream IMAP mail provider are not deleted.")
            }
            .sheet(isPresented: $showDeleteAccountSheet) {
                DeleteAccountConfirmationSheet(
                    password: $deleteAccountPassword,
                    isDeleting: isDeletingAccount,
                    errorMessage: deleteAccountError,
                    onCancel: {
                        showDeleteAccountSheet = false
                    },
                    onConfirm: {
                        Task { await submitAccountDeletion() }
                    }
                )
            }
        } else {
            Section("Security") {
                Text("Sign in to your Cennad account to change your password or manage active devices.")
                    .foregroundStyle(.secondary)
            }
        }

        Section("Privacy & Legal") {
            Button {
                showServerGuide = true
            } label: {
                Label("Self-Hosted Server Setup Guide…", systemImage: "server.rack")
            }

            Link(destination: CennadApp.privacyPolicyURL) {
                Label("Privacy Policy", systemImage: "hand.raised")
            }
        }
        .sheet(isPresented: $showServerGuide) {
            ServerSetupGuideSheet()
        }
    }

    private func submitPasswordChange() async {
        isUpdatingPassword = true
        passwordFeedback = nil
        defer { isUpdatingPassword = false }

        do {
            try await engine.changePassword(currentPassword: currentPassword, newPassword: newPassword)
            currentPassword = ""
            newPassword = ""
            confirmPassword = ""
            passwordIsSuccess = true
            passwordFeedback = "Password updated. Other signed-in devices have been signed out."
        } catch {
            passwordIsSuccess = false
            passwordFeedback = error.localizedDescription
        }
    }

    private func submitAccountDeletion() async {
        isDeletingAccount = true
        deleteAccountError = nil
        defer { isDeletingAccount = false }

        do {
            try await engine.deleteAccount(password: deleteAccountPassword)
            deleteAccountPassword = ""
            showDeleteAccountSheet = false
        } catch {
            deleteAccountError = error.localizedDescription
        }
    }
}

private struct DeleteAccountConfirmationSheet: View {
    @Binding var password: String
    let isDeleting: Bool
    let errorMessage: String?
    let onCancel: () -> Void
    let onConfirm: () -> Void

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("This permanently deletes your Cennad account, synced metadata, triage playbook, blocking rules, and any active cloud file shares from the Cennad server, and clears local cached data on this device.")
                        .font(.system(size: 13))
                    Text("Emails stored on your upstream IMAP provider are left untouched.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                }

                Section("Confirm Password") {
                    SecureField("Current Cennad Password", text: $password)
                        .onSubmit {
                            if !isDeleting && !password.isEmpty {
                                onConfirm()
                            }
                        }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.system(size: 12.5))
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Delete Cennad Account")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                        .disabled(isDeleting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(isDeleting ? "Deleting…" : "Delete Permanently", role: .destructive, action: onConfirm)
                        .disabled(isDeleting || password.isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(width: 420, height: 320)
        #endif
    }
}

#if os(macOS)
private struct MCPAccessSettingsPane: View {
    @Bindable var engine: SyncEngine
    @State private var isAntigravityConfigured: Bool = MCPConfigInstaller.isSandboxed ? false : MCPConfigInstaller.isInstalled()
    @State private var hasMCPBinary: Bool = MCPConfigInstaller.isSandboxed ? false : FileManager.default.isExecutableFile(atPath: MCPConfigInstaller.defaultBinaryURL.path)
    @State private var configStatusMessage: String? = nil

    private static let outcomeColorMap: [String: Color] = [
        "allowed": .green,
        "approved_once": .blue,
        "approved_by_grant": .teal,
        "approved_thread": .teal,
        "approved_approveThread": .teal,
        "approved_sender_15m": .teal,
        "approved_approveSender15m": .teal,
        "draft_created": .indigo,
        "denied": .red,
        "excluded": .orange,
        "disabled": .secondary,
        "error": .red
    ]

    private static let outcomeLabelMap: [String: String] = [
        "allowed": "Allowed",
        "approved_once": "Approved Once",
        "approved_by_grant": "Approved (Grant)",
        "approved_thread": "Approved (Thread)",
        "approved_approveThread": "Approved (Thread)",
        "approved_sender_15m": "Approved (Sender 15m)",
        "approved_approveSender15m": "Approved (Sender 15m)",
        "draft_created": "Draft Created",
        "denied": "Denied",
        "excluded": "Excluded",
        "disabled": "Disabled",
        "error": "Error"
    ]

    var body: some View {
        Form {
            Section {
                Toggle("Enable Local MCP Server for AI Assistants", isOn: $engine.mcpSettings.enabled)

                HStack {
                    Text("Socket Status")
                    Spacer()
                    HStack(spacing: 6) {
                        Circle()
                            .fill(engine.mcpServerRunning ? Color.green : Color.secondary.opacity(0.4))
                            .frame(width: 8, height: 8)
                        Text(engine.mcpServerRunning ? "Listening on mcp.sock" : "Stopped")
                            .font(.system(size: 12.5))
                            .foregroundStyle(engine.mcpServerRunning ? .primary : .secondary)
                    }
                }

                Picker("Approval Policy", selection: $engine.mcpSettings.mode) {
                    Text("Search Metadata Automatically, Ask Before Reading Bodies").tag(MCPAccessMode.searchAutoReadAsks)
                    Text("Always Ask Before Searching or Reading").tag(MCPAccessMode.alwaysAsk)
                }

                Toggle("Exclude Quarantine (Junk & Phishing)", isOn: $engine.mcpSettings.excludeQuarantine)
                Toggle("Exclude Security & 2FA Emails", isOn: $engine.mcpSettings.excludeSecurity)
                Toggle("Allow Live Server IMAP Search Fallback", isOn: $engine.mcpSettings.allowServerSearchFallback)

                HStack {
                    Text("Active 15-Minute Approvals")
                    Spacer()
                    Text("\(engine.mcpActiveGrantCount)")
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                    if engine.mcpActiveGrantCount > 0 {
                        Button("Revoke All") {
                            engine.revokeAllMCPGrants()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            } header: {
                Text("AI Assistant Access")
            } footer: {
                Text("MCP tools can search metadata, read approved emails/attachments, and create approved drafts. Sending, deleting, or moving mail is strictly disabled.")
            }

            Section {
                if MCPConfigInstaller.isSandboxed {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text("Active Socket Path")
                                .font(.system(size: 12.5, weight: .medium))
                            Spacer()
                            Button("Copy") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(MCPConfigInstaller.defaultSocketURL.path, forType: .string)
                                configStatusMessage = "Copied MCP socket path to clipboard."
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        Text(MCPConfigInstaller.defaultSocketURL.path)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }

                    HStack(spacing: 10) {
                        Button("Copy Antigravity JSON") {
                            let socketArg = MCPConfigInstaller.bundledBinaryURL != nil ? "" : MCPConfigInstaller.defaultSocketURL.path
                            let snippet = MCPConfigInstaller.antigravityConfigSnippet(
                                binaryPath: MCPConfigInstaller.preferredBinaryURL.path,
                                socketPath: socketArg
                            )
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(snippet, forType: .string)
                            configStatusMessage = "Copied Antigravity mcpServers snippet to clipboard."
                        }
                        .buttonStyle(.bordered)

                        Button("Update mcp_config.json…") {
                            chooseAndUpdateMCPConfig()
                        }
                        .buttonStyle(.borderedProminent)

                        Spacer()
                    }
                } else {
                    HStack {
                        Text("Antigravity Config (~/.gemini/config/mcp_config.json)")
                        Spacer()
                        Text(isAntigravityConfigured ? "Connected" : "Not Connected")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(isAntigravityConfigured ? Color.green : Color.secondary)
                    }

                    HStack {
                        Text("cennad-mcp Helper Binary")
                        Spacer()
                        Text(hasMCPBinary ? "Installed" : "Missing")
                            .font(.system(size: 12))
                            .foregroundStyle(hasMCPBinary ? Color.secondary : Color.orange)
                    }

                    HStack {
                        if isAntigravityConfigured {
                            Button("Disconnect Google Antigravity", role: .destructive) {
                                do {
                                    try MCPConfigInstaller.uninstall()
                                    isAntigravityConfigured = false
                                    configStatusMessage = "Removed Cennad from Antigravity's mcp_config.json."
                                } catch {
                                    configStatusMessage = error.localizedDescription
                                }
                            }
                            .buttonStyle(.bordered)
                        } else {
                            Button("Connect Google Antigravity") {
                                do {
                                    try MCPConfigInstaller.install()
                                    isAntigravityConfigured = true
                                    configStatusMessage = "Added Cennad to Antigravity's mcp_config.json."
                                } catch {
                                    configStatusMessage = error.localizedDescription
                                }
                            }
                            .buttonStyle(.borderedProminent)
                        }

                        Spacer()
                    }

                    if !hasMCPBinary {
                        Text("Helper binary not found at \(MCPConfigInstaller.defaultBinaryURL.path). Build `cennad-mcp` from CennadCore and copy it there.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.orange)
                            .textSelection(.enabled)
                    }
                }

                if let msg = configStatusMessage {
                    Text(msg)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("Google Antigravity")
            }

            Section {
                if engine.mcpAuditEntries.isEmpty {
                    Text("No AI search or read activity recorded yet.")
                        .font(.system(size: 12.5))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.mcpAuditEntries.prefix(30)) { entry in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(entry.toolName)
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                Text(Self.outcomeLabelMap[entry.outcome] ?? entry.outcome)
                                    .font(.system(size: 10.5, weight: .semibold))
                                    .foregroundStyle(Self.outcomeColorMap[entry.outcome] ?? .secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 1)
                                    .background((Self.outcomeColorMap[entry.outcome] ?? .secondary).opacity(0.12), in: Capsule())
                                Spacer()
                                Text(entry.timestamp.formatted(date: .omitted, time: .shortened))
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                            Text(entry.summary)
                                .font(.system(size: 12))
                                .lineLimit(2)
                            if let reason = entry.reason, !reason.isEmpty {
                                Text("Reason: \(reason)")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                HStack {
                    Text("Recent Access Log")
                    Spacer()
                    if !engine.mcpAuditEntries.isEmpty {
                        Button("Clear Log") {
                            engine.clearMCPAuditLog()
                        }
                        .font(.system(size: 12))
                        .buttonStyle(.borderless)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .onAppear {
            if !MCPConfigInstaller.isSandboxed {
                isAntigravityConfigured = MCPConfigInstaller.isInstalled()
                hasMCPBinary = FileManager.default.isExecutableFile(atPath: MCPConfigInstaller.defaultBinaryURL.path)
            }
            engine.refreshMCPAuditLog()
        }
    }

    private func chooseAndUpdateMCPConfig() {
        let panel = NSOpenPanel()
        panel.title = "Select Antigravity mcp_config.json"
        panel.message = "Choose ~/.gemini/config/mcp_config.json to grant Cennad permission to update it."
        panel.showsHiddenFiles = true
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]
        panel.directoryURL = MCPConfigInstaller.defaultConfigURL.deletingLastPathComponent()

        guard panel.runModal() == .OK, let url = panel.url else { return }
        let scoped = url.startAccessingSecurityScopedResource()
        defer {
            if scoped { url.stopAccessingSecurityScopedResource() }
        }
        do {
            let socketArg: String? = MCPConfigInstaller.bundledBinaryURL != nil ? nil : MCPConfigInstaller.defaultSocketURL.path
            try MCPConfigInstaller.install(
                binaryPath: MCPConfigInstaller.preferredBinaryURL.path,
                socketPath: socketArg,
                configURL: url
            )
            isAntigravityConfigured = true
            configStatusMessage = "Updated \(url.lastPathComponent) with Cennad's sandboxed socket path."
        } catch {
            configStatusMessage = error.localizedDescription
        }
    }
}
#endif
