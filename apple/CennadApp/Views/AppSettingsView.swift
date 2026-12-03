import SwiftUI
import CennadCore

public struct AppSettingsView: View {
    @Bindable var engine: SyncEngine
    #if os(iOS)
    @Environment(\.dismiss) private var dismiss
    #endif

    public init(engine: SyncEngine) {
        self.engine = engine
    }

    public var body: some View {
        #if os(macOS)
        TabView {
            SecuritySettingsPane(engine: engine)
                .tabItem {
                    Label("Account", systemImage: "person.crop.circle")
                }

            ReadingSettingsPane(engine: engine)
                .tabItem {
                    Label("Reading", systemImage: "envelope.open")
                }

            AppearanceSettingsPane(engine: engine)
                .tabItem {
                    Label("Appearance", systemImage: "rectangle.split.3x1")
                }

            ComposingSettingsPane(engine: engine)
                .tabItem {
                    Label("Composing", systemImage: "square.and.pencil")
                }
        }
        .frame(width: 580, height: 520)
        #else
        NavigationStack {
            Form {
                AccountOverviewSection(engine: engine)
                ReadingSettingsSections(engine: engine)
                AppearanceSettingsSections(engine: engine)
                ComposingSettingsSections(engine: engine)
                SecuritySettingsSections(engine: engine)
            }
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
                        try? engine.logout()
                        #if os(iOS)
                        dismiss()
                        #endif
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
        } header: {
            Text("Mailbox Sync & Sorting")
        } footer: {
            Text("Caps automatic category classification when importing mailbox history (default: 90 days). Messages older than this window are still downloaded, verified, and stripped of trackers without running remote classification.")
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
        } else {
            Section("Security") {
                Text("Sign in to your Cennad account to change your password or manage active devices.")
                    .foregroundStyle(.secondary)
            }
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
}
