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
        .frame(width: 560, height: 470)
        #else
        NavigationStack {
            Form {
                ReadingSettingsSections(engine: engine)
                AppearanceSettingsSections(engine: engine)
                ComposingSettingsSections(engine: engine)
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
