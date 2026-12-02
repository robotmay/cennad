import SwiftUI
import CennadCore

struct TriageStudioView: View {
    @Bindable var engine: SyncEngine

    @State private var newCatName: String = ""
    @State private var newCatIcon: String = "folder"
    @State private var newCatPolicy: String = "silent_badge"
    @State private var newCatPrompt: String = ""

    @State private var playbookDraft: String = ""
    @State private var statusMessage: String?

    var body: some View {
        Form {
            Section("Categories & AI Routing") {
                ForEach(engine.categories) { cat in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Label(cat.name, systemImage: cat.icon)
                                .font(.subheadline.weight(.semibold))
                            Spacer()
                            Text(cat.notifyPolicy)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Text(cat.aiDescription)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                }
            }

            Section("Add Custom Category") {
                TextField("Category Name (e.g. Photography Clients)", text: $newCatName)
                TextField("SF Symbol Icon (e.g. camera, hammer, doc.text)", text: $newCatIcon)
                Picker("Notifications", selection: $newCatPolicy) {
                    Text("Immediate Push").tag("push")
                    Text("Silent Badge").tag("silent_badge")
                    Text("Silent").tag("none")
                }
                TextField("AI Routing Rule (1–2 sentences describing what belongs here)", text: $newCatPrompt, axis: .vertical)
                    .lineLimit(2...4)

                Button("Create Category") {
                    Task {
                        let payload = CennadAPIClient.CreateCategoryPayload(
                            name: newCatName,
                            icon: newCatIcon,
                            color: "indigo",
                            aiDescription: newCatPrompt,
                            notifyPolicy: newCatPolicy
                        )
                        do {
                            try await engine.createCustomCategory(payload)
                            newCatName = ""
                            newCatPrompt = ""
                            statusMessage = "Category created."
                        } catch {
                            statusMessage = error.localizedDescription
                        }
                    }
                }
                .disabled(newCatName.trimmingCharacters(in: .whitespaces).isEmpty || newCatPrompt.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            Section("Personal Triage Playbook (Self-Written AI Context)") {
                if let pb = engine.playbook {
                    Text("Version \(pb.version) · \(pb.distilledByModel ?? "custom") · \(pb.overridesSinceDistill) manual override(s) since last distill")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                TextEditor(text: $playbookDraft)
                    .font(.system(.caption, design: .monospaced))
                    .frame(minHeight: 160)

                HStack {
                    Button("Save Playbook Edits") {
                        Task {
                            do {
                                try await engine.savePlaybook(markdown: playbookDraft)
                                statusMessage = "Playbook saved."
                            } catch {
                                statusMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(playbookDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Spacer()

                    Button("Re-Distill with AI") {
                        Task {
                            do {
                                try await engine.redistillPlaybook()
                                playbookDraft = engine.playbook?.markdown ?? ""
                                statusMessage = "Playbook re-distilled."
                            } catch {
                                statusMessage = error.localizedDescription
                            }
                        }
                    }
                }
            }

            if let statusMessage {
                Section {
                    Text(statusMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Triage Studio")
        .onAppear {
            playbookDraft = engine.playbook?.markdown ?? ""
        }
    }
}
