import SwiftUI
import CennadCore

struct PrivacyDashboardView: View {
    @Bindable var engine: SyncEngine

    @State private var ruleType: String = "tracker_vendor"
    @State private var rulePattern: String = ""

    var body: some View {
        List {
            Section("Tracker Shield Telemetry") {
                LabeledContent("Total Spy Beacons & Trackers Stripped", value: "\(engine.privacyStats.totalBlocked)")
                    .font(.headline)

                ForEach(engine.privacyStats.byKind.keys.sorted(), id: \.self) { kind in
                    LabeledContent(kind.replacingOccurrences(of: "_", with: " ").capitalized, value: "\(engine.privacyStats.byKind[kind] ?? 0)")
                        .font(.subheadline)
                }
            }

            Section("Top Tracking Networks Detected") {
                if engine.privacyStats.topVendors.isEmpty {
                    Text("No tracking networks logged yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.privacyStats.topVendors) { item in
                        HStack {
                            Text(item.vendor)
                                .font(.subheadline.weight(.medium))
                            Spacer()
                            Text("\(item.count)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Button("Auto-Quarantine") {
                                Task {
                                    try? await engine.addBlockingRule(ruleType: "tracker_vendor", pattern: item.vendor)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }

            Section("Most Aggressive Tracking Senders") {
                if engine.privacyStats.topOffendingSenders.isEmpty {
                    Text("No offending sender domains logged yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.privacyStats.topOffendingSenders) { sender in
                        HStack {
                            Text(sender.senderDomain)
                                .font(.subheadline.monospaced())
                            Spacer()
                            Text("\(sender.count) tracker(s)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("Block Domain") {
                                Task {
                                    try? await engine.addBlockingRule(ruleType: "domain", pattern: sender.senderDomain)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                    }
                }
            }

            Section("Active Deterministic Blocking Rules") {
                HStack {
                    Picker("Type", selection: $ruleType) {
                        Text("Tracker Vendor").tag("tracker_vendor")
                        Text("Tracker Domain").tag("tracker_domain")
                        Text("Sender Domain").tag("domain")
                        Text("Sender Email").tag("sender")
                    }
                    TextField("Pattern (e.g. Instantly, try-appdevs.co)", text: $rulePattern)
                    Button("Add") {
                        Task {
                            try? await engine.addBlockingRule(ruleType: ruleType, pattern: rulePattern)
                            rulePattern = ""
                        }
                    }
                    .disabled(rulePattern.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                ForEach(engine.blockingRules) { rule in
                    HStack {
                        VStack(alignment: .leading) {
                            Text("\(rule.ruleType): \(rule.pattern)")
                                .font(.subheadline.monospaced())
                            Text("Action: \(rule.action)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            Task { try? await engine.removeBlockingRule(id: rule.id) }
                        } label: {
                            Image(systemName: "trash")
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }
        }
        .navigationTitle("Tracker Shield")
        .task {
            await engine.refreshPrivacyDashboard()
        }
    }
}
