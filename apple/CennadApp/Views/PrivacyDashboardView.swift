import SwiftUI
import CennadCore

/// Middle-column telemetry overview for Tracker Shield.
struct PrivacyDashboardView: View {
    @Bindable var engine: SyncEngine

    var body: some View {
        List {
            Section("Tracker Shield Summary") {
                HStack {
                    Label("Trackers Stripped", systemImage: "shield.lefthalf.filled")
                        .font(.system(size: 14, weight: .semibold))
                    Spacer()
                    Text("\(engine.privacyStats.totalBlocked)")
                        .font(.system(size: 16, weight: .bold, design: .rounded))
                        .foregroundStyle(.teal)
                }
                .padding(.vertical, 4)

                ForEach(engine.privacyStats.byKind.keys.sorted(), id: \.self) { kind in
                    HStack {
                        Text(Self.formattedTrackerKind(kind))
                            .font(.system(size: 13))
                        Spacer()
                        Text("\(engine.privacyStats.byKind[kind] ?? 0)")
                            .font(.system(size: 13).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Section("Top Tracking Networks") {
                if engine.privacyStats.topVendors.isEmpty {
                    Text("No spy pixels or link wrappers detected yet.")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.privacyStats.topVendors) { item in
                        HStack {
                            Text(item.vendor)
                                .font(.system(size: 13.5, weight: .medium))
                            Spacer()
                            Text("\(item.count)")
                                .font(.system(size: 12.5).monospacedDigit())
                                .foregroundStyle(.secondary)
                            Button("Quarantine") {
                                Task {
                                    try? await engine.addBlockingRule(ruleType: "tracker_vendor", pattern: item.vendor)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }

            Section("Most Aggressive Senders") {
                if engine.privacyStats.topOffendingSenders.isEmpty {
                    Text("No offending sender domains logged yet.")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(engine.privacyStats.topOffendingSenders) { sender in
                        HStack {
                            Text(sender.senderDomain)
                                .font(.system(size: 13).monospaced())
                                .lineLimit(1)
                            Spacer()
                            Text("\(sender.count)")
                                .font(.system(size: 12.5).monospacedDigit())
                                .foregroundStyle(.secondary)
                            Button("Block") {
                                Task {
                                    try? await engine.addBlockingRule(ruleType: "domain", pattern: sender.senderDomain)
                                }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
        }
        .navigationTitle("Tracker Shield")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
        .task {
            await engine.refreshPrivacyDashboard()
        }
    }

    private static func formattedTrackerKind(_ rawKind: String) -> String {
        switch rawKind {
        case "css_beacon": return "CSS Beacon"
        case "open_pixel": return "Open Pixel"
        case "click_wrapper": return "Click Wrapper"
        case "tracking_param": return "URL Tracking Parameters"
        default:
            let acronyms: Set<String> = ["css", "url", "html", "ip", "dns", "esp"]
            return rawKind
                .split(separator: "_")
                .map { word in
                    let lower = word.lowercased()
                    return acronyms.contains(lower) ? lower.uppercased() : lower.capitalized
                }
                .joined(separator: " ")
        }
    }
}

/// Spacious right-column Blocking Rules inspector for Tracker Shield.
struct PrivacyRulesDetailView: View {
    @Bindable var engine: SyncEngine

    @State private var ruleType: String = "tracker_vendor"
    @State private var rulePattern: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Deterministic Blocking Rules")
                    .font(.system(size: 20, weight: .semibold))
                Text("Matching messages are quarantined immediately before reaching your inbox.")
                    .font(.system(size: 14))
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 10) {
                Picker("Match Type", selection: $ruleType) {
                    Text("Tracker Vendor").tag("tracker_vendor")
                    Text("Tracker Domain").tag("tracker_domain")
                    Text("Sender Domain").tag("domain")
                    Text("Sender Address").tag("sender")
                }
                .labelsHidden()
                .frame(width: 170)

                TextField("", text: $rulePattern, prompt: Text("e.g. Instantly, Apollo, try-appdevs.co"))
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 14.5))

                Button("Add Rule") {
                    Task {
                        try? await engine.addBlockingRule(ruleType: ruleType, pattern: rulePattern)
                        rulePattern = ""
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(rulePattern.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            Divider()

            if engine.blockingRules.isEmpty {
                ContentUnavailableView(
                    "No Blocking Rules Yet",
                    systemImage: "shield.lefthalf.filled",
                    description: Text("Add a tracker vendor, tracker domain, or sender rule above, or block directly from any message's origin inspector.")
                )
                .padding(.vertical, 32)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
            } else {
                List {
                    ForEach(engine.blockingRules) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(rule.pattern)
                                    .font(.system(size: 14.5, weight: .medium, design: .monospaced))
                                Text("\(rule.ruleType.replacingOccurrences(of: "_", with: " ").capitalized) · \(rule.action.capitalized)")
                                    .font(.system(size: 13))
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
                        .padding(.vertical, 4)
                    }
                }
                .listStyle(.inset)
            }
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }
}
