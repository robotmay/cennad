import SwiftUI
import CennadCore

enum TriageStudioItem: Hashable {
    case newCategory
    case category(String)   // category.id
    case playbook
}

/// Middle-column navigator for Triage Studio: lists all built-in + custom categories,
/// a "+ New Category" row, and the Personal Triage Playbook item.
struct TriageStudioListView: View {
    @Bindable var engine: SyncEngine
    @Binding var selectedItem: TriageStudioItem?

    var body: some View {
        List(selection: $selectedItem) {
            Section("Categories") {
                ForEach(engine.categories) { cat in
                    HStack(spacing: 10) {
                        Image(systemName: cat.icon)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(CategoryPalette.swiftUIColor(for: cat.color))
                            .frame(width: 24, height: 24)
                            .background(CategoryPalette.swiftUIColor(for: cat.color).opacity(0.14), in: RoundedRectangle(cornerRadius: 6))

                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(cat.name)
                                    .font(.system(size: 13.5, weight: .medium))
                                if cat.isSystem {
                                    Text("Built-in")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 5)
                                        .padding(.vertical, 1)
                                        .background(.quaternary.opacity(0.6), in: Capsule())
                                }
                            }
                            Text(cat.aiDescription)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                    }
                    .padding(.vertical, 4)
                    .tag(TriageStudioItem.category(cat.id))
                }

                Label("New Custom Category…", systemImage: "plus.circle.fill")
                    .font(.system(size: 13.5, weight: .medium))
                    .foregroundStyle(Color.accentColor)
                    .padding(.vertical, 4)
                    .tag(TriageStudioItem.newCategory)
            }

            Section("Sorting Guide") {
                VStack(alignment: .leading, spacing: 3) {
                    Label("Inbox Sorting Guide", systemImage: "doc.text.magnifyingglass")
                        .font(.system(size: 13.5, weight: .medium))
                    Text(playbookSubtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
                .tag(TriageStudioItem.playbook)
            }
        }
        .navigationTitle("Sorting & Rules")
        #if os(iOS)
        .navigationBarTitleDisplayMode(.inline)
        #endif
    }

    private var playbookSubtitle: String {
        if let pb = engine.playbook {
            return "Revision \(pb.version) · \(pb.overridesSinceDistill) update(s) since last rebuild"
        }
        return "Plain-English rules guiding how incoming mail is sorted"
    }
}

/// Spacious right-column detail inspector for creating/editing categories and editing the Playbook.
struct TriageStudioDetailView: View {
    @Bindable var engine: SyncEngine
    @Binding var selectedItem: TriageStudioItem?

    var body: some View {
        switch selectedItem ?? .newCategory {
        case .newCategory:
            CategoryEditorDetailPane(
                engine: engine,
                existingCategory: nil,
                onCreatedOrDeleted: { newCatId in
                    if let newCatId {
                        selectedItem = .category(newCatId)
                    } else {
                        selectedItem = .newCategory
                    }
                }
            )
        case .category(let id):
            if let cat = engine.categories.first(where: { $0.id == id }) {
                CategoryEditorDetailPane(
                    engine: engine,
                    existingCategory: cat,
                    onCreatedOrDeleted: { nextId in
                        selectedItem = nextId.map { .category($0) } ?? .newCategory
                    }
                )
                .id(cat.id)
            } else {
                CategoryEditorDetailPane(
                    engine: engine,
                    existingCategory: nil,
                    onCreatedOrDeleted: { _ in }
                )
            }
        case .playbook:
            PlaybookEditorDetailPane(engine: engine)
        }
    }
}

// MARK: - Spacious Category Creator & Inspector

private struct CategoryEditorDetailPane: View {
    @Bindable var engine: SyncEngine
    let existingCategory: CategoryRecord?
    let onCreatedOrDeleted: (String?) -> Void

    @State private var name: String = ""
    @State private var selectedIcon: String = "folder"
    @State private var selectedColor: String = "indigo"
    @State private var notifyPolicy: String = "silent_badge"
    @State private var aiDescription: String = ""
    @State private var busy: Bool = false
    @State private var statusBanner: (text: String, isError: Bool)?

    private var isEditing: Bool { existingCategory != nil }

    private static let iconChoices = [
        "folder", "camera", "cart", "shippingbox",
        "creditcard", "hammer", "terminal", "server.rack",
        "person.2", "briefcase", "building.2", "doc.text",
        "calendar", "airplane", "sparkles", "tag"
    ]

    private static let notificationOptions: [(value: String, label: String, icon: String)] = [
        ("push", "Immediate Push", "bell.badge"),
        ("silent_badge", "Silent Badge", "app.badge"),
        ("none", "Silent", "bell.slash")
    ]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                // Header + Live Badge Preview
                HStack(spacing: 14) {
                    Image(systemName: selectedIcon)
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(CategoryPalette.swiftUIColor(for: selectedColor))
                        .frame(width: 48, height: 48)
                        .background(
                            CategoryPalette.swiftUIColor(for: selectedColor).opacity(0.15),
                            in: RoundedRectangle(cornerRadius: 12)
                        )

                    VStack(alignment: .leading, spacing: 4) {
                        Text(name.trimmingCharacters(in: .whitespaces).isEmpty ? (isEditing ? "Category" : "New Custom Category") : name)
                            .font(.system(size: 20, weight: .semibold))
                        Text(isEditing
                             ? (existingCategory?.isSystem == true ? "Built-in category — customize notifications and sorting criteria" : "Custom category")
                             : "Define a custom inbox category and describe what belongs inside.")
                            .font(.system(size: 14))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                Divider()

                // Category Name
                VStack(alignment: .leading, spacing: 8) {
                    Text("Category Name")
                        .font(.system(size: 14, weight: .semibold))
                    TextField("", text: $name, prompt: Text("e.g. Travel, Orders, Dev Alerts"))
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 14.5))
                        .disabled(existingCategory?.isSystem == true)
                }

                // Visual Icon Picker + Color Swatches side-by-side / stacked cleanly
                VStack(alignment: .leading, spacing: 10) {
                    Text("Icon")
                        .font(.system(size: 14, weight: .semibold))

                    LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 8), spacing: 8) {
                        ForEach(Self.iconChoices, id: \.self) { iconName in
                            let isSelected = (selectedIcon == iconName)
                            Button {
                                selectedIcon = iconName
                            } label: {
                                Image(systemName: iconName)
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(isSelected ? CategoryPalette.swiftUIColor(for: selectedColor) : .primary)
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 36)
                                    .background(
                                        isSelected
                                            ? CategoryPalette.swiftUIColor(for: selectedColor).opacity(0.18)
                                            : Color.secondary.opacity(0.08),
                                        in: RoundedRectangle(cornerRadius: 8)
                                    )
                                    .overlay {
                                        if isSelected {
                                            RoundedRectangle(cornerRadius: 8)
                                                .strokeBorder(CategoryPalette.swiftUIColor(for: selectedColor), lineWidth: 1.5)
                                        }
                                    }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                // Color Swatches (flush-left aligned with label)
                VStack(alignment: .leading, spacing: 10) {
                    Text("Accent Color")
                        .font(.system(size: 14, weight: .semibold))

                    HStack(spacing: 12) {
                        ForEach(CategoryPalette.colorNames, id: \.self) { colorKey in
                            let swatch = CategoryPalette.swiftUIColor(for: colorKey)
                            let isSelected = (selectedColor == colorKey)
                            Button {
                                selectedColor = colorKey
                            } label: {
                                Circle()
                                    .fill(swatch)
                                    .frame(width: 26, height: 26)
                                    .overlay {
                                        if isSelected {
                                            Circle()
                                                .strokeBorder(Color.primary, lineWidth: 2)
                                                .padding(-3)
                                        }
                                    }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                // Notification Policy (flush-left aligned with label & matching card grid)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Notifications")
                        .font(.system(size: 14, weight: .semibold))

                    HStack(spacing: 8) {
                        ForEach(Self.notificationOptions, id: \.value) { opt in
                            let isSelected = (notifyPolicy == opt.value)
                            let accent = CategoryPalette.swiftUIColor(for: selectedColor)
                            Button {
                                notifyPolicy = opt.value
                            } label: {
                                HStack(spacing: 7) {
                                    Image(systemName: opt.icon)
                                        .font(.system(size: 13, weight: .semibold))
                                        .foregroundStyle(isSelected ? accent : .secondary)
                                    Text(opt.label)
                                        .font(.system(size: 13.5, weight: isSelected ? .semibold : .regular))
                                        .foregroundStyle(.primary)
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 9)
                                .frame(maxWidth: .infinity)
                                .background(
                                    isSelected ? accent.opacity(0.16) : Color.secondary.opacity(0.08),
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

                // Category Sorting Criteria
                VStack(alignment: .leading, spacing: 6) {
                    Text("What Belongs Here")
                        .font(.system(size: 14, weight: .semibold))
                    Text("Describe in 1–2 plain-English sentences which emails belong in this category.")
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)

                    ZStack(alignment: .topLeading) {
                        if aiDescription.isEmpty {
                            Text("e.g. Flight confirmations, hotel bookings, train tickets, and trip itineraries.")
                                .font(.system(size: 14.5))
                                .foregroundStyle(.tertiary)
                                .padding(.horizontal, 10)
                                .padding(.vertical, 10)
                                .allowsHitTesting(false)
                        }

                        TextEditor(text: $aiDescription)
                            .font(.system(size: 14.5))
                            .scrollContentBackground(.hidden)
                            .padding(6)
                    }
                    .frame(minHeight: 105)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    .overlay {
                        RoundedRectangle(cornerRadius: 8)
                            .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
                    }
                }

                if let banner = statusBanner {
                    HStack(spacing: 8) {
                        Image(systemName: banner.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(banner.isError ? .red : .green)
                        Text(banner.text)
                            .font(.system(size: 13))
                            .foregroundStyle(banner.isError ? .red : .secondary)
                            .textSelection(.enabled)
                    }
                }

                Divider()

                // Action Bar
                HStack {
                    if let existing = existingCategory, !existing.isSystem {
                        Button("Delete Category", role: .destructive) {
                            Task { await deleteCurrent(existing.id) }
                        }
                        .disabled(busy)
                    }

                    Spacer()

                    Button(isEditing ? "Save Changes" : "Create Category") {
                        Task { await saveCategory() }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!canSave)
                }
            }
            .padding(28)
            .frame(maxWidth: 680, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear(perform: loadInitialValues)
    }

    private var canSave: Bool {
        !busy
            && !name.trimmingCharacters(in: .whitespaces).isEmpty
            && !aiDescription.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private func loadInitialValues() {
        guard let cat = existingCategory else { return }
        name = cat.name
        selectedIcon = cat.icon
        selectedColor = cat.color
        notifyPolicy = cat.notifyPolicy
        aiDescription = cat.aiDescription
    }

    private func saveCategory() async {
        busy = true
        statusBanner = nil
        defer { busy = false }

        let payload = CennadAPIClient.CreateCategoryPayload(
            name: name.trimmingCharacters(in: .whitespaces),
            icon: selectedIcon,
            color: selectedColor,
            aiDescription: aiDescription.trimmingCharacters(in: .whitespacesAndNewlines),
            notifyPolicy: notifyPolicy
        )

        do {
            if let existing = existingCategory {
                try await engine.updateCategory(categoryId: existing.id, payload: payload)
                statusBanner = ("Saved changes to \(payload.name).", false)
            } else {
                try await engine.createCustomCategory(payload)
                let created = engine.categories.first(where: { $0.name == payload.name })
                name = ""
                aiDescription = ""
                statusBanner = ("Category created.", false)
                if let created {
                    onCreatedOrDeleted(created.id)
                }
            }
        } catch {
            statusBanner = (error.localizedDescription, true)
        }
    }

    private func deleteCurrent(_ id: String) async {
        busy = true
        defer { busy = false }
        do {
            try await engine.removeCategory(categoryId: id)
            onCreatedOrDeleted(nil)
        } catch {
            statusBanner = (error.localizedDescription, true)
        }
    }
}

// MARK: - Spacious Playbook Editor

private struct PlaybookEditorDetailPane: View {
    @Bindable var engine: SyncEngine
    @State private var draft: String = ""
    @State private var lastSyncedText: String = ""
    @State private var busy: Bool = false
    @State private var statusBanner: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Inbox Sorting Guide")
                        .font(.system(size: 20, weight: .semibold))
                    Text("Plain-English sorting rules built from your category and priority choices. Edit freely anytime.")
                        .font(.system(size: 14))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let pb = engine.playbook {
                    Text("Revision \(pb.version)")
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(.quaternary.opacity(0.6), in: Capsule())
                }
            }

            TextEditor(text: $draft)
                .font(.system(size: 14.5, design: .monospaced))
                .scrollContentBackground(.hidden)
                .padding(10)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay {
                    RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(Color.secondary.opacity(0.22), lineWidth: 1)
                }

            HStack {
                Button("Rebuild Guide from History") {
                    Task {
                        busy = true
                        defer { busy = false }
                        do {
                            try await engine.redistillPlaybook()
                            draft = engine.playbook?.markdown ?? ""
                            lastSyncedText = draft
                            statusBanner = "Sorting guide updated."
                        } catch {
                            statusBanner = error.localizedDescription
                        }
                    }
                }
                .disabled(busy)

                if let statusBanner {
                    Text(statusBanner)
                        .font(.system(size: 13.5))
                        .foregroundStyle(.secondary)
                        .padding(.leading, 8)
                }

                Spacer()

                Button("Save Guide") {
                    Task {
                        busy = true
                        defer { busy = false }
                        do {
                            try await engine.savePlaybook(markdown: draft)
                            lastSyncedText = draft
                            statusBanner = "Sorting guide saved."
                        } catch {
                            statusBanner = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(busy || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear {
            let text = engine.playbook?.markdown ?? ""
            draft = text
            lastSyncedText = text
        }
        .onChange(of: engine.playbook?.version) { _, _ in
            if draft == lastSyncedText {
                let text = engine.playbook?.markdown ?? ""
                draft = text
                lastSyncedText = text
            }
        }
    }
}

// MARK: - Shared Category Palette Helper

enum CategoryPalette {
    static let colorNames = ["blue", "indigo", "teal", "green", "amber", "purple", "pink", "red"]

    static func swiftUIColor(for name: String) -> Color {
        switch name.lowercased() {
        case "indigo": return .indigo
        case "teal": return .teal
        case "green": return .green
        case "amber", "orange": return .orange
        case "purple": return .purple
        case "pink": return .pink
        case "red": return .red
        default: return .blue
        }
    }
}
