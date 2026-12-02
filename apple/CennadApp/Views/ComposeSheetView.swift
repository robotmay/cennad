import SwiftUI
import UniformTypeIdentifiers
import CennadCore

struct ComposeSheetView: View {
    @Bindable var engine: SyncEngine
    let replyTo: StoredMessage?

    @Environment(\.dismiss) private var dismiss

    @State private var selectedAccountId: String = ""
    @State private var toField: String = ""
    @State private var ccField: String = ""
    @State private var subject: String = ""
    @State private var bodyText: String = ""
    @State private var attachments: [CennadAPIClient.OutboundAttachmentPayload] = []
    @State private var attachmentNames: [String] = []
    @State private var showFileImporter: Bool = false
    @State private var isSending: Bool = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                if !engine.accounts.isEmpty {
                    Picker("From", selection: $selectedAccountId) {
                        ForEach(engine.accounts) { acc in
                            Text("\(acc.label) <\(acc.emailAddress)>").tag(acc.id)
                        }
                    }
                }

                TextField("To (comma separated)", text: $toField)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    #endif

                TextField("Cc", text: $ccField)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    #endif

                TextField("Subject", text: $subject)

                Section("Message") {
                    TextEditor(text: $bodyText)
                        .frame(minHeight: 200)
                        .font(.body)
                }

                Section("Attachments") {
                    ForEach(attachmentNames, id: \.self) { name in
                        Label(name, systemImage: "paperclip")
                            .font(.caption)
                    }
                    Button {
                        showFileImporter = true
                    } label: {
                        Label("Attach File", systemImage: "plus")
                    }
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(replyTo == nil ? "New Message" : "Reply")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task { await sendNow() }
                    } label: {
                        if isSending {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("Send", systemImage: "paperplane.fill")
                        }
                    }
                    .disabled(isSending || selectedAccountId.isEmpty || toField.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .fileImporter(
                isPresented: $showFileImporter,
                allowedContentTypes: [.item],
                allowsMultipleSelection: true
            ) { result in
                if case .success(let urls) = result {
                    for url in urls {
                        let gotAccess = url.startAccessingSecurityScopedResource()
                        defer { if gotAccess { url.stopAccessingSecurityScopedResource() } }
                        if let data = try? Data(contentsOf: url) {
                            let filename = url.lastPathComponent
                            attachments.append(
                                CennadAPIClient.OutboundAttachmentPayload(
                                    filename: filename,
                                    contentType: "application/octet-stream",
                                    data: data
                                )
                            )
                            attachmentNames.append(filename)
                        }
                    }
                }
            }
            .onAppear(perform: populateDefaults)
        }
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 460)
        #endif
    }

    private func populateDefaults() {
        if let reply = replyTo {
            selectedAccountId = reply.accountId
            toField = reply.fromAddress
            if reply.subject.lowercased().hasPrefix("re:") {
                subject = reply.subject
            } else {
                subject = "Re: \(reply.subject)"
            }
            let quoted = (reply.textPlain ?? reply.preview)
                .components(separatedBy: .newlines)
                .map { "> \($0)" }
                .joined(separator: "\n")
            bodyText = "\n\nOn \(reply.envelope?.dateRaw ?? "earlier"), \(reply.fromAddress) wrote:\n\(quoted)"
        } else if let first = engine.accounts.first {
            selectedAccountId = first.id
        }
    }

    private func sendNow() async {
        isSending = true
        errorMessage = nil
        defer { isSending = false }

        let toList = toField.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let ccList = ccField.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }

        let payload = CennadAPIClient.SendEmailPayload(
            accountId: selectedAccountId,
            to: toList,
            cc: ccList,
            subject: subject,
            textBody: bodyText,
            inReplyTo: replyTo?.threadKey,
            references: replyTo?.threadKey.map { [$0] } ?? [],
            attachments: attachments
        )

        do {
            try await engine.sendOutboundEmail(payload)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
