import SwiftUI
import CennadCore

struct AccountSetupView: View {
    @Bindable var engine: SyncEngine

    @State private var email: String = ""
    @State private var password: String = ""
    @State private var registerNew: Bool = false
    @State private var busy: Bool = false
    @State private var errorText: String?

    private var canSubmitAuth: Bool {
        !busy
            && SyncEngine.normalizedServerURL(engine.serverURLString) != nil
            && !email.trimmingCharacters(in: .whitespaces).isEmpty
            && password.count >= 10
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 6) {
                Text("Cennad")
                    .font(.largeTitle.weight(.semibold))
                Text(registerNew ? "Create your Cennad vault login" : "Sign in to your Cennad server")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 32)
            .padding(.bottom, 12)

            Form {
                Section {
                    TextField("Server URL", text: $engine.serverURLString, prompt: Text("https://mail.example.com"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif

                    Picker("Mode", selection: $registerNew) {
                        Text("Sign In").tag(false)
                        Text("Create Account").tag(true)
                    }
                    .pickerStyle(.segmented)
                } header: {
                    Text("Server")
                } footer: {
                    Text("Enter the address of your self-hosted Cennad server.")
                }

                Section("Cennad Login") {
                    TextField("Email", text: $email)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        #endif
                    SecureField("Password (10+ characters)", text: $password)
                        .onSubmit {
                            if canSubmitAuth {
                                Task { await submitAuth() }
                            }
                        }
                }

                if let errorText {
                    Section {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                            .font(.subheadline)
                            .textSelection(.enabled)
                    }
                }

                Section {
                    HStack {
                        Spacer()
                        Button {
                            Task { await submitAuth() }
                        } label: {
                            if busy {
                                HStack(spacing: 8) {
                                    ProgressView().controlSize(.small)
                                    Text("Connecting…")
                                }
                            } else {
                                Text(registerNew ? "Create Account" : "Sign In")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(!canSubmitAuth)
                    }
                }
            }
            .formStyle(.grouped)
            .frame(maxWidth: 480)

            Link("Privacy Policy", destination: CennadApp.privacyPolicyURL)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.bottom, 16)
        }
        .padding(.horizontal, 24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func submitAuth() async {
        busy = true
        errorText = nil
        defer { busy = false }
        do {
            try await engine.login(
                email: email.trimmingCharacters(in: .whitespaces),
                password: password,
                registerNew: registerNew
            )
        } catch {
            errorText = error.localizedDescription
        }
    }
}

struct MailAccountFormSheet: View {
    @Bindable var engine: SyncEngine
    let existingAccount: MailAccountRecord?

    @Environment(\.dismiss) private var dismiss

    @State private var label: String = ""
    @State private var imapEmail: String = ""
    @State private var imapPassword: String = ""
    @State private var imapHost: String = ""
    @State private var imapPort: Int = 993
    @State private var smtpHost: String = ""
    @State private var smtpPort: Int = 465
    @State private var identities: [MailIdentity] = []
    @State private var newIdentityDisplayName: String = ""
    @State private var newIdentityEmail: String = ""
    @State private var newIdentitySignature: String = ""
    @State private var triageContext: String = ""
    @State private var busy: Bool = false
    @State private var errorMessage: String?

    private var isEditing: Bool { existingAccount != nil }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(isEditing ? "Edit IMAP Account" : "Add IMAP Account")
                        .font(.headline)
                    Text("Cennad verifies your IMAP login before saving.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let existing = existingAccount {
                    Button("Remove Account", role: .destructive) {
                        Task {
                            try? await engine.removeMailAccount(accountId: existing.id)
                            dismiss()
                        }
                    }
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 24)
            .padding(.top, 20)
            .padding(.bottom, 8)

            Form {
                Section("Account") {
                    TextField("Account Name", text: $label, prompt: Text("e.g. Personal, Work"))
                }

                Section("IMAP / SMTP Login") {
                    TextField("Login Email", text: $imapEmail, prompt: Text(verbatim: "you@example.com"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        #endif
                        .onChange(of: imapEmail) { _, newVal in
                            autofillProviderHosts(for: newVal)
                        }

                    SecureField(
                        "IMAP Password",
                        text: $imapPassword,
                        prompt: Text(isEditing ? "Enter new password (or leave blank to keep current)" : "Required")
                    )
                }

                Section("Mail Servers (TLS)") {
                    TextField("IMAP Server", text: $imapHost, prompt: Text(verbatim: "imap.example.com"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    TextField("IMAP Port", value: $imapPort, format: .number)

                    TextField("SMTP Server", text: $smtpHost, prompt: Text(verbatim: "smtp.example.com"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif

                    TextField("SMTP Port", value: $smtpPort, format: .number)
                }

                Section {
                    if identities.isEmpty {
                        Text("No custom identities yet — uses your login email.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(identities) { ident in
                            HStack(alignment: .top, spacing: 10) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(ident.formattedLabel)
                                            .font(.system(size: 13.5, weight: .medium))
                                        if ident.isDefault {
                                            Text("Default")
                                                .font(.system(size: 10.5, weight: .semibold))
                                                .foregroundStyle(.green)
                                                .padding(.horizontal, 6)
                                                .padding(.vertical, 1)
                                                .background(Color.green.opacity(0.14), in: Capsule())
                                        }
                                    }
                                    if let sig = ident.signature?.trimmingCharacters(in: .whitespacesAndNewlines), !sig.isEmpty {
                                        Text("Signature: \(sig.replacingOccurrences(of: "\n", with: " "))")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                                Spacer()
                                if !ident.isDefault {
                                    Button("Set Default") {
                                        identities = identities.map { item in
                                            var copy = item
                                            copy.isDefault = (item.id == ident.id)
                                            return copy
                                        }
                                    }
                                    .controlSize(.small)
                                }
                                Button(role: .destructive) {
                                    identities.removeAll(where: { $0.id == ident.id })
                                    if !identities.isEmpty && !identities.contains(where: \.isDefault) {
                                        identities[0].isDefault = true
                                    }
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                                .foregroundStyle(.red)
                            }
                        }
                    }
                } header: {
                    Text("Identities")
                } footer: {
                    Text("Separate from your IMAP/SMTP login. Replies automatically send from whichever identity received the original email.")
                }

                Section("Add Identity") {
                    TextField("Display Name", text: $newIdentityDisplayName, prompt: Text(verbatim: "Optional (e.g. Alex Taylor)"))
                    TextField("Email Address", text: $newIdentityEmail, prompt: Text(verbatim: "alias@example.com"))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        #endif
                        .onSubmit { addIdentityFromDraft() }
                    TextField("Signature", text: $newIdentitySignature, prompt: Text(verbatim: "Optional override"), axis: .vertical)
                        .lineLimit(1...3)
                    HStack {
                        Spacer()
                        Button("Add Identity") {
                            addIdentityFromDraft()
                        }
                        .disabled(!canAddIdentity)
                    }
                }

                Section {
                    TextField(
                        "Context",
                        text: $triageContext,
                        prompt: Text(verbatim: "e.g. Work inbox for client projects. Direct client replies are People; billing and automated vendor emails are Transactional."),
                        axis: .vertical
                    )
                    .lineLimit(3...6)
                } header: {
                    Text("Sorting Context (Optional)")
                } footer: {
                    Text("Explains what this account is used for so both server and on-device sorting make better decisions for its mail.")
                }

                if let errorMessage {
                    Section {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.red)
                            Text(errorMessage)
                                .foregroundStyle(.red)
                                .font(.subheadline)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button("Cancel") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Spacer()

                if busy {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Verifying IMAP login…")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Button(isEditing ? "Verify & Save" : "Verify & Connect") {
                    Task { await saveAccount() }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSubmit)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 14)
        }
        #if os(macOS)
        .frame(width: 520, height: 500)
        #endif
        .onAppear(perform: populateExisting)
    }

    private var canSubmit: Bool {
        if busy { return false }
        let hasBasics = !label.trimmingCharacters(in: .whitespaces).isEmpty
            && !imapEmail.trimmingCharacters(in: .whitespaces).isEmpty
            && !imapHost.trimmingCharacters(in: .whitespaces).isEmpty
            && !smtpHost.trimmingCharacters(in: .whitespaces).isEmpty
        if isEditing {
            return hasBasics
        } else {
            return hasBasics && !imapPassword.isEmpty
        }
    }

    private func populateExisting() {
        guard let acc = existingAccount else { return }
        label = acc.label
        imapEmail = acc.emailAddress
        imapHost = acc.imapHost
        imapPort = acc.imapPort
        smtpHost = acc.smtpHost
        smtpPort = acc.smtpPort
        identities = acc.identities
        triageContext = acc.triageContext ?? ""
        errorMessage = acc.lastError
    }

    private var canAddIdentity: Bool {
        let email = newIdentityEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return email.contains("@") && email.contains(".") && !identities.contains(where: { $0.email.lowercased() == email })
    }

    private func addIdentityFromDraft() {
        let email = newIdentityEmail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard email.contains("@"), email.contains("."), !identities.contains(where: { $0.email.lowercased() == email }) else {
            return
        }
        let name = newIdentityDisplayName.trimmingCharacters(in: .whitespacesAndNewlines)
        let sigTrimmed = newIdentitySignature.trimmingCharacters(in: .whitespacesAndNewlines)
        let newIdent = MailIdentity(
            displayName: name,
            email: email,
            signature: sigTrimmed.isEmpty ? nil : newIdentitySignature,
            isDefault: identities.isEmpty
        )
        identities.append(newIdent)
        newIdentityDisplayName = ""
        newIdentityEmail = ""
        newIdentitySignature = ""
    }

    private func saveAccount() async {
        busy = true
        errorMessage = nil
        defer { busy = false }

        let cleanEmail = imapEmail.trimmingCharacters(in: .whitespaces)
        let payload = CennadAPIClient.CreateAccountPayload(
            label: label.trimmingCharacters(in: .whitespaces),
            emailAddress: cleanEmail,
            imapHost: imapHost.trimmingCharacters(in: .whitespaces),
            imapPort: imapPort,
            smtpHost: smtpHost.trimmingCharacters(in: .whitespaces),
            smtpPort: smtpPort,
            username: cleanEmail,
            password: imapPassword,
            identities: identities,
            triageContext: triageContext.trimmingCharacters(in: .whitespacesAndNewlines)
        )

        do {
            if let existing = existingAccount {
                try await engine.updateMailAccount(accountId: existing.id, payload: payload)
            } else {
                try await engine.addMailAccount(payload)
            }
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func autofillProviderHosts(for email: String) {
        guard imapHost.isEmpty && smtpHost.isEmpty,
              let domain = email.split(separator: "@").last?.lowercased() else { return }

        switch domain {
        case "fastmail.com", "fastmail.fm":
            imapHost = "imap.fastmail.com"; imapPort = 993
            smtpHost = "smtp.fastmail.com"; smtpPort = 465
            if label.isEmpty { label = "Fastmail" }
        case "icloud.com", "me.com", "mac.com":
            imapHost = "imap.mail.me.com"; imapPort = 993
            smtpHost = "smtp.mail.me.com"; smtpPort = 587
            if label.isEmpty { label = "iCloud" }
        case "gmail.com", "googlemail.com":
            imapHost = "imap.gmail.com"; imapPort = 993
            smtpHost = "smtp.gmail.com"; smtpPort = 465
            if label.isEmpty { label = "Gmail" }
        default:
            break
        }
    }
}
