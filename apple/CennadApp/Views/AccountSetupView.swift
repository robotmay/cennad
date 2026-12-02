import SwiftUI
import CennadCore

struct AccountSetupView: View {
    @Bindable var engine: SyncEngine

    @State private var email: String = ""
    @State private var password: String = ""
    @State private var registerNew: Bool = false
    @State private var busy: Bool = false
    @State private var errorText: String?

    var body: some View {
        Form {
            Section("Cennad Server") {
                TextField("Server URL", text: $engine.serverURLString)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    #endif
                Picker("Mode", selection: $registerNew) {
                    Text("Sign In").tag(false)
                    Text("Create Account").tag(true)
                }
                .pickerStyle(.segmented)
            }

            Section("Credentials") {
                TextField("Email", text: $email)
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    .keyboardType(.emailAddress)
                    #endif
                SecureField("Password (10+ characters)", text: $password)
            }

            if let errorText {
                Section {
                    Text(errorText)
                        .foregroundStyle(.red)
                        .font(.caption)
                }
            }

            Section {
                Button {
                    Task {
                        busy = true
                        errorText = nil
                        defer { busy = false }
                        do {
                            try await engine.login(email: email, password: password, registerNew: registerNew)
                        } catch {
                            errorText = error.localizedDescription
                        }
                    }
                } label: {
                    if busy {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(registerNew ? "Create Cennad Account" : "Sign In")
                    }
                }
                .disabled(busy || email.isEmpty || password.count < 10)
            }
        }
        .formStyle(.grouped)
        .frame(maxWidth: 460)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct AddMailAccountSheet: View {
    @Bindable var engine: SyncEngine
    @Environment(\.dismiss) private var dismiss

    @State private var label: String = ""
    @State private var emailAddress: String = ""
    @State private var imapHost: String = ""
    @State private var imapPort: Int = 993
    @State private var smtpHost: String = ""
    @State private var smtpPort: Int = 465
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var busy: Bool = false
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section("Account Identity") {
                    TextField("Display Label (e.g. Fastmail)", text: $label)
                    TextField("Email Address", text: $emailAddress)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.emailAddress)
                        #endif
                        .onChange(of: emailAddress) { _, newVal in
                            autofillProviderHosts(for: newVal)
                        }
                }

                Section("IMAP & SMTP (TLS)") {
                    TextField("IMAP Host (e.g. imap.fastmail.com)", text: $imapHost)
                    TextField("IMAP Port", value: $imapPort, format: .number)
                    TextField("SMTP Host (e.g. smtp.fastmail.com)", text: $smtpHost)
                    TextField("SMTP Port", value: $smtpPort, format: .number)
                }

                Section("App Password / Login") {
                    TextField("Username (defaults to email)", text: $username)
                    SecureField("App Password", text: $password)
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .foregroundStyle(.red)
                            .font(.caption)
                    }
                }
            }
            .navigationTitle("Add Mail Account")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Connect") {
                        Task {
                            busy = true
                            errorMessage = nil
                            defer { busy = false }
                            let payload = CennadAPIClient.CreateAccountPayload(
                                label: label,
                                emailAddress: emailAddress,
                                imapHost: imapHost,
                                imapPort: imapPort,
                                smtpHost: smtpHost,
                                smtpPort: smtpPort,
                                username: username.isEmpty ? emailAddress : username,
                                password: password
                            )
                            do {
                                try await engine.addMailAccount(payload)
                                dismiss()
                            } catch {
                                errorMessage = error.localizedDescription
                            }
                        }
                    }
                    .disabled(busy || label.isEmpty || emailAddress.isEmpty || imapHost.isEmpty || smtpHost.isEmpty || password.isEmpty)
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 420)
        #endif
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
