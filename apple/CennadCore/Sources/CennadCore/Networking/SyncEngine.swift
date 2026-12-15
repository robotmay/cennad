import Foundation
import Network
import Observation

@MainActor
@Observable
public final class SyncEngine {
    public var authToken: String?
    public var currentUser: CennadUser?
    public var isRestoringSession: Bool = false
    public var serverURLString: String
    #if os(iOS)
    public static let pageSize: Int = 60
    #else
    public static let pageSize: Int = 150
    #endif
    public var listPageSize: Int = SyncEngine.pageSize
    private var isLoadingMorePage: Bool = false

    public var accounts: [MailAccountRecord] = []
    public var categories: [CategoryRecord] = []
    public var messageRows: [MessageListRow] = []
    public var unreadPriorityRows: [MessageListRow] = []
    public var otherCategoriesNewSummaries: [OtherCategoryNewSummary] = []

    /// Lazy compatibility accessor for full `StoredMessage` records (never evaluated by `MessageListView`,
    /// keeping category switching strictly to a single `< 0.3 ms` scalar SQLite query).
    public var messages: [StoredMessage] {
        let limit = min(max(listPageSize, currentListLimit), listPageSize)
        let trimmedSearch = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedSearch.isEmpty {
            return (try? store.searchMessages(query: trimmedSearch, categorySlug: nil, limit: limit)) ?? []
        }
        return (try? store.listMessages(categorySlug: selectedCategorySlug, priorityOnly: showPriorityOnly, limit: limit)) ?? []
    }
    public var currentListLimit: Int = SyncEngine.pageSize
    public var hasMoreMessages: Bool = false
    public var categoryCounts: [String: Int] = [:]
    public var totalNonJunkCount: Int = 0
    public var totalUrgentCount: Int = 0
    public var unreadCategoryCounts: [String: Int] = [:]
    public var unreadNonJunkCount: Int = 0
    public var unreadUrgentCount: Int = 0
    public var bucketsWithNewMessages: Set<String> = []
    public var isMessageListVisible: Bool = false
    public var selectedMailboxScope: MailboxScope = .inbox
    public var selectedCategorySlug: String? = nil
    public var showPriorityOnly: Bool = false
    public var searchQuery: String = ""
    public var selectedMessageIds: Set<String> = [] {
        didSet {
            if selectedMessageIds.count == 1 {
                _singleSelectedId = selectedMessageIds.first
            } else if selectedMessageIds.isEmpty {
                _singleSelectedId = nil
            }
            if unreadPriorityRows.contains(where: { !$0.isUnread && !selectedMessageIds.contains($0.id) }) {
                unreadPriorityRows.removeAll { !$0.isUnread && !selectedMessageIds.contains($0.id) }
            }
        }
    }
    private var _singleSelectedId: String?
    public var selectedMessageId: String? {
        get {
            if selectedMessageIds.count == 1 { return selectedMessageIds.first }
            return selectedMessageIds.isEmpty ? _singleSelectedId : nil
        }
        set {
            _singleSelectedId = newValue
            if let newValue {
                selectedMessageIds = [newValue]
            } else {
                selectedMessageIds = []
            }
        }
    }
    public var drafts: [ComposeDraft] = []
    public var outboxMessages: [OutboxMessage] = []
    public var activeSessions: [ActiveSessionDTO] = []
    public var pendingAPNsTokenHex: String?
    private var failedAttachmentPrefetchKeys: Set<String> = []
    public var privacyStats = PrivacyStatsResponse()
    public var blockingRules: [BlockingRuleDTO] = []
    public var playbook: TriagePlaybookDTO?
    public var isDemoMode: Bool = false
    public var isSyncing: Bool = false
    public var isSearchingServer: Bool = false
    public var isLoadingOlderFromServer: Bool = false
    public var hasOlderMessagesOnServer: Bool = false
    public var isRunningOnDeviceTriage: Bool = false
    public var onDeviceTriagePendingCount: Int = 0
    public var reclassifyingMessageIds: Set<String> = []
    @ObservationIgnored
    private var rejectedCategoriesByMessageId: [String: Set<String>] = [:]
    public var localStorageStats = MailStore.LocalStorageStats(
        databaseBytes: 0,
        cachedBodyCount: 0,
        attachmentBytes: 0,
        cachedAttachmentCount: 0,
        totalMessageCount: 0
    )
    public var syncStatusMessage: String? = nil
    public var lastErrorMessage: String?
    public var contactsAuthorizationState: ContactsAuthorizationState = .notDetermined
    public var localContactsLoadedCount: Int = 0
    public var contactsRevision: Int = 0
    public var hydrationRevision: Int = 0

    /// Per-message resolved proxy image Data URIs (`[messageId: [proxyToken: dataURI]]`).
    public var loadedRemoteImages: [String: [String: String]] = [:]
    /// Per-message cached translations keyed by `"\(messageId)|\(effectiveLanguageCode)"`.
    public var translatedMessages: [String: MessageTranslationResult] = [:]
    /// Per-sender persisted HTML vs Plain Text reader preference (`[normalizedEmail: preferPlainText]`).
    public var senderPlainTextPreferences: [String: Bool] = [:]
    /// General cross-device client preferences (`[key: value]`).
    public var generalPreferences: [String: String] = [:]
    /// Synced Vault-encrypted LLM provider configuration (`server_default` | `custom` | `disabled`).
    public var llmSettings = SyncedLLMSettingsDTO()
    public var mcpSettings = MCPSettings() {
        didSet {
            guard oldValue != mcpSettings, isAuthenticated else { return }
            try? store.saveMCPSettings(mcpSettings)
            #if os(macOS)
            if mcpSettings.enabled {
                startMCPBridgeIfEnabled()
            } else {
                stopMCPBridge()
            }
            #endif
        }
    }
    public var mcpAuditEntries: [MCPAuditEntry] = []
    public var mcpPendingApproval: MCPApprovalRequest? = nil
    public var mcpActiveGrantCount: Int = 0
    public var mcpServerRunning: Bool = false
    public var mcpDraftToOpen: ComposeDraft? = nil
    public var fileSharingConfig = FileSharingConfigDTO()
    public var sharedFiles: [FileShareDTO] = []

    /// Off-main-thread attachment byte cache (`@ObservationIgnored` so background attachment downloads
    /// never trigger global `@Observable` UI re-renders or block `@MainActor`).
    @ObservationIgnored
    private let attachmentCache = AttachmentMemoryCache()
    @ObservationIgnored
    public let contactsBridge = LocalContactsBridge()
    @ObservationIgnored
    private var contactHmacKeyBase64: String?
    @ObservationIgnored
    private var lastUploadedContactsFingerprint: String?
    @ObservationIgnored
    private var pendingWatermarkUpdates: [String: Double] = [:]
    @ObservationIgnored
    private var watermarkSyncTask: Task<Void, Never>?
    @ObservationIgnored
    private var bucketWatermarkTask: Task<Void, Never>?

    public let store: MailStore
    public let credentials: any CredentialStore
    private let urlSession: URLSession
    private var wsTask: Task<Void, Never>?
    @ObservationIgnored
    private var backfillPollTask: Task<Void, Never>?
    @ObservationIgnored
    private var isFullSyncInFlight: Bool = false
    @ObservationIgnored
    private var lastCoalescedReloadAt: Date = .distantPast
    @ObservationIgnored
    private var coalescedReloadTask: Task<Void, Never>?
    @ObservationIgnored
    private var outboxDrainTask: Task<Void, Never>?
    @ObservationIgnored
    private var attemptedSentRehydrateIds: Set<String> = []
    @ObservationIgnored
    private var serverSearchTask: Task<Void, Never>?
    @ObservationIgnored
    private var lastServerSearchKey: String = ""
    @ObservationIgnored
    private var serverSearchMatchedRows: [MessageListRow] = []
    @ObservationIgnored
    private var pendingFollowUpSync: Bool = false
    @ObservationIgnored
    private var gapCatchUpTask: Task<Void, Never>?
    @ObservationIgnored
    private var lastAllFoldersSyncAt: Date? = nil
    @ObservationIgnored
    private var isBackgroundHydrating: Bool = false
    @ObservationIgnored
    private var draftTasksById: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored
    private var pathMonitor: NWPathMonitor?
    @ObservationIgnored
    private var pathMonitorWasUnsatisfied: Bool = false
    @ObservationIgnored
    private var lastForegroundSyncAt: Date = .distantPast
    @ObservationIgnored
    private let mcpPolicyEngine = MCPPolicyEngine()
    @ObservationIgnored
    private var mcpApprovalQueue: [(request: MCPApprovalRequest, continuation: CheckedContinuation<MCPApprovalDecision, Never>)] = []
    @ObservationIgnored
    private var mcpCustomSocketPath: String? = nil
    #if os(macOS)
    @ObservationIgnored
    private var mcpSocketServer: MCPSocketServer? = nil
    #endif

    public typealias OnDeviceClassifierHandler = @Sendable (StoredMessage, [CategoryRecord], String?) async throws -> OnDeviceTriageResult
    @ObservationIgnored
    public var onDeviceClassifierOverride: OnDeviceClassifierHandler? = nil

    public typealias TranslationHandler = @Sendable (_ message: StoredMessage, _ bodyText: String, _ targetLanguageDisplay: String) async throws -> MessageTranslationResult
    @ObservationIgnored
    public var translationHandlerOverride: TranslationHandler? = nil

    public var onDeviceAIAvailability: OnDeviceAIAvailability {
        OnDeviceTriageClassifier.currentAvailability()
    }

    public var allMyEmailAddresses: Set<String> {
        accounts.reduce(into: Set<String>()) { acc, record in
            acc.formUnion(record.allEmailAddresses)
        }
    }

    public var defaultSenderAccountAndIdentity: (account: MailAccountRecord, identity: MailIdentity)? {
        guard let first = accounts.first else { return nil }
        return (first, first.defaultIdentity)
    }

    public static var defaultLocalSyncWindowLimit: Int {
        #if os(iOS)
        return 500
        #else
        return 2_000
        #endif
    }

    public static var defaultAutoHydrateLimit: Int {
        #if os(iOS)
        return 150
        #else
        return 500
        #endif
    }

    /// Maximum metadata rows fetched on initial sign-in (`0` = full archive on Mac).
    public var localSyncWindowLimit: Int {
        get {
            if let raw = store.localSetting(forKey: "sync_window_limit"), let n = Int(raw), n >= 0 {
                return n
            }
            return Self.defaultLocalSyncWindowLimit
        }
        set {
            let clean = max(0, newValue)
            try? store.setLocalSetting(String(clean), forKey: "sync_window_limit")
        }
    }

    public static var defaultAttachmentCacheMode: String {
        #if os(iOS)
        return "on_demand"
        #else
        return "recent"
        #endif
    }

    public var attachmentCacheMode: String {
        get {
            let v = store.localSetting(forKey: "attachment_cache_mode") ?? Self.defaultAttachmentCacheMode
            return ["on_demand", "recent", "all"].contains(v) ? v : Self.defaultAttachmentCacheMode
        }
        set {
            let clean = ["on_demand", "recent", "all"].contains(newValue) ? newValue : Self.defaultAttachmentCacheMode
            try? store.setLocalSetting(clean, forKey: "attachment_cache_mode")
        }
    }

    private var attachmentCacheMaxBytes: Int64 {
        switch attachmentCacheMode {
        case "all": return 0 // Unlimited on disk for full local archive
        case "recent": return 1_073_741_824 // 1 GB bounded LRU cache
        default: return 268_435_456 // 256 MB on-demand LRU cache
        }
    }

    public func refreshLocalStorageStats() {
        if let stats = try? store.localStorageStats() {
            localStorageStats = stats
        }
    }

    public func clearLocalContentCache() async {
        let cache = attachmentCache
        await cache.clear()
        let storeRef = self.store
        try? await Task.detached(priority: .utility) {
            try storeRef.clearLocalContentCache()
        }.value
        refreshLocalStorageStats()
        reloadFromLocalStore()
    }

    /// Maximum recent non-junk bodies auto-hydrated in the background (`0` = hydrate all synced).
    public var autoHydrateLimit: Int {
        get {
            if let raw = store.localSetting(forKey: "auto_hydrate_limit"), let n = Int(raw), n >= 0 {
                return n
            }
            if localSyncWindowLimit == 0 {
                return 0
            }
            return Self.defaultAutoHydrateLimit
        }
        set {
            let clean = max(0, newValue)
            try? store.setLocalSetting(String(clean), forKey: "auto_hydrate_limit")
        }
    }

    public var isAuthenticated: Bool {
        authToken != nil && currentUser != nil
    }

    public var selectedMessage: StoredMessage? {
        _ = hydrationRevision
        guard let id = selectedMessageId else { return nil }
        return try? store.getMessage(id: id)
    }

    private var currentToken: String? {
        authToken
    }

    public init(
        store: MailStore,
        credentials: any CredentialStore = KeychainCredentialStore(),
        serverURLString: String = "",
        urlSession: URLSession = CennadAPIClient.ephemeralSession
    ) {
        self.store = store
        self.credentials = credentials
        let trimmedServer = serverURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        self.serverURLString = trimmedServer
        self.urlSession = urlSession
        self.authToken = trimmedServer.isEmpty ? nil : credentials.loadToken(forServer: trimmedServer)
        if self.authToken != nil {
            self.currentUser = try? store.loadCachedUser()
            self.playbook = try? store.loadPlaybook()
            self.blockingRules = (try? store.loadBlockingRules()) ?? []
            self.hasOlderMessagesOnServer = store.localSetting(forKey: "has_older_on_server") == "1"
            self.mcpSettings = (try? store.loadMCPSettings()) ?? MCPSettings()
            self.mcpAuditEntries = (try? store.listMCPAuditEntries(limit: 100)) ?? []
        }
        self.contactsAuthorizationState = contactsBridge.authorizationState
        try? store.resetSendingOutboxMessagesToQueued()
        reloadFromLocalStore()
        startNetworkMonitoring()

        self.contactsBridge.onContactsUpdated = { [weak self] in
            self?.handleLocalContactsUpdated()
        }
        if contactsBridge.authorizationState.isGranted {
            Task { @MainActor [weak self] in
                await self?.contactsBridge.reloadIfAuthorized()
            }
        }
    }

    public func restoreSessionIfAvailable() async {
        guard !isDemoMode else { return }
        if authToken == nil {
            authToken = credentials.loadToken(forServer: serverURLString)
        }
        guard authToken != nil else { return }

        // Only show a brief loading state on the very first launch if no cached user exists yet on disk;
        // otherwise open instantaneously (0 ms) from local SQLite and sync silently in the background!
        let needsInitialBootstrap = (currentUser == nil)
        if needsInitialBootstrap { isRestoringSession = true }

        do {
            let token = authToken!
            let client = try makeClient()
            let boot = try await client.bootstrap(token: token)
            try store.saveCurrentUser(boot.user)
            currentUser = boot.user
            playbook = boot.playbook
            try? store.savePlaybook(boot.playbook)
            if let rules = boot.blockingRules {
                blockingRules = rules
                try? store.saveBlockingRules(rules)
            }
            try store.saveAccounts(boot.accounts)
            try store.saveCategories(boot.categories)
            if let serverDrafts = boot.drafts {
                try? store.applyServerDrafts(serverDrafts)
            }
            if let serverContacts = boot.contacts {
                try? store.saveKnownContacts(serverContacts)
            }
            if let hmacKey = boot.contactHmacKey, !hmacKey.isEmpty {
                contactHmacKeyBase64 = hmacKey
            }
            if let prefs = boot.preferences {
                await reconcilePreferencesOnSync(prefs, client: client, token: token)
            }
            reloadFromLocalStore()
            isRestoringSession = false

            if let apnsHex = pendingAPNsTokenHex {
                registerAPNsDeviceToken(apnsHex)
            }
            startLiveSocket()
            startMCPBridgeIfEnabled()
            triggerOutboxDrain()
            try await performFullSync()
        } catch CennadAPIError.unauthorized {
            isRestoringSession = false
            try? logout()
        } catch {
            isRestoringSession = false
            lastErrorMessage = error.localizedDescription
            if currentUser != nil {
                startLiveSocket()
                startMCPBridgeIfEnabled()
                triggerOutboxDrain()
            }
        }
    }

    public static func normalizedServerURL(_ raw: String) -> URL? {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while trimmed.count > 1, trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host,
              !host.isEmpty else {
            return nil
        }
        return url
    }

    private func makeClient() throws -> CennadAPIClient {
        guard let url = Self.normalizedServerURL(serverURLString) else {
            throw CennadAPIError.invalidServerURL
        }
        return CennadAPIClient(baseURL: url, session: urlSession)
    }

    // MARK: - Auth Lifecycle & Secure Local Wipe

    public func login(email: String, password: String, registerNew: Bool, deviceName: String = "Cennad Apple Client") async throws {
        guard let normalizedURL = Self.normalizedServerURL(serverURLString) else {
            throw CennadAPIError.invalidServerURL
        }
        let normalizedString = normalizedURL.absoluteString
        self.serverURLString = normalizedString
        let client = CennadAPIClient(baseURL: normalizedURL, session: urlSession)
        let auth: AuthSessionResponse
        if registerNew {
            do {
                auth = try await client.register(email: email, password: password, deviceName: deviceName)
            } catch CennadAPIError.serverError(422, let detail) where detail.contains("has already been taken") {
                auth = try await client.login(email: email, password: password, deviceName: deviceName)
            }
        } else {
            auth = try await client.login(email: email, password: password, deviceName: deviceName)
        }

        try store.saveCurrentUser(auth.user)
        try credentials.saveToken(auth.token, forServer: normalizedString)
        UserDefaults.standard.set(normalizedString, forKey: "cennad_last_server_url")
        self.authToken = auth.token
        self.currentUser = auth.user
        self.lastErrorMessage = nil
        self.mcpSettings = (try? store.loadMCPSettings()) ?? MCPSettings()
        self.mcpAuditEntries = (try? store.listMCPAuditEntries(limit: 100)) ?? []

        if let apnsHex = pendingAPNsTokenHex {
            registerAPNsDeviceToken(apnsHex, deviceName: deviceName)
        }
        try await performFullSync()
        startLiveSocket()
        startMCPBridgeIfEnabled()
    }

    public func logoutAndRevoke() async throws {
        if let oldToken = authToken, let client = try? makeClient() {
            await withTaskGroup(of: Void.self) { group in
                group.addTask {
                    try? await client.logoutRemote(token: oldToken)
                }
                group.addTask {
                    try? await Task.sleep(for: .seconds(2))
                }
                _ = await group.next()
                group.cancelAll()
            }
            authToken = nil
        }
        try logout()
    }

    public func logout() throws {
        stopMCPBridge()
        let pending = mcpApprovalQueue
        mcpApprovalQueue.removeAll()
        mcpPendingApproval = nil
        for item in pending {
            item.continuation.resume(returning: .deny)
        }
        mcpPolicyEngine.revokeAllGrants()
        mcpActiveGrantCount = 0
        mcpAuditEntries = []
        wsTask?.cancel()
        wsTask = nil
        serverSearchTask?.cancel()
        serverSearchTask = nil
        serverSearchMatchedRows = []
        lastServerSearchKey = ""
        isSearchingServer = false
        isLoadingOlderFromServer = false
        hasOlderMessagesOnServer = false
        backfillPollTask?.cancel()
        backfillPollTask = nil
        coalescedReloadTask?.cancel()
        coalescedReloadTask = nil
        outboxDrainTask?.cancel()
        outboxDrainTask = nil
        attemptedSentRehydrateIds.removeAll()
        watermarkSyncTask?.cancel()
        watermarkSyncTask = nil
        bucketWatermarkTask?.cancel()
        bucketWatermarkTask = nil
        gapCatchUpTask?.cancel()
        gapCatchUpTask = nil
        pathMonitor?.cancel()
        pathMonitor = nil
        pathMonitorWasUnsatisfied = false
        for (_, task) in draftTasksById {
            task.cancel()
        }
        draftTasksById.removeAll()
        pendingFollowUpSync = false
        lastAllFoldersSyncAt = nil
        isBackgroundHydrating = false
        pendingWatermarkUpdates = [:]
        if let oldToken = authToken, let client = try? makeClient() {
            Task { try? await client.logoutRemote(token: oldToken) }
        }
        URLCache.shared.removeAllCachedResponses()
        if let serverURL = URL(string: serverURLString),
           let cookies = HTTPCookieStorage.shared.cookies(for: serverURL) {
            for cookie in cookies {
                HTTPCookieStorage.shared.deleteCookie(cookie)
            }
        }
        credentials.deleteToken(forServer: serverURLString)
        try store.wipeAllUserData()

        authToken = nil
        currentUser = nil
        accounts = []
        categories = []
        messageRows = []
        unreadPriorityRows = []
        otherCategoriesNewSummaries = []
        currentListLimit = listPageSize
        hasMoreMessages = false
        categoryCounts = [:]
        totalNonJunkCount = 0
        totalUrgentCount = 0
        unreadCategoryCounts = [:]
        unreadNonJunkCount = 0
        unreadUrgentCount = 0
        bucketsWithNewMessages = []
        isMessageListVisible = false
        selectedMailboxScope = .inbox
        selectedMessageId = nil
        drafts = []
        outboxMessages = []
        activeSessions = []
        loadedRemoteImages = [:]
        translatedMessages = [:]
        let cache = attachmentCache
        Task { await cache.clear() }
        senderPlainTextPreferences = [:]
        generalPreferences = [:]
        llmSettings = SyncedLLMSettingsDTO()
        playbook = nil
        blockingRules = []
        privacyStats = PrivacyStatsResponse()
        fileSharingConfig = FileSharingConfigDTO()
        sharedFiles = []
        contactHmacKeyBase64 = nil
        lastUploadedContactsFingerprint = nil
    }

    // MARK: - Sync, Outbox Replay & Selective Non-Junk Hydration

    public func performFullSync(
        silent: Bool = false,
        syncSecondaryFolders: Bool = true,
        deferHeavyWork: Bool = false
    ) async throws {
        guard !isDemoMode else { return }
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        if isFullSyncInFlight {
            pendingFollowUpSync = true
            return
        }
        if wsTask == nil && isAuthenticated {
            startLiveSocket()
        }
        let client = try makeClient()
        isFullSyncInFlight = true
        if !silent {
            isSyncing = true
            syncStatusMessage = "Syncing…"
        }
        defer {
            isFullSyncInFlight = false
            if !silent {
                isSyncing = false
                syncStatusMessage = nil
            }
            if pendingFollowUpSync {
                pendingFollowUpSync = false
                if isAuthenticated {
                    Task { @MainActor [weak self] in
                        try? await self?.performFullSync(silent: true)
                    }
                }
            }
        }

        // 1. Replay offline mutations FIFO before pulling new state
        await replayOfflineOutbox(client: client, token: token)
        guard isAuthenticated else { return }
        triggerOutboxDrain()

        // 2. Bootstrap user, accounts, categories, rules, and Playbook
        let boot = try await client.bootstrap(token: token)
        try store.saveCurrentUser(boot.user)
        currentUser = boot.user
        playbook = boot.playbook
        try? store.savePlaybook(boot.playbook)
        if let rules = boot.blockingRules {
            blockingRules = rules
            try? store.saveBlockingRules(rules)
        }
        try store.saveAccounts(boot.accounts)
        try store.saveCategories(boot.categories)
        if let serverDrafts = boot.drafts {
            try? store.applyServerDrafts(serverDrafts)
        }
        if let serverContacts = boot.contacts {
            try? store.saveKnownContacts(serverContacts)
        }
        if let hmacKey = boot.contactHmacKey, !hmacKey.isEmpty {
            contactHmacKeyBase64 = hmacKey
        }
        if let fs = boot.fileSharing {
            fileSharingConfig = fs
        }
        if let prefs = boot.preferences {
            await reconcilePreferencesOnSync(prefs, client: client, token: token)
        }
        reloadFromLocalStore()

        if contactsBridge.authorizationState.isGranted {
            if contactsBridge.uniqueContactCount == 0 {
                await contactsBridge.reloadIfAuthorized()
            }
            await syncBlindContactsIfNeeded(client: client, token: token)
        }

        // Rescue historical mail mis-quarantined by older on-device prompts/guardrails once after upgrading,
        // before pulling delta sync so rescued messages return cleanly to INBOX for re-sorting.
        if store.localSetting(forKey: "rescued_device_quarantine_v1") != "1" {
            if (try? await client.requeueDeviceTriage(token: token, scope: "rescue_device_quarantine")) != nil {
                try? store.setLocalSetting("1", forKey: "rescued_device_quarantine_v1")
            }
        }

        // Automatically queue historical heuristic/backfill-capped mail once when Apple Intelligence is available,
        // right before delta sync so Step 3 pulls the updated categories & awaiting_device_ai statuses cleanly.
        let canUseOnDevice = (onDeviceClassifierOverride != nil) || onDeviceAIAvailability.isAvailable
        if llmSettings.mode == "on_device", canUseOnDevice,
           store.localSetting(forKey: "requeued_backfill_for_on_device_v3") != "1" {
            try? store.setLocalSetting("1", forKey: "requeued_backfill_for_on_device_v3")
            _ = try? await client.requeueDeviceTriage(token: token, scope: "heuristic_and_capped")
        }

        // 2.5 Pull server-side secondary folders (Sent, Archive, Trash, Junk) on manual sync
        if !silent && syncSecondaryFolders,
           lastAllFoldersSyncAt == nil || Date().timeIntervalSince(lastAllFoldersSyncAt!) >= 60 {
            lastAllFoldersSyncAt = Date()
            if deferHeavyWork {
                Task { @MainActor [weak self] in
                    guard let self, self.isAuthenticated,
                          let currentToken = self.currentToken,
                          let syncClient = try? self.makeClient() else { return }
                    _ = try? await syncClient.syncMailboxFolder(token: currentToken, folder: "all")
                    try? await self.performFullSync(
                        silent: true,
                        syncSecondaryFolders: false,
                        deferHeavyWork: true
                    )
                }
            } else {
                _ = try? await client.syncMailboxFolder(token: token, folder: "all")
            }
        }

        // 3. Page delta sync from last local cursor (windowed on fresh login unless full archive is selected)
        let storeRef = self.store
        var cursor = try store.lastSyncSeq()
        var hasMore = true
        var syncedHeadersCount = 0
        let windowLimit = localSyncWindowLimit
        while hasMore {
            if !silent {
                syncStatusMessage = syncedHeadersCount == 0
                    ? "Syncing…"
                    : "Syncing (\(syncedHeadersCount))"
            }
            let isWindowedInitial = (cursor == 0 && windowLimit > 0)
            let delta = try await client.syncDelta(
                token: token,
                sinceSeq: cursor,
                limit: isWindowedInitial ? min(windowLimit, 500) : 250,
                initialLimit: isWindowedInitial ? windowLimit : nil
            )
            let cats = delta.categories
            let deltaAccounts = delta.accounts
            let prefs = delta.preferences
            let wireMsgs = delta.messages
            let nextSeq = delta.syncSeq
            try await Task.detached(priority: .utility) {
                try storeRef.saveCategories(cats)
                if let deltaAccounts {
                    try storeRef.saveAccounts(deltaAccounts)
                }
                if let prefs {
                    try storeRef.applySyncedPreferences(prefs)
                }
                try storeRef.upsertMessagesFromWire(wireMsgs, newSyncSeq: nextSeq)
            }.value
            if isWindowedInitial {
                let older = delta.hasOlderOnServer ?? false
                self.hasOlderMessagesOnServer = older
                try? store.setLocalSetting(older ? "1" : "0", forKey: "has_older_on_server")
            }
            syncedHeadersCount += wireMsgs.count
            cursor = delta.syncSeq
            hasMore = delta.hasMore && !delta.messages.isEmpty
        }

        if syncedHeadersCount > 0 {
            reloadFromLocalStore()
        }

        // 4. Hydrate missing recent non-junk messages in fast 12-message micro-batches off-MainActor
        //    (deferred during interactive pull-to-refresh so UIRefreshControl settles promptly)
        if deferHeavyWork {
            scheduleBackgroundBodyHydration()
        } else {
            await hydratePendingNonJunkBodies(client: client, token: token, silent: silent)
        }

        // 5. Prune cold read/unflagged cache beyond local window caps on bounded devices
        let hydrateCap = autoHydrateLimit
        if windowLimit > 0 {
            let maxMeta = max(windowLimit * 2, 1_000)
            let maxBodies = hydrateCap > 0 ? max(hydrateCap * 2, 300) : 0
            var protectedIds = selectedMessageIds
            if let activeId = selectedMessageId, !activeId.isEmpty {
                protectedIds.insert(activeId)
            }
            for row in serverSearchMatchedRows {
                protectedIds.insert(row.id)
                protectedIds.formUnion(row.threadMessageIds)
            }
            let frozenProtectedIds = protectedIds
            try? await Task.detached(priority: .utility) {
                try storeRef.pruneColdCache(
                    maxMetadataRows: maxMeta,
                    maxHydratedBodies: maxBodies,
                    protectedIds: frozenProtectedIds
                )
            }.value
        }

        // 6. Pre-cache attachments in the background so pull-to-refresh settles immediately
        if attachmentCacheMode != "on_demand" {
            Task { @MainActor [weak self] in
                await self?.prefetchAttachmentsIfConfigured(client: client, token: token)
            }
        }
        refreshLocalStorageStats()

        // Seed initial "last viewed" baseline after a brand-new sign-in finishes downloading initial history
        if let state = try? store.bucketWatermarksState(), !state.seeded {
            let latest = (try? store.bucketLatestTimestamps()) ?? [:]
            try? store.seedBucketWatermarks(latest, categorySlugs: categories.map(\.slug))
            if !latest.isEmpty {
                queueBucketWatermarksSync(latest)
            }
        }

        reloadFromLocalStore()

        // 7. Run on-device Apple Intelligence classification asynchronously so isSyncing
        //    is released as soon as network sync and hydration finish.
        Task { @MainActor [weak self] in
            await self?.runOnDeviceTriageIfNeeded()
        }
    }

    private func scheduleBackgroundBodyHydration() {
        guard !isBackgroundHydrating, isAuthenticated else { return }
        isBackgroundHydrating = true
        Task { @MainActor [weak self] in
            defer { self?.isBackgroundHydrating = false }
            guard let self, self.isAuthenticated,
                  let token = self.currentToken,
                  let client = try? self.makeClient() else { return }
            await self.hydratePendingNonJunkBodies(client: client, token: token, silent: true)
        }
    }

    private func hydratePendingNonJunkBodies(client: CennadAPIClient, token: String, silent: Bool) async {
        let storeRef = self.store
        var lastUIReload = Date.distantPast
        var hydratedTotal = 0
        let hydrateCap = autoHydrateLimit
        while true {
            if hydrateCap > 0 && hydratedTotal >= hydrateCap { break }
            let batchLimit = hydrateCap > 0 ? min(12, hydrateCap - hydratedTotal) : 12
            let missingIds = (try? await Task.detached(priority: .utility) {
                try storeRef.unhydratedNonJunkMessageIds(
                    limit: batchLimit,
                    withinNewest: hydrateCap > 0 ? hydrateCap : nil
                )
            }.value) ?? []
            if missingIds.isEmpty { break }
            if !silent {
                syncStatusMessage = hydratedTotal == 0
                    ? "Downloading…"
                    : "Downloading (\(hydratedTotal))"
            }
            do {
                let hydrated = try await client.hydrateMessages(token: token, messageIds: missingIds)
                if hydrated.isEmpty { break }
                try await Task.detached(priority: .utility) {
                    try storeRef.saveHydratedBodies(hydrated)
                }.value
                hydrationRevision &+= 1
                hydratedTotal += hydrated.count
                let now = Date()
                if hydratedTotal <= 12 || now.timeIntervalSince(lastUIReload) >= 0.65 {
                    reloadFromLocalStore()
                    lastUIReload = now
                }
            } catch {
                lastErrorMessage = error.localizedDescription
                break
            }
        }
        if hydratedTotal > 0 {
            reloadFromLocalStore()
        }
    }

    public func ensureMessageHydrated(_ messageId: String) async {
        await ensureMessagesHydrated([messageId])
    }

    private func looksLikeClippedSentPreview(_ msg: StoredMessage) -> Bool {
        guard msg.uid < 0 || msg.mailbox.lowercased().contains("sent") else { return false }
        guard (msg.htmlSanitized ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        let plain = (msg.textPlain ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !plain.isEmpty && plain.count <= 205 else { return false }
        let prev = msg.preview.trimmingCharacters(in: .whitespacesAndNewlines)
        return prev.count >= 190 && (plain == prev || plain.hasPrefix(String(prev.prefix(180))))
    }

    public func ensureMessagesHydrated(_ messageIds: [String]) async {
        guard !isDemoMode else { return }
        var seen: Set<String> = []
        var alreadyHydratedIds: [String] = []
        let missingIds = messageIds.filter { id in
            guard !id.isEmpty, seen.insert(id).inserted else { return false }
            guard let msg = try? store.getMessage(id: id) else { return false }
            if !msg.isHydrated { return true }
            if looksLikeClippedSentPreview(msg) && !attemptedSentRehydrateIds.contains(id) {
                attemptedSentRehydrateIds.insert(id)
                return true
            }
            alreadyHydratedIds.append(id)
            return false
        }
        if !alreadyHydratedIds.isEmpty {
            try? store.touchMessageBodyAccess(alreadyHydratedIds)
        }
        guard !missingIds.isEmpty,
              let token = currentToken,
              let client = try? makeClient() else { return }

        var hydratedAny = false
        for start in stride(from: 0, to: missingIds.count, by: 10) {
            let end = min(start + 10, missingIds.count)
            let batch = Array(missingIds[start..<end])
            if let hydrated = try? await client.hydrateMessages(token: token, messageIds: batch),
               !hydrated.isEmpty {
                try? store.saveHydratedBodies(hydrated)
                hydratedAny = true
            }
        }
        if hydratedAny {
            hydrationRevision &+= 1
            reloadFromLocalStore()
        }
    }

    public func loadRemoteImages(for messageId: String) async {
        guard let msg = try? store.getMessage(id: messageId),
              let html = msg.htmlSanitized,
              let token = currentToken,
              let client = try? makeClient() else { return }

        let proxyTokens = HardenedHTMLBuilder.extractProxyTokens(from: html)
        var resolved: [String: String] = loadedRemoteImages[messageId] ?? [:]

        for pTok in proxyTokens where resolved[pTok] == nil {
            if let dataURI = try? await client.fetchProxiedImageAsDataURI(token: token, proxyToken: pTok) {
                resolved[pTok] = dataURI
            }
        }
        loadedRemoteImages[messageId] = resolved
    }

    // MARK: - User Actions (Offline-Resilient)

    public func setRead(_ messageId: String, read: Bool) async {
        let mode = read ? "add" : "remove"
        await mutateFlags(messageId: messageId, mode: mode, flags: ["\\Seen"])
    }

    public func toggleFlagged(_ messageId: String) async {
        guard let msg = try? store.getMessage(id: messageId) else { return }
        let mode = msg.isFlagged ? "remove" : "add"
        await mutateFlags(messageId: messageId, mode: mode, flags: ["\\Flagged"])
    }

    private func mutateFlags(messageId: String, mode: String, flags: [String]) async {
        if let token = currentToken, let client = try? makeClient() {
            try? store.applyLocalFlagUpdate(messageId: messageId, mode: mode, flags: flags, queueOffline: false)
            reloadFromLocalStore()
            do {
                let updated = try await client.updateFlags(token: token, messageId: messageId, mode: mode, flags: flags)
                try? store.upsertMessagesFromWire([updated], newSyncSeq: nil)
                reloadFromLocalStore()
                return
            } catch {
                // Network failure: enqueue for offline replay
                try? store.applyLocalFlagUpdate(messageId: messageId, mode: mode, flags: flags, queueOffline: true)
            }
        } else {
            try? store.applyLocalFlagUpdate(messageId: messageId, mode: mode, flags: flags, queueOffline: true)
            reloadFromLocalStore()
        }
    }

    public func markVerdict(
        messageId: String,
        verdict: String,
        categorySlug: String,
        userNote: String? = nil,
        bodyExcerpt: String? = nil,
        priority: String? = nil,
        recordInGuide: Bool = false
    ) async {
        // Automatically extract a concise plain-text body snippet from the local store when recording in the guide
        let resolvedExcerpt: String? = {
            if let bodyExcerpt, !bodyExcerpt.isEmpty { return bodyExcerpt }
            guard recordInGuide || (userNote != nil && !(userNote ?? "").isEmpty) || priority != nil,
                  let msg = try? store.getMessage(id: messageId) else {
                return nil
            }
            return String(msg.readablePlainTextBody.prefix(320))
        }()

        let shouldClearSelection = (verdict == "junk") || (selectedCategorySlug != nil && selectedCategorySlug != categorySlug)
        rejectedCategoriesByMessageId.removeValue(forKey: messageId)
        if shouldClearSelection {
            selectedMessageIds.remove(messageId)
            if _singleSelectedId == messageId {
                _singleSelectedId = nil
            }
        }

        if let token = currentToken, let client = try? makeClient() {
            try? store.applyLocalFeedback(
                messageId: messageId,
                verdict: verdict,
                categorySlug: categorySlug,
                userNote: userNote,
                bodyExcerpt: resolvedExcerpt,
                priority: priority,
                recordInGuide: recordInGuide,
                queueOffline: false
            )
            reloadFromLocalStore()
            do {
                let res = try await client.submitFeedback(
                    token: token,
                    messageId: messageId,
                    verdict: verdict,
                    categorySlug: categorySlug,
                    userNote: userNote,
                    bodyExcerpt: resolvedExcerpt,
                    priority: priority,
                    recordInGuide: recordInGuide
                )
                if let pb = res.playbook {
                    self.playbook = pb
                    try? store.savePlaybook(pb)
                }
                try? store.upsertMessagesFromWire([res.message], newSyncSeq: nil)
                reloadFromLocalStore()
                return
            } catch {
                try? store.applyLocalFeedback(
                    messageId: messageId,
                    verdict: verdict,
                    categorySlug: categorySlug,
                    userNote: userNote,
                    bodyExcerpt: resolvedExcerpt,
                    priority: priority,
                    recordInGuide: recordInGuide,
                    queueOffline: true
                )
            }
        } else {
            try? store.applyLocalFeedback(
                messageId: messageId,
                verdict: verdict,
                categorySlug: categorySlug,
                userNote: userNote,
                bodyExcerpt: resolvedExcerpt,
                priority: priority,
                recordInGuide: recordInGuide,
                queueOffline: true
            )
            reloadFromLocalStore()
        }
    }

    public func triggerOneClickUnsubscribe(messageId: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.oneClickUnsubscribe(token: token, messageId: messageId)
    }

    public func downloadAttachment(
        messageId: String,
        partId: String,
        filename: String = "attachment.bin"
    ) async throws -> Data {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let cache = attachmentCache
        let key = Self.attachmentCacheKey(messageId: messageId, partId: partId)
        if let cached = await cache.get(key) {
            return cached
        }
        let storeRef = self.store
        if let diskData = await Task.detached(priority: .utility, operation: {
            storeRef.loadCachedAttachment(messageId: messageId, partId: partId)
        }).value {
            await cache.set(key, data: diskData)
            return diskData
        }
        let maxBytes = attachmentCacheMaxBytes
        let data = try await Task.detached(priority: .utility) {
            let fetched = try await client.downloadAttachment(token: token, messageId: messageId, partId: partId)
            try? storeRef.saveCachedAttachment(
                messageId: messageId,
                partId: partId,
                filename: filename,
                data: fetched,
                maxTotalBytes: maxBytes
            )
            return fetched
        }.value
        await cache.set(key, data: data)
        refreshLocalStorageStats()
        return data
    }

    public static func attachmentCacheKey(messageId: String, partId: String) -> String {
        "\(messageId):\(partId)"
    }

    /// Streams the original RFC 822 raw `.eml` bytes from the server, falling back to synthesizing
    /// an `.eml` from the local hydrated `StoredMessage` if offline or if the server returns 404.
    public func downloadRawMessage(messageId: String) async throws -> Data {
        if let token = currentToken, let client = try? makeClient() {
            do {
                return try await Task.detached(priority: .utility) {
                    try await client.downloadRawMessage(token: token, messageId: messageId)
                }.value
            } catch CennadAPIError.unauthorized {
                throw CennadAPIError.unauthorized
            } catch CennadAPIError.serverError(let code, let msg) where code != 404 {
                throw CennadAPIError.serverError(code, msg)
            } catch {
                // Offline / 404 fallback below if we have a locally hydrated message.
            }
        }

        if let local = try? store.getMessage(id: messageId), local.isHydrated {
            return MessageExportBuilder.synthesizeEML(from: local)
        }
        guard currentToken != nil else {
            throw CennadAPIError.unauthorized
        }
        throw CennadAPIError.serverError(404, "Message raw source unavailable offline.")
    }

    /// Non-isolated helper returning cached attachment bytes immediately if already downloaded.
    public func cachedAttachmentBytes(messageId: String, partId: String) async -> Data? {
        let key = Self.attachmentCacheKey(messageId: messageId, partId: partId)
        if let mem = await attachmentCache.get(key) {
            return mem
        }
        let storeRef = self.store
        return await Task.detached(priority: .utility) {
            storeRef.loadCachedAttachment(messageId: messageId, partId: partId)
        }.value
    }

    public func runOnDeviceTriageIfNeeded(force: Bool = false) async {
        #if os(macOS)
        let platformAllowsBackgroundBacklog = true
        #else
        let platformAllowsBackgroundBacklog = false
        #endif
        guard isAuthenticated,
              llmSettings.mode != "disabled",
              force || llmSettings.mode == "on_device" || platformAllowsBackgroundBacklog || onDeviceClassifierOverride != nil,
              !isRunningOnDeviceTriage,
              let token = currentToken,
              let client = try? makeClient() else { return }

        let canRun = (onDeviceClassifierOverride != nil) || onDeviceAIAvailability.isAvailable
        guard canRun else { return }

        let storeRef = self.store
        let totalPending = await Task.detached(priority: .utility) {
            (try? storeRef.countMessagesAwaitingOnDeviceTriage()) ?? 0
        }.value
        guard totalPending > 0 else {
            onDeviceTriagePendingCount = 0
            return
        }

        isRunningOnDeviceTriage = true
        onDeviceTriagePendingCount = totalPending
        defer {
            isRunningOnDeviceTriage = false
            Task.detached(priority: .utility) {
                let remaining = (try? storeRef.countMessagesAwaitingOnDeviceTriage()) ?? 0
                await MainActor.run { [weak self] in
                    self?.onDeviceTriagePendingCount = remaining
                }
            }
        }

        let cats = self.categories
        let pbMarkdown = self.playbook?.markdown
        let accountContextsById = Dictionary(uniqueKeysWithValues: accounts.map { ($0.id, $0.formattedTriageContext) })
        let globalCtx = generalPreferences["global_triage_context"]
        let knownContactEmails = Set(contactsBridge.contactsByEmail.keys)
        let customOverride = self.onDeviceClassifierOverride

        let classifier: OnDeviceClassifierHandler = customOverride ?? { msg, cats, pb in
            let corrections = (try? storeRef.recentManualCorrections(
                forFromAddress: msg.fromAddress,
                fromDomain: msg.fromDomain,
                limit: 5
            )) ?? []
            let accountCtx = accountContextsById[msg.accountId] ?? nil
            let isKnown = knownContactEmails.contains(msg.fromAddress.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
            return try await OnDeviceTriageClassifier.classify(
                message: msg,
                categories: cats,
                playbookMarkdown: pb,
                manualCorrections: corrections,
                accountContext: accountCtx,
                globalContext: globalCtx,
                isKnownContact: isKnown
            )
        }

        var failedIds: Set<String> = []
        while !Task.isCancelled && isAuthenticated {
            let capturedFailed = failedIds
            let batchPending = await Task.detached(priority: .utility) {
                let fetched = (try? storeRef.messagesAwaitingOnDeviceTriage(limit: 50 + capturedFailed.count)) ?? []
                return fetched.filter { !capturedFailed.contains($0.id) }
            }.value
            guard !batchPending.isEmpty else { break }

            var batch: [CennadAPIClient.DeviceTriageVerdictPayload] = []
            for msg in batchPending {
                guard !Task.isCancelled, isAuthenticated else { break }
                do {
                    let res = try await Task.detached(priority: .utility) {
                        try await classifier(msg, cats, pbMarkdown)
                    }.value
                    let hasBody = msg.isHydrated || !msg.readablePlainTextBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    batch.append(
                        CennadAPIClient.DeviceTriageVerdictPayload(
                            messageId: msg.id,
                            categorySlug: res.categorySlug,
                            priority: res.priority,
                            spamScore: res.spamScore,
                            reasoning: res.reasoning,
                            modelUsed: res.modelUsed,
                            hasBody: hasBody
                        )
                    )
                } catch {
                    failedIds.insert(msg.id)
                    continue
                }

                if customOverride == nil {
                    try? await Task.sleep(for: .milliseconds(80))
                }

                if batch.count >= 10 {
                    if let updated = try? await client.submitDeviceTriageVerdicts(token: token, verdicts: batch) {
                        let remaining = await Task.detached(priority: .utility) {
                            try? storeRef.upsertMessagesFromWire(updated, newSyncSeq: nil)
                            return (try? storeRef.countMessagesAwaitingOnDeviceTriage()) ?? 0
                        }.value
                        onDeviceTriagePendingCount = remaining
                        scheduleCoalescedLocalReload()
                    } else {
                        failedIds.formUnion(batch.map(\.messageId))
                    }
                    batch.removeAll()
                }
            }

            if !batch.isEmpty {
                if let updated = try? await client.submitDeviceTriageVerdicts(token: token, verdicts: batch) {
                    let remaining = await Task.detached(priority: .utility) {
                        try? storeRef.upsertMessagesFromWire(updated, newSyncSeq: nil)
                        return (try? storeRef.countMessagesAwaitingOnDeviceTriage()) ?? 0
                    }.value
                    onDeviceTriagePendingCount = remaining
                    scheduleCoalescedLocalReload()
                } else {
                    failedIds.formUnion(batch.map(\.messageId))
                }
            }

            if customOverride != nil {
                break
            }
        }
    }

    @discardableResult
    public func requeueAndResortExistingMail(includeAlreadySorted: Bool = false) async throws -> Int {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let scope = includeAlreadySorted ? "all_non_manual" : "heuristic_and_capped"
        let queued = try await client.requeueDeviceTriage(token: token, scope: scope)
        try await performFullSync()
        return queued
    }

    private func prefetchAttachmentsIfConfigured(client: CennadAPIClient, token: String) async {
        let mode = attachmentCacheMode
        guard mode == "recent" || mode == "all" else { return }
        let storeRef = self.store
        let maxFileBytes = mode == "all" ? 26_214_400 : 15_728_640
        let newestWindow: Int? = mode == "recent" ? 100 : nil
        let maxTotal = attachmentCacheMaxBytes

        guard let targets = try? await Task.detached(priority: .utility, operation: {
            try storeRef.uncachedAttachmentTargets(
                limit: 12,
                maxFileBytes: maxFileBytes,
                withinNewestMessages: newestWindow
            )
        }).value, !targets.isEmpty else { return }

        for target in targets {
            guard !Task.isCancelled, isAuthenticated else { return }
            let cacheKey = Self.attachmentCacheKey(messageId: target.messageId, partId: target.partId)
            if failedAttachmentPrefetchKeys.contains(cacheKey) {
                continue
            }
            if let data = try? await client.downloadAttachment(token: token, messageId: target.messageId, partId: target.partId) {
                try? await Task.detached(priority: .utility) {
                    try storeRef.saveCachedAttachment(
                        messageId: target.messageId,
                        partId: target.partId,
                        filename: target.filename,
                        data: data,
                        maxTotalBytes: maxTotal
                    )
                }.value
                await attachmentCache.set(cacheKey, data: data)
            } else {
                failedAttachmentPrefetchKeys.insert(cacheKey)
            }
        }
    }

    public func prefersPlainText(forSender rawAddress: String) -> Bool {
        let key = MailStore.normalizeSenderKey(rawAddress)
        if let explicit = senderPlainTextPreferences[key] {
            return explicit
        }
        return defaultMessageFormat == "plain"
    }

    public func clearAllSenderFormatPreferences() {
        let existingKeys = Array(senderPlainTextPreferences.keys)
        guard !existingKeys.isEmpty else { return }
        senderPlainTextPreferences = [:]

        guard let token = currentToken, let client = try? makeClient() else {
            _ = try? store.clearAllSenderViewPreferences(queueOffline: true)
            return
        }

        _ = try? store.clearAllSenderViewPreferences(queueOffline: false)
        let removals = Dictionary(uniqueKeysWithValues: existingKeys.map { ($0, "default") })
        Task {
            do {
                let synced = try await client.patchPreferences(token: token, senderFormats: removals)
                try? self.store.applySyncedPreferences(synced)
                self.reloadFromLocalStore()
            } catch {
                _ = try? self.store.clearAllSenderViewPreferences(queueOffline: true)
            }
        }
    }

    public func setPrefersPlainText(_ preferPlainText: Bool, forSender rawAddress: String) {
        let key = MailStore.normalizeSenderKey(rawAddress)
        guard !key.isEmpty else { return }
        senderPlainTextPreferences[key] = preferPlainText

        guard let token = currentToken, let client = try? makeClient() else {
            try? store.setSenderPrefersPlainText(preferPlainText, forSender: key, queueOffline: true)
            return
        }

        try? store.setSenderPrefersPlainText(preferPlainText, forSender: key, queueOffline: false)
        Task {
            do {
                let synced = try await client.patchPreferences(
                    token: token,
                    senderFormats: [key: preferPlainText ? "plain" : "html"]
                )
                try? self.store.applySyncedPreferences(synced)
                self.reloadFromLocalStore()
            } catch {
                try? self.store.setSenderPrefersPlainText(preferPlainText, forSender: key, queueOffline: true)
            }
        }
    }

    public func generalPreference(forKey key: String) -> String? {
        generalPreferences[key.trimmingCharacters(in: .whitespacesAndNewlines)]
    }

    // MARK: - Typed General Client Preferences (Encrypted Cross-Device Sync)

    public var defaultMessageFormat: String {
        get { generalPreference(forKey: "default_message_format") == "plain" ? "plain" : "html" }
        set { setGeneralPreference(newValue == "plain" ? "plain" : "html", forKey: "default_message_format") }
    }

    /// Synced target language for reader translation (`"system"` follows OS locale).
    public var translationTargetLanguage: String {
        get {
            TranslationLanguageOption.normalizeSettingValue(generalPreference(forKey: "translation_target_language"))
        }
        set {
            let clean = TranslationLanguageOption.normalizeSettingValue(newValue)
            setGeneralPreference(clean == "system" ? nil : clean, forKey: "translation_target_language")
        }
    }

    public var effectiveTranslationLanguageCode: String {
        TranslationLanguageOption.effectiveLanguageCode(for: translationTargetLanguage)
    }

    public var effectiveTranslationLanguageDisplayName: String {
        TranslationLanguageOption.displayName(for: translationTargetLanguage)
    }

    public func cachedTranslation(for messageId: String) -> MessageTranslationResult? {
        translatedMessages["\(messageId)|\(effectiveTranslationLanguageCode)"]
    }

    public var remoteImagePolicy: String {
        get { generalPreference(forKey: "remote_image_policy") == "auto_proxy" ? "auto_proxy" : "ask" }
        set { setGeneralPreference(newValue == "auto_proxy" ? "auto_proxy" : "ask", forKey: "remote_image_policy") }
    }

    public var markReadBehavior: String {
        get {
            let v = generalPreference(forKey: "mark_read_behavior") ?? "immediately"
            return ["immediately", "delay_2s", "manual"].contains(v) ? v : "immediately"
        }
        set {
            let clean = ["immediately", "delay_2s", "manual"].contains(newValue) ? newValue : "immediately"
            setGeneralPreference(clean, forKey: "mark_read_behavior")
        }
    }

    public var readerTextSize: Int {
        get {
            if let raw = generalPreference(forKey: "reader_text_size"),
               let n = Int(raw), [14, 16, 18, 20].contains(n) {
                return n
            }
            return 16
        }
        set {
            let clean = [14, 16, 18, 20].contains(newValue) ? newValue : 16
            setGeneralPreference("\(clean)", forKey: "reader_text_size")
        }
    }

    public var listPreviewLines: Int {
        get {
            if let raw = generalPreference(forKey: "list_preview_lines"),
               let n = Int(raw), (0...3).contains(n) {
                return n
            }
            return 2
        }
        set {
            let clean = min(max(newValue, 0), 3)
            setGeneralPreference("\(clean)", forKey: "list_preview_lines")
        }
    }

    public var showSenderDomainHint: Bool {
        get { (generalPreference(forKey: "show_sender_domain_hint") ?? "true") != "false" }
        set { setGeneralPreference(newValue ? "true" : "false", forKey: "show_sender_domain_hint") }
    }

    public var showUnreadCounts: Bool {
        get { (generalPreference(forKey: "show_unread_counts") ?? "true") != "false" }
        set { setGeneralPreference(newValue ? "true" : "false", forKey: "show_unread_counts") }
    }

    public var groupByThread: Bool {
        get { (generalPreference(forKey: "group_by_thread") ?? "true") != "false" }
        set {
            setGeneralPreference(newValue ? "true" : "false", forKey: "group_by_thread")
            reloadMessageWindowOnly()
        }
    }

    public var attachmentAutoLoadLimitMB: Int {
        get {
            if let raw = generalPreference(forKey: "attachment_autoload_limit_mb"),
               let n = Int(raw), [0, 5, 20].contains(n) {
                return n
            }
            return 20
        }
        set {
            let clean = [0, 5, 20].contains(newValue) ? newValue : 20
            setGeneralPreference("\(clean)", forKey: "attachment_autoload_limit_mb")
        }
    }

    public var defaultReplyMode: String {
        get { generalPreference(forKey: "default_reply_mode") == "all" ? "all" : "sender" }
        set { setGeneralPreference(newValue == "all" ? "all" : "sender", forKey: "default_reply_mode") }
    }

    public var quoteOriginalOnReply: Bool {
        get { (generalPreference(forKey: "quote_original_on_reply") ?? "true") != "false" }
        set { setGeneralPreference(newValue ? "true" : "false", forKey: "quote_original_on_reply") }
    }

    public var defaultSignature: String {
        get { generalPreference(forKey: "default_signature") ?? "" }
        set {
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            setGeneralPreference(trimmed.isEmpty ? nil : String(newValue.prefix(1500)), forKey: "default_signature")
        }
    }

    /// Global AI sorting context applied across every connected mail account (max 1,500 chars).
    public var globalTriageContext: String {
        get { generalPreference(forKey: "global_triage_context") ?? "" }
        set {
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            let normalized: String? = trimmed.isEmpty ? nil : String(trimmed.prefix(1500))
            if (generalPreference(forKey: "global_triage_context") ?? "") == (normalized ?? "") {
                return
            }
            setGeneralPreference(normalized, forKey: "global_triage_context")
        }
    }

    /// Maximum age in days for automatic classification during historical mailbox backfills (`90` by default; `0` = unlimited).
    public var backfillClassifyDays: Int {
        get {
            if let raw = generalPreference(forKey: "backfill_classify_days"),
               let days = Int(raw), days >= 0 && days <= 3650 {
                return days
            }
            return 90
        }
        set {
            let clamped = min(max(newValue, 0), 3650)
            setGeneralPreference("\(clamped)", forKey: "backfill_classify_days")
        }
    }

    public func setGeneralPreference(_ value: String?, forKey rawKey: String) {
        let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return }
        if let value {
            generalPreferences[key] = value
        } else {
            generalPreferences.removeValue(forKey: key)
        }

        guard let token = currentToken, let client = try? makeClient() else {
            try? store.setGeneralPreference(value, forKey: key, queueOffline: true)
            return
        }

        try? store.setGeneralPreference(value, forKey: key, queueOffline: false)
        Task {
            do {
                let synced = try await client.patchPreferences(token: token, general: [key: value])
                try? self.store.applySyncedPreferences(synced)
                self.reloadFromLocalStore()
            } catch {
                try? self.store.setGeneralPreference(value, forKey: key, queueOffline: true)
            }
        }
    }

    private func reconcilePreferencesOnSync(
        _ remote: SyncedPreferencesDTO,
        client: CennadAPIClient,
        token: String
    ) async {
        let (localSeeded, localWatermarks) = (try? store.bucketWatermarksState()) ?? (false, [:])

        if remote.version == 0 {
            try? store.applySyncedPreferences(remote)
            // Seed server if local store already has pre-existing preferences or watermarks from this device
            let localSenders = (try? store.allSenderViewPreferences()) ?? [:]
            let localGeneral = (try? store.allGeneralPreferences()) ?? [:]
            let wmPayload = localSeeded ? localWatermarks.filter { $0.value > 0 } : [:]
            if !localSenders.isEmpty || !localGeneral.isEmpty || !wmPayload.isEmpty {
                let senderPayload = localSenders.mapValues { $0 ? "plain" : "html" }
                let generalPayload: [String: String?] = localGeneral.mapValues { Optional($0) }
                if let uploaded = try? await client.patchPreferences(
                    token: token,
                    senderFormats: senderPayload.isEmpty ? nil : senderPayload,
                    general: generalPayload.isEmpty ? nil : generalPayload,
                    bucketWatermarks: wmPayload.isEmpty ? nil : wmPayload
                ) {
                    try? store.applySyncedPreferences(uploaded)
                }
            }
        } else {
            try? store.applySyncedPreferences(remote)

            // If this device had any bucket watermarks strictly newer than the server's, push the delta up!
            if localSeeded {
                var newerLocal: [String: Double] = [:]
                for (key, localTs) in localWatermarks where localTs > 0 {
                    let remoteTs = remote.bucketWatermarks[key] ?? 0
                    if localTs > remoteTs + 0.001 {
                        newerLocal[key] = localTs
                    }
                }
                if !newerLocal.isEmpty,
                   let uploaded = try? await client.patchPreferences(
                       token: token,
                       bucketWatermarks: newerLocal
                   ) {
                    try? store.applySyncedPreferences(uploaded)
                }
            }
        }
    }

    // MARK: - Synced LLM Provider Configuration

    public func updateLLMSettings(_ payload: UpdateLLMSettingsPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let synced = try await client.patchPreferences(token: token, llm: payload)
        try store.applySyncedPreferences(synced)
        reloadFromLocalStore()
    }

    public func testLLMConnection(
        provider: String,
        baseUrl: String,
        model: String,
        apiKey: String?
    ) async throws -> CennadAPIClient.TestLLMResult {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        return try await client.testLLMConnection(
            token: token,
            provider: provider,
            baseUrl: baseUrl,
            model: model,
            apiKey: apiKey
        )
    }

    // MARK: - Accounts, Custom Categories, Privacy & Playbook

    public var accountsAwaitingBackfillConfirmation: [MailAccountRecord] {
        accounts.filter { $0.status == "active" && $0.backfillStatus == "awaiting_confirmation" }
    }

    public var accountsActivelyBackfilling: [MailAccountRecord] {
        accounts.filter { $0.status == "active" && $0.backfillStatus == "running" }
    }

    public func addMailAccount(_ payload: CennadAPIClient.CreateAccountPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let created = try await client.createAccount(token: token, payload: payload)
        try store.upsertAccount(created)
        reloadFromLocalStore()
        try await performFullSync()
        scheduleInitialBackfillRefreshes()
    }

    public func updateMailAccount(accountId: String, payload: CennadAPIClient.CreateAccountPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let updated = try await client.updateAccount(token: token, accountId: accountId, payload: payload)
        try store.upsertAccount(updated)
        reloadFromLocalStore()
        try await performFullSync()
        scheduleInitialBackfillRefreshes()
    }

    public func removeMailAccount(accountId: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.deleteAccount(token: token, accountId: accountId)
        try store.deleteAccountAndMessages(accountId: accountId)
        if let selected = selectedMessage, selected.accountId == accountId {
            selectedMessageId = nil
        }
        reloadFromLocalStore()
    }

    public func triggerAccountBackfill(accountId: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let existingPending = accounts.first(where: { $0.id == accountId })?.backfillPendingCount ?? 0
        try? store.applyAccountStatusEvent(
            AccountStatusEventDTO(
                accountId: accountId,
                status: nil,
                lastError: nil,
                backfillStatus: "running",
                backfillPendingCount: existingPending
            )
        )
        reloadFromLocalStore()

        let client = try makeClient()
        if let updated = try await client.backfillAccount(token: token, accountId: accountId) {
            try? store.upsertAccount(updated)
            reloadFromLocalStore()
        }
        scheduleInitialBackfillRefreshes()
    }

    public func dismissAccountBackfill(accountId: String) async {
        try? store.applyAccountStatusEvent(
            AccountStatusEventDTO(
                accountId: accountId,
                status: nil,
                lastError: nil,
                backfillStatus: "dismissed",
                backfillPendingCount: 0
            )
        )
        reloadFromLocalStore()

        guard let token = currentToken, let client = try? makeClient() else { return }
        if let updated = try? await client.dismissAccountBackfill(token: token, accountId: accountId) {
            try? store.upsertAccount(updated)
            reloadFromLocalStore()
        }
    }

    private func scheduleInitialBackfillRefreshes() {
        backfillPollTask?.cancel()
        backfillPollTask = Task { @MainActor [weak self] in
            defer { self?.backfillPollTask = nil }
            for delaySeconds in [2, 5] {
                try? await Task.sleep(for: .seconds(delaySeconds))
                guard let self, !Task.isCancelled, self.isAuthenticated else { return }
                try? await self.performFullSync(silent: true)
            }
        }
    }

    public func createCustomCategory(_ payload: CennadAPIClient.CreateCategoryPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        _ = try await client.createCategory(token: token, payload: payload)
        try await performFullSync()
    }

    public func updateCategory(categoryId: String, payload: CennadAPIClient.CreateCategoryPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        _ = try await client.updateCategory(token: token, categoryId: categoryId, payload: payload)
        try await performFullSync()
    }

    public func removeCategory(categoryId: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.deleteCategory(token: token, categoryId: categoryId)
        try await performFullSync()
    }

    public func sendOutboundEmail(_ payload: CennadAPIClient.SendEmailPayload) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        _ = try await client.sendMessage(token: token, payload: payload)
    }

    @discardableResult
    public func enqueueOutboundEmail(
        _ payload: CennadAPIClient.SendEmailPayload,
        replacingDraftId: UUID? = nil
    ) -> OutboxMessage {
        let item = OutboxMessage(payload: payload)
        try? store.enqueueOutboxMessage(item)
        if let draftId = replacingDraftId {
            deleteDraft(id: draftId)
        }
        outboxMessages = (try? store.listOutboxMessages()) ?? []
        triggerOutboxDrain()
        return item
    }

    public func triggerOutboxDrain() {
        guard outboxDrainTask == nil, isAuthenticated, currentToken != nil else { return }
        outboxDrainTask = Task { @MainActor [weak self] in
            defer { self?.outboxDrainTask = nil }
            while !Task.isCancelled {
                guard let self,
                      self.isAuthenticated,
                      let token = self.currentToken,
                      let client = try? self.makeClient(),
                      let next = try? self.store.nextQueuedOutboxMessage() else {
                    break
                }
                try? self.store.updateOutboxMessageStatus(
                    id: next.id,
                    status: "sending",
                    lastError: nil,
                    incrementAttempt: true
                )
                self.outboxMessages = (try? self.store.listOutboxMessages()) ?? []

                do {
                    _ = try await client.sendMessage(token: token, payload: next.payload)
                    try? self.store.deleteOutboxMessage(id: next.id)
                } catch CennadAPIError.unauthorized {
                    try? self.store.updateOutboxMessageStatus(
                        id: next.id,
                        status: "queued",
                        lastError: "Session expired.",
                        incrementAttempt: false
                    )
                    try? self.logout()
                    break
                } catch {
                    let isTransient: Bool = {
                        if error is URLError { return true }
                        if case .serverError(let code, _) = error as? CennadAPIError {
                            return code >= 500 || code == 429
                        }
                        return false
                    }()
                    if isTransient {
                        try? self.store.updateOutboxMessageStatus(
                            id: next.id,
                            status: "queued",
                            lastError: error.localizedDescription,
                            incrementAttempt: false
                        )
                        self.outboxMessages = (try? self.store.listOutboxMessages()) ?? []
                        break
                    } else {
                        try? self.store.updateOutboxMessageStatus(
                            id: next.id,
                            status: "failed",
                            lastError: error.localizedDescription,
                            incrementAttempt: false
                        )
                    }
                }
                self.outboxMessages = (try? self.store.listOutboxMessages()) ?? []
            }
        }
    }

    public func retryOutboxMessage(id: String) {
        try? store.updateOutboxMessageStatus(id: id, status: "queued", lastError: nil, incrementAttempt: false)
        outboxMessages = (try? store.listOutboxMessages()) ?? []
        triggerOutboxDrain()
    }

    public func retryAllFailedOutboxMessages() {
        try? store.resetFailedOutboxMessagesToQueued()
        outboxMessages = (try? store.listOutboxMessages()) ?? []
        triggerOutboxDrain()
    }

    public func deleteOutboxMessage(id: String) {
        try? store.deleteOutboxMessage(id: id)
        outboxMessages = (try? store.listOutboxMessages()) ?? []
    }

    @discardableResult
    public func moveOutboxMessageToDraft(id: String) -> ComposeDraft? {
        guard let item = outboxMessages.first(where: { $0.id == id }) else { return nil }
        var draft = item.toComposeDraft()
        var restoredAttachments: [DraftAttachment] = []

        for att in item.payload.attachments {
            guard let data = Data(base64Encoded: att.base64),
                  let staged = try? store.stageDraftAttachmentData(
                      draftId: draft.id,
                      filename: att.filename,
                      contentType: att.contentType,
                      data: data,
                      isCloudShare: false
                  ) else {
                continue
            }
            restoredAttachments.append(staged)
        }

        for shareId in item.payload.sharedAttachmentIds {
            let trimmedId = shareId.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedId.isEmpty else { continue }
            let known = sharedFiles.first(where: { $0.id == trimmedId })
            restoredAttachments.append(
                DraftAttachment(
                    filename: known?.filename ?? "Shared attachment",
                    contentType: known?.contentType ?? "application/octet-stream",
                    localPath: "",
                    sizeBytes: Int(known?.sizeBytes ?? 0),
                    isCloudShare: true,
                    uploadedShareId: trimmedId
                )
            )
        }

        draft.attachments = restoredAttachments
        saveDraft(draft)
        deleteOutboxMessage(id: id)
        return draft
    }

    public func refreshPrivacyDashboard() async {
        guard !isDemoMode else { return }
        guard let token = currentToken, let client = try? makeClient() else { return }
        if let stats = try? await client.fetchPrivacyStats(token: token) {
            self.privacyStats = stats
        }
        if let rules = try? await client.listBlockingRules(token: token) {
            self.blockingRules = rules
            try? store.saveBlockingRules(rules)
        }
    }

    public func addBlockingRule(ruleType: String, pattern: String, action: String = "quarantine") async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let rule = try await client.createBlockingRule(token: token, ruleType: ruleType, pattern: pattern, action: action)
        blockingRules.insert(rule, at: 0)
        try? store.saveBlockingRules(blockingRules)
    }

    public func removeBlockingRule(id: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.deleteBlockingRule(token: token, ruleId: id)
        blockingRules.removeAll { $0.id == id }
        try? store.saveBlockingRules(blockingRules)
    }

    public func savePlaybook(markdown: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let updated = try await client.updatePlaybook(token: token, markdown: markdown)
        self.playbook = updated
        try? store.savePlaybook(updated)
    }

    public func redistillPlaybook() async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let updated = try await client.distillPlaybook(token: token)
        self.playbook = updated
        try? store.savePlaybook(updated)
    }

    // MARK: - Live WebSocket, App Lifecycle & Local Queries

    public func restartLiveSocket() {
        wsTask?.cancel()
        wsTask = nil
        startLiveSocket()
    }

    public func handleAppDidBecomeActive() {
        guard !isDemoMode else { return }
        guard isAuthenticated else { return }
        if wsTask == nil {
            startLiveSocket()
        }
        triggerOutboxDrain()
        let now = Date()
        if now.timeIntervalSince(lastForegroundSyncAt) >= 15 {
            lastForegroundSyncAt = now
            Task { @MainActor [weak self] in
                try? await self?.performFullSync(silent: true)
            }
        }
    }

    public func handleSystemDidWake() {
        guard isAuthenticated else { return }
        restartLiveSocket()
        triggerOutboxDrain()
        lastForegroundSyncAt = Date()
        Task { @MainActor [weak self] in
            try? await self?.performFullSync(silent: true)
        }
    }

    private func startNetworkMonitoring() {
        pathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            let status = path.status
            Task { @MainActor [weak self] in
                self?.handleNetworkPathStatus(status)
            }
        }
        monitor.start(queue: DispatchQueue(label: "wales.cennad.network-monitor", qos: .utility))
        pathMonitor = monitor
    }

    private func handleNetworkPathStatus(_ status: NWPath.Status) {
        if status == .satisfied {
            guard pathMonitorWasUnsatisfied else { return }
            pathMonitorWasUnsatisfied = false
            guard isAuthenticated else { return }
            restartLiveSocket()
            triggerOutboxDrain()
            Task { @MainActor [weak self] in
                try? await self?.performFullSync(silent: true)
            }
        } else {
            pathMonitorWasUnsatisfied = true
        }
    }

    private func scheduleGapCatchUpSync() {
        gapCatchUpTask?.cancel()
        gapCatchUpTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard let self, !Task.isCancelled, self.isAuthenticated else { return }
            self.gapCatchUpTask = nil
            try? await self.performFullSync(silent: true)
        }
    }

    private func handleSocketAuthFailure() async {
        guard let token = currentToken, let client = try? makeClient() else { return }
        do {
            _ = try await client.bootstrap(token: token)
            startLiveSocket()
        } catch CennadAPIError.unauthorized {
            try? logout()
        } catch {
            try? await Task.sleep(for: .seconds(5))
            if isAuthenticated {
                startLiveSocket()
            }
        }
    }

    public func startLiveSocket() {
        guard !isDemoMode else { return }
        wsTask?.cancel()
        guard let token = currentToken,
              let userId = currentUser?.id,
              let client = try? makeClient() else { return }

        wsTask = client.connectLiveChannel(
            token: token,
            userId: userId,
            onReconnect: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.triggerOutboxDrain()
                    do {
                        try await self.performFullSync(silent: true)
                    } catch CennadAPIError.unauthorized {
                        try? self.logout()
                    } catch {}
                }
            },
            onAuthFailure: { [weak self] in
                Task { @MainActor [weak self] in
                    await self?.handleSocketAuthFailure()
                }
            }
        ) { [weak self] event in
            Task { @MainActor [weak self] in
                await self?.handleLiveChannelEvent(event)
            }
        }
    }

    public func handleLiveChannelEvent(_ event: LiveChannelEvent) async {
        switch event {
        case .mailSynced(let frame):
            let hasSyncSeqGap = (try? store.upsertLiveMessage(frame.message, hydrated: frame.hydrated)) ?? false
            if frame.message.deletedAt != nil {
                selectedMessageIds.remove(frame.message.id)
                if _singleSelectedId == frame.message.id {
                    _singleSelectedId = nil
                }
            }
            if frame.hydrated != nil || frame.message.id == selectedMessageId {
                hydrationRevision &+= 1
            }
            scheduleCoalescedLocalReload()
            if frame.hydrated == nil && frame.message.categorySlug != "quarantine" && frame.message.deletedAt == nil {
                let isSelected = (frame.message.id == selectedMessageId)
                let isRecent: Bool = {
                    guard let raw = frame.message.internalDate,
                          let date = ISO8601DateFormatter().date(from: raw) else {
                        return true
                    }
                    return Date().timeIntervalSince(date) <= 14 * 86_400
                }()
                if isSelected || isRecent {
                    await ensureMessageHydrated(frame.message.id)
                }
            }
            if hasSyncSeqGap {
                scheduleGapCatchUpSync()
            }
            if frame.message.triageStatus == "awaiting_device_ai" {
                await runOnDeviceTriageIfNeeded()
            }

        case .preferencesUpdated(let prefs):
            try? store.applySyncedPreferences(prefs)
            reloadFromLocalStore()

        case .accountStatusChanged(let evt):
            try? store.applyAccountStatusEvent(evt)
            scheduleCoalescedLocalReload()

        case .draftsUpdated(let evt):
            try? store.applyLiveDraftEvent(evt)
            drafts = (try? store.listLocalDrafts()) ?? []

        case .categoriesUpdated(let cats):
            try? store.saveCategories(cats)
            reloadFromLocalStore()

        case .accountsUpdated(let evt):
            try? store.saveAccounts(evt.accounts)
            if let deletedId = evt.deletedAccountId,
               selectedMessage?.accountId == deletedId {
                selectedMessageId = nil
            }
            reloadFromLocalStore()

        case .playbookUpdated(let pb):
            playbook = pb
            try? store.savePlaybook(pb)

        case .rulesUpdated(let rules):
            blockingRules = rules
            try? store.saveBlockingRules(rules)

        case .syncRequired:
            scheduleGapCatchUpSync()
        }
    }

    public func selectMailboxFilter(categorySlug: String?, priorityOnly: Bool) {
        let prevScope = selectedMailboxScope
        let filterChanged = (selectedMailboxScope != .inbox || selectedCategorySlug != categorySlug || showPriorityOnly != priorityOnly)
        currentListLimit = listPageSize
        selectedMailboxScope = .inbox
        showPriorityOnly = priorityOnly
        selectedCategorySlug = categorySlug
        if filterChanged {
            selectedMessageIds = []
        }
        #if os(iOS)
        reloadMessageWindowOnly(refreshOtherSummaries: false)
        scheduleDeferredBucketWatermarkRefresh(markCurrentAsViewed: isMessageListVisible)
        #else
        let willMarkViewed = isMessageListVisible && currentMailboxBucketKey != nil
        reloadMessageWindowOnly(refreshOtherSummaries: !willMarkViewed)
        if willMarkViewed {
            markCurrentBucketViewed()
        }
        #endif
        if prevScope != .inbox && !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lastServerSearchKey = ""
            handleSearchQueryChanged()
        }
        if categorySlug == "quarantine" {
            Task {
                await syncSpecialMailbox("junk")
            }
        }
    }

    public func selectSpecialMailbox(_ scope: MailboxScope) {
        let prevScope = selectedMailboxScope
        let scopeChanged = (selectedMailboxScope != scope)
        currentListLimit = listPageSize
        selectedMailboxScope = scope
        showPriorityOnly = false
        selectedCategorySlug = nil
        if scopeChanged {
            selectedMessageIds = []
        }
        reloadMessageWindowOnly()

        if scope != prevScope && !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            lastServerSearchKey = ""
            handleSearchQueryChanged()
        }

        if scope != .inbox {
            Task {
                await syncSpecialMailbox(scope.rawValue)
            }
        }
    }

    public func syncSpecialMailbox(_ folder: String, deferHeavyWork: Bool = false) async {
        guard let token = currentToken, let client = try? makeClient() else { return }
        do {
            try await client.syncMailboxFolder(token: token, folder: folder)
            try await performFullSync(silent: false, syncSecondaryFolders: false, deferHeavyWork: deferHeavyWork)
        } catch {
            // Keep cached folder contents visible if offline
        }
    }

    public func refreshFromPullToRefresh(scope: MailboxScope, categorySlug: String?) async {
        let startedAt = Date()
        if isFullSyncInFlight {
            pendingFollowUpSync = true
            while isFullSyncInFlight && Date().timeIntervalSince(startedAt) < 1.5 && !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(100))
            }
        } else if scope == .inbox && categorySlug == "quarantine" {
            await syncSpecialMailbox("junk", deferHeavyWork: true)
        } else if scope == .inbox {
            try? await performFullSync(silent: false, syncSecondaryFolders: true, deferHeavyWork: true)
        } else {
            await syncSpecialMailbox(scope.rawValue, deferHeavyWork: true)
        }

        let elapsed = Date().timeIntervalSince(startedAt)
        if elapsed < 0.35 && !Task.isCancelled {
            let remainingMs = max(1, Int((0.35 - elapsed) * 1000))
            try? await Task.sleep(for: .milliseconds(remainingMs))
        }
    }

    // MARK: - Archive, Trash, Restore, Permanent Delete, Bulk Actions, Drafts, Contacts & Security

    public func expandThreadMessageIds(_ rowIds: [String]) -> [String] {
        let base = Array(Set(rowIds)).filter { !$0.isEmpty }
        guard !base.isEmpty else { return [] }
        guard groupByThread else { return base }

        var seen: Set<String> = []
        var expanded: [String] = []
        for id in base {
            if let row = messageRows.first(where: { $0.id == id }) {
                for mid in row.threadMessageIds where seen.insert(mid).inserted {
                    expanded.append(mid)
                }
            }
            if let dbIds = try? store.messageIdsInSameThreadAndScope(
                messageId: id,
                mailboxScope: selectedMailboxScope,
                categorySlug: selectedCategorySlug
            ) {
                for mid in dbIds where seen.insert(mid).inserted {
                    expanded.append(mid)
                }
            }
            if seen.insert(id).inserted {
                expanded.append(id)
            }
        }
        return expanded
    }

    public func moveMessages(_ messageIds: [String], to destination: String) async {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty else { return }

        // Clear selection for moved items immediately for crisp UI response
        selectedMessageIds.subtract(ids)
        if let single = _singleSelectedId, ids.contains(single) {
            _singleSelectedId = nil
        }

        if let token = currentToken, let client = try? makeClient() {
            try? store.applyLocalMailboxMove(messageIds: ids, destination: destination, queueOffline: false)
            reloadFromLocalStore()
            do {
                let updated = try await client.moveMessages(token: token, messageIds: ids, destination: destination)
                try? store.upsertMessagesFromWire(updated, newSyncSeq: nil)
                reloadFromLocalStore()
            } catch {
                try? store.applyLocalMailboxMove(messageIds: ids, destination: destination, queueOffline: true)
            }
        } else {
            try? store.applyLocalMailboxMove(messageIds: ids, destination: destination, queueOffline: true)
            reloadFromLocalStore()
        }
    }

    public func emptyBin() async {
        if selectedMailboxScope == .trash || selectedMessage?.mailbox == "Trash" {
            selectedMessageIds = []
            _singleSelectedId = nil
        }

        if let token = currentToken, let client = try? makeClient() {
            _ = try? store.deleteAllTrashMessages(queueOffline: false)
            reloadFromLocalStore()
            do {
                _ = try await client.emptyTrash(token: token)
            } catch CennadAPIError.unauthorized {
                try? logout()
            } catch {
                try? store.enqueueEmptyTrashMutation()
                lastErrorMessage = error.localizedDescription
            }
        } else {
            _ = try? store.deleteAllTrashMessages(queueOffline: true)
            reloadFromLocalStore()
        }
    }

    public func setReadBulk(_ messageIds: [String], read: Bool) async {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty else { return }
        let mode = read ? "add" : "remove"
        await mutateFlagsBulk(messageIds: ids, mode: mode, flags: ["\\Seen"])
    }

    public func setFlaggedBulk(_ messageIds: [String], flagged: Bool) async {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty else { return }
        let mode = flagged ? "add" : "remove"
        await mutateFlagsBulk(messageIds: ids, mode: mode, flags: ["\\Flagged"])
    }

    private func mutateFlagsBulk(messageIds: [String], mode: String, flags: [String]) async {
        if let token = currentToken, let client = try? makeClient() {
            try? store.applyLocalBulkFlagUpdate(messageIds: messageIds, mode: mode, flags: flags, queueOffline: false)
            reloadFromLocalStore()
            do {
                let updated = try await client.bulkUpdateFlags(token: token, messageIds: messageIds, mode: mode, flags: flags)
                try? store.upsertMessagesFromWire(updated, newSyncSeq: nil)
                reloadFromLocalStore()
            } catch {
                try? store.applyLocalBulkFlagUpdate(messageIds: messageIds, mode: mode, flags: flags, queueOffline: true)
            }
        } else {
            try? store.applyLocalBulkFlagUpdate(messageIds: messageIds, mode: mode, flags: flags, queueOffline: true)
            reloadFromLocalStore()
        }
    }

    public func markVerdictBulk(
        _ messageIds: [String],
        verdict: String,
        categorySlug: String,
        priority: String? = nil,
        recordInGuide: Bool = false
    ) async {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty else { return }

        for id in ids {
            rejectedCategoriesByMessageId.removeValue(forKey: id)
        }

        let shouldClearSelection =
            (verdict == "junk") ||
            (selectedCategorySlug != nil && selectedCategorySlug != categorySlug) ||
            (showPriorityOnly && priority != nil && priority != "urgent")
        if shouldClearSelection {
            selectedMessageIds.subtract(ids)
            if let single = _singleSelectedId, ids.contains(single) {
                _singleSelectedId = nil
            }
        }

        let excerptsById: [String: String] = {
            guard recordInGuide || priority != nil else { return [:] }
            var map: [String: String] = [:]
            for id in ids {
                if let msg = try? store.getMessage(id: id) {
                    let text = msg.readablePlainTextBody
                    if !text.isEmpty {
                        map[id] = String(text.prefix(320))
                    }
                }
            }
            return map
        }()

        guard let token = currentToken, let client = try? makeClient() else {
            for id in ids {
                try? store.applyLocalFeedback(
                    messageId: id,
                    verdict: verdict,
                    categorySlug: categorySlug,
                    bodyExcerpt: excerptsById[id],
                    priority: priority,
                    recordInGuide: recordInGuide,
                    queueOffline: true
                )
            }
            reloadFromLocalStore()
            return
        }

        for id in ids {
            try? store.applyLocalFeedback(
                messageId: id,
                verdict: verdict,
                categorySlug: categorySlug,
                bodyExcerpt: excerptsById[id],
                priority: priority,
                recordInGuide: recordInGuide,
                queueOffline: false
            )
        }
        reloadFromLocalStore()

        let results = await withTaskGroup(
            of: (String, CennadAPIClient.FeedbackResponse?).self,
            returning: [(String, CennadAPIClient.FeedbackResponse?)].self
        ) { group in
            for id in ids {
                let excerpt = excerptsById[id]
                group.addTask {
                    let res = try? await client.submitFeedback(
                        token: token,
                        messageId: id,
                        verdict: verdict,
                        categorySlug: categorySlug,
                        bodyExcerpt: excerpt,
                        priority: priority,
                        recordInGuide: recordInGuide
                    )
                    return (id, res)
                }
            }
            var collected: [(String, CennadAPIClient.FeedbackResponse?)] = []
            collected.reserveCapacity(ids.count)
            for await item in group {
                collected.append(item)
            }
            return collected
        }

        var wireMessages: [MessageWireDTO] = []
        for (id, res) in results {
            if let res {
                if let pb = res.playbook {
                    self.playbook = pb
                    try? store.savePlaybook(pb)
                }
                wireMessages.append(res.message)
            } else {
                try? store.applyLocalFeedback(
                    messageId: id,
                    verdict: verdict,
                    categorySlug: categorySlug,
                    bodyExcerpt: excerptsById[id],
                    priority: priority,
                    recordInGuide: recordInGuide,
                    queueOffline: true
                )
            }
        }

        if !wireMessages.isEmpty {
            try? store.upsertMessagesFromWire(wireMessages, newSyncSeq: nil)
        }
        reloadFromLocalStore()
    }

    public func reportWrongCategory(messageId: String) async {
        await reportWrongCategoryBulk([messageId])
    }

    public func reportWrongCategoryBulk(_ messageIds: [String]) async {
        let ids = Array(Set(messageIds)).filter { !$0.isEmpty }
        guard !ids.isEmpty,
              let token = currentToken,
              let client = try? makeClient() else { return }

        reclassifyingMessageIds.formUnion(ids)
        defer {
            reclassifyingMessageIds.subtract(ids)
        }

        let canUseOnDevice = (onDeviceClassifierOverride != nil) || onDeviceAIAvailability.isAvailable
        let useOnDevice = llmSettings.mode == "on_device" && canUseOnDevice

        for id in ids {
            await ensureMessageHydrated(id)
            guard let msg = try? store.getMessage(id: id) else { continue }

            var excluded = rejectedCategoriesByMessageId[id] ?? []
            excluded.insert(msg.categorySlug)
            let allSlugs = Set(categories.map(\.slug))
            if !allSlugs.isEmpty && excluded.isSuperset(of: allSlugs) {
                excluded = [msg.categorySlug]
            }
            rejectedCategoriesByMessageId[id] = excluded

            do {
                let updated: MessageWireDTO
                if useOnDevice {
                    let candidateCats = categories.filter { !excluded.contains($0.slug) }
                    let catsToPass = candidateCats.isEmpty ? categories : candidateCats
                    let rejectedNames = categories
                        .filter { excluded.contains($0.slug) }
                        .map(\.name)

                    let accountCtx = accounts.first(where: { $0.id == msg.accountId })?.formattedTriageContext
                    let globalCtx = generalPreferences["global_triage_context"]
                    let knownContactEmails = Set(contactsBridge.contactsByEmail.keys)
                    let isKnown = knownContactEmails.contains(msg.fromAddress.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
                    let corrections = (try? store.recentManualCorrections(
                        forFromAddress: msg.fromAddress,
                        fromDomain: msg.fromDomain,
                        limit: 5
                    )) ?? []
                    let pbMarkdown = playbook?.markdown
                    let customOverride = onDeviceClassifierOverride
                    let rawRes: OnDeviceTriageResult = try await {
                        if let customOverride {
                            return try await customOverride(msg, catsToPass, pbMarkdown)
                        }
                        return try await OnDeviceTriageClassifier.classify(
                            message: msg,
                            categories: categories,
                            playbookMarkdown: pbMarkdown,
                            manualCorrections: corrections,
                            accountContext: accountCtx,
                            globalContext: globalCtx,
                            isKnownContact: isKnown,
                            rejectedCategorySlugs: excluded,
                            rejectedCategoryNames: rejectedNames,
                            previousReasoning: msg.aiReasoning
                        )
                    }()

                    let hasBody = msg.isHydrated || !msg.readablePlainTextBody.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    let verdict = CennadAPIClient.DeviceTriageVerdictPayload(
                        messageId: id,
                        categorySlug: rawRes.categorySlug,
                        priority: rawRes.priority,
                        spamScore: rawRes.spamScore,
                        reasoning: rawRes.reasoning,
                        modelUsed: rawRes.modelUsed,
                        excludedCategorySlugs: Array(excluded).sorted(),
                        hasBody: hasBody
                    )
                    let returned = try await client.submitDeviceTriageVerdicts(token: token, verdicts: [verdict])
                    guard let first = returned.first else { continue }
                    updated = first
                } else {
                    let rawText = msg.readablePlainTextBody.trimmingCharacters(in: .whitespacesAndNewlines)
                    let excerpt = rawText.isEmpty ? nil : String(rawText.prefix(2_500))
                    updated = try await client.reclassifyWrongCategory(
                        token: token,
                        messageId: id,
                        excludedCategorySlugs: Array(excluded).sorted(),
                        bodyExcerpt: excerpt
                    )
                }

                try? store.upsertMessagesFromWire([updated], newSyncSeq: nil)
                if let activeSlug = selectedCategorySlug, activeSlug != updated.categorySlug {
                    selectedMessageIds.remove(id)
                    if _singleSelectedId == id {
                        _singleSelectedId = nil
                    }
                }
                reloadFromLocalStore()
            } catch {
                lastErrorMessage = error.localizedDescription
            }
        }
    }

    public func translateMessage(_ message: StoredMessage) async throws -> MessageTranslationResult {
        let langCode = effectiveTranslationLanguageCode
        let cacheKey = "\(message.id)|\(langCode)"
        if let cached = translatedMessages[cacheKey] {
            return cached
        }

        if !message.isHydrated {
            await ensureMessageHydrated(message.id)
        }
        let currentMsg = (try? store.getMessage(id: message.id)) ?? message
        let translatableBody = currentMsg.nonQuotedPlainTextBody.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !translatableBody.isEmpty else {
            throw EmailTranslationError.emptyBody
        }

        let targetDisplay = effectiveTranslationLanguageDisplayName
        let targetLLM = TranslationLanguageOption.llmTargetLanguageName(for: translationTargetLanguage)

        if let handler = translationHandlerOverride {
            let overridden = try await handler(currentMsg, translatableBody, targetDisplay)
            translatedMessages[cacheKey] = overridden
            return overridden
        }

        let mode = llmSettings.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if mode == "disabled" {
            throw EmailTranslationError.aiDisabled
        }

        if mode == "on_device" {
            if onDeviceAIAvailability.isAvailable {
                do {
                    let localResult = try await EmailTranslator.translateOnDevice(
                        subject: currentMsg.cleanSubject,
                        bodyText: translatableBody,
                        targetLanguage: targetLLM,
                        displayTargetLanguage: targetDisplay
                    )
                    translatedMessages[cacheKey] = localResult
                    return localResult
                } catch {
                    if !(llmSettings.serverLlmAvailable && currentToken != nil) {
                        throw error
                    }
                }
            } else if !(llmSettings.serverLlmAvailable && currentToken != nil) {
                throw EmailTranslationError.onDeviceUnavailable(onDeviceAIAvailability.statusSummary)
            }
        }

        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let rawResult = try await client.translateMessage(
            token: token,
            messageId: currentMsg.id,
            targetLanguage: targetLLM,
            subject: currentMsg.cleanSubject,
            bodyText: translatableBody
        )
        let normalized = MessageTranslationResult(
            translatedSubject: rawResult.translatedSubject,
            translatedBody: rawResult.translatedBody,
            detectedLanguage: rawResult.detectedLanguage,
            targetLanguage: rawResult.targetLanguage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? targetDisplay
                : rawResult.targetLanguage,
            modelUsed: rawResult.modelUsed
        )
        translatedMessages[cacheKey] = normalized
        return normalized
    }

    public func stageDraftAttachment(
        draftId: UUID,
        sourceURL: URL,
        isCloudShare: Bool = false
    ) throws -> DraftAttachment {
        try store.stageDraftAttachment(draftId: draftId, sourceURL: sourceURL, isCloudShare: isCloudShare)
    }

    public func uploadFileShare(
        fileURL: URL,
        filename: String,
        contentType: String,
        ttlDays: Int? = nil,
        progressHandler: (@Sendable (Double) -> Void)? = nil
    ) async throws -> FileShareDTO {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        let uploaded = try await client.uploadFileShare(
            token: token,
            fileURL: fileURL,
            filename: filename,
            contentType: contentType,
            ttlDays: ttlDays,
            progressHandler: progressHandler
        )
        sharedFiles.removeAll { $0.id == uploaded.id }
        sharedFiles.insert(uploaded, at: 0)
        return uploaded
    }

    public func refreshFileShares() async {
        guard !isDemoMode else { return }
        guard let token = currentToken, let client = try? makeClient() else { return }
        if let list = try? await client.listFileShares(token: token) {
            sharedFiles = list
        }
    }

    public func deleteFileShare(id: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.deleteFileShare(token: token, shareId: id)
        sharedFiles.removeAll { $0.id == id }
    }

    public func saveDraft(_ draft: ComposeDraft) {
        guard let token = currentToken, let client = try? makeClient() else {
            try? store.saveLocalDraft(draft, queueOffline: true)
            drafts = (try? store.listLocalDrafts()) ?? []
            outboxMessages = (try? store.listOutboxMessages()) ?? []
            return
        }
        try? store.saveLocalDraft(draft, queueOffline: false)
        drafts = (try? store.listLocalDrafts()) ?? []
        outboxMessages = (try? store.listOutboxMessages()) ?? []
        let prevTask = draftTasksById[draft.id]
        draftTasksById[draft.id] = Task { @MainActor [weak self] in
            _ = await prevTask?.value
            guard let self, !Task.isCancelled else { return }
            do {
                _ = try await client.upsertDraft(token: token, draft: draft)
            } catch {
                try? self.store.saveLocalDraft(draft, queueOffline: true)
            }
        }
    }

    public func deleteDraft(id: UUID) {
        guard let token = currentToken, let client = try? makeClient() else {
            try? store.deleteLocalDraft(id: id, queueOffline: true)
            drafts = (try? store.listLocalDrafts()) ?? []
            outboxMessages = (try? store.listOutboxMessages()) ?? []
            return
        }
        try? store.deleteLocalDraft(id: id, queueOffline: false)
        drafts = (try? store.listLocalDrafts()) ?? []
        outboxMessages = (try? store.listOutboxMessages()) ?? []
        let prevTask = draftTasksById[id]
        draftTasksById[id] = Task { @MainActor [weak self] in
            _ = await prevTask?.value
            guard let self, !Task.isCancelled else { return }
            do {
                try await client.deleteDraft(token: token, draftId: id)
            } catch {
                try? self.store.deleteLocalDraft(id: id, queueOffline: true)
            }
        }
    }

    public func suggestContacts(for query: String, limit: Int = 6) -> [ContactSuggestion] {
        var combined: [ContactSuggestion] = []
        var seen = Set<String>()

        for local in contactsBridge.suggest(matching: query, limit: limit) {
            if seen.insert(local.address).inserted {
                combined.append(local)
            }
        }

        let dbMatches = (try? store.suggestContacts(query: query, limit: limit)) ?? []
        for item in dbMatches where combined.count < limit {
            if seen.insert(item.address).inserted {
                combined.append(item)
            }
        }

        return Array(combined.prefix(limit))
    }

    public func localContact(forEmail email: String) -> LocalContactEntry? {
        _ = contactsRevision
        return contactsBridge.lookup(email: email)
    }

    @discardableResult
    public func requestContactsAccess() async -> Bool {
        let granted = await contactsBridge.requestAccessAndReload()
        contactsAuthorizationState = contactsBridge.authorizationState
        localContactsLoadedCount = contactsBridge.uniqueContactCount
        contactsRevision &+= 1
        if granted, let token = currentToken, let client = try? makeClient() {
            await syncBlindContactsIfNeeded(client: client, token: token)
        }
        return granted
    }

    private func handleLocalContactsUpdated() {
        contactsAuthorizationState = contactsBridge.authorizationState
        localContactsLoadedCount = contactsBridge.uniqueContactCount
        contactsRevision &+= 1
        guard let token = currentToken, let client = try? makeClient() else { return }
        Task {
            await syncBlindContactsIfNeeded(client: client, token: token)
        }
    }

    private func syncBlindContactsIfNeeded(client: CennadAPIClient, token: String) async {
        guard contactsBridge.authorizationState.isGranted,
              let hmacKey = contactHmacKeyBase64, !hmacKey.isEmpty else { return }

        let emails = Array(contactsBridge.contactsByEmail.keys)
        let computed = await Task.detached(priority: .utility) {
            LocalContactsBridge.computeBlindDigests(emails: emails, hmacKeyBase64: hmacKey)
        }.value

        guard let computed, computed.fingerprint != lastUploadedContactsFingerprint else { return }

        if let resp = try? await client.syncBlindContactDigests(token: token, digests: computed.digests) {
            lastUploadedContactsFingerprint = computed.fingerprint
            if resp.rescuedCount > 0 {
                // Pull updated metadata immediately if quarantined contacts were rescued
                if let cursor = try? store.lastSyncSeq(),
                   let delta = try? await client.syncDelta(token: token, sinceSeq: cursor) {
                    try? store.upsertMessagesFromWire(delta.messages, newSyncSeq: delta.syncSeq)
                    reloadFromLocalStore()
                }
            }
        }
    }

    public func messagesInThread(for message: StoredMessage) -> [StoredMessage] {
        _ = hydrationRevision
        return (try? store.messagesInThread(for: message)) ?? [message]
    }

    public func registerAPNsDeviceToken(_ hexToken: String, deviceName: String = "Cennad iOS") {
        let clean = hexToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        pendingAPNsTokenHex = clean
        guard let token = currentToken, let client = try? makeClient() else { return }
        Task {
            try? await client.registerPushToken(token: token, apnsToken: clean, deviceName: deviceName)
        }
    }

    public func refreshSessions() async {
        guard !isDemoMode else { return }
        guard let token = currentToken, let client = try? makeClient() else { return }
        if let list = try? await client.listSessions(token: token) {
            activeSessions = list
        }
    }

    public func revokeSession(id: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.revokeSession(token: token, sessionId: id)
        activeSessions.removeAll { $0.id == id }
    }

    public func changePassword(currentPassword: String, newPassword: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.changePassword(token: token, currentPassword: currentPassword, newPassword: newPassword)
        await refreshSessions()
    }

    public func deleteAccount(password: String) async throws {
        guard let token = currentToken else { throw CennadAPIError.unauthorized }
        let client = try makeClient()
        try await client.deleteAccount(token: token, password: password)
        authToken = nil
        try logout()
    }

    public func resetPaginationAndReload() {
        currentListLimit = listPageSize
        reloadFromLocalStore()
    }

    public func handleSearchQueryChanged() {
        resetPaginationAndReload()
        serverSearchTask?.cancel()
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2 else {
            isSearchingServer = false
            lastServerSearchKey = ""
            serverSearchMatchedRows = []
            reloadMessageWindowOnly()
            return
        }
        serverSearchMatchedRows = []
        serverSearchTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(400))
            guard !Task.isCancelled, let self else { return }
            await self.executeServerSearch(trimmed)
        }
    }

    public func triggerServerSearchNow() {
        serverSearchTask?.cancel()
        let trimmed = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= 2 else { return }
        serverSearchTask = Task { @MainActor [weak self] in
            await self?.executeServerSearch(trimmed, force: true)
        }
    }

    public func executeServerSearch(_ query: String, force: Bool = false) async {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let mailboxParam: String = {
            switch selectedMailboxScope {
            case .inbox: return selectedCategorySlug == "quarantine" ? "junk" : "all"
            case .sent: return "sent"
            case .archive: return "archive"
            case .trash: return "trash"
            }
        }()
        let searchKey = "\(mailboxParam)::\(trimmed)"
        guard trimmed.count >= 2,
              force || searchKey != lastServerSearchKey,
              let token = currentToken,
              let client = try? makeClient() else { return }

        isSearchingServer = true
        defer { isSearchingServer = false }

        do {
            let found = try await client.searchMessages(
                token: token,
                query: trimmed,
                mailbox: mailboxParam,
                limit: 40
            )
            guard !Task.isCancelled,
                  searchQuery.trimmingCharacters(in: .whitespacesAndNewlines) == trimmed else { return }

            let storeRef = self.store
            let foundRows = try await Task.detached(priority: .utility) {
                try storeRef.upsertSearchDiscoveredMessages(found)
                return try storeRef.listMessageRows(matchingIds: found.map(\.id))
            }.value

            lastServerSearchKey = searchKey
            serverSearchMatchedRows = foundRows
            reloadMessageWindowOnly()
        } catch {
            // Preserve local FTS5 results seamlessly if offline
        }
    }

    public func loadOlderMessagesFromServer() async {
        guard !isLoadingOlderFromServer,
              hasOlderMessagesOnServer,
              let token = currentToken,
              let client = try? makeClient() else { return }

        isLoadingOlderFromServer = true
        defer { isLoadingOlderFromServer = false }

        let beforeDate = (try? store.oldestMessageDate(
            mailboxScope: selectedMailboxScope,
            categorySlug: selectedCategorySlug
        )) ?? Date()

        let mailboxParam: String? = {
            switch selectedMailboxScope {
            case .inbox: return nil
            case .sent: return "Sent"
            case .archive: return "Archive"
            case .trash: return "Trash"
            }
        }()

        do {
            let res = try await client.fetchOlderMessages(
                token: token,
                beforeDate: beforeDate,
                limit: 100,
                mailbox: mailboxParam,
                categorySlug: selectedCategorySlug
            )
            let storeRef = self.store
            let fetchedMsgs = res.messages
            try await Task.detached(priority: .utility) {
                try storeRef.upsertMessagesFromWire(fetchedMsgs, newSyncSeq: nil)
            }.value
            hasOlderMessagesOnServer = res.hasMore
            try? store.setLocalSetting(res.hasMore ? "1" : "0", forKey: "has_older_on_server")
            currentListLimit += fetchedMsgs.count
            reloadFromLocalStore()
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func loadMoreMessages() {
        guard hasMoreMessages else { return }
        currentListLimit += listPageSize
        reloadMessageWindowOnly()
    }

    public func loadMoreMessagesIfNearEnd(appearingRowId: String) {
        guard hasMoreMessages && !isLoadingMorePage else { return }
        if messageRows.suffix(15).contains(where: { $0.id == appearingRowId }) {
            isLoadingMorePage = true
            Task { @MainActor [weak self] in
                guard let self else { return }
                defer { self.isLoadingMorePage = false }
                self.loadMoreMessages()
            }
        }
    }

    public func reloadFromLocalStore() {
        let newAccounts = (try? store.listAccounts()) ?? []
        if newAccounts != accounts { accounts = newAccounts }
        let newCategories = (try? store.listCategories()) ?? []
        if newCategories != categories { categories = newCategories }
        let newSenderPrefs = (try? store.allSenderViewPreferences()) ?? [:]
        if newSenderPrefs != senderPlainTextPreferences { senderPlainTextPreferences = newSenderPrefs }
        let newGenPrefs = (try? store.allGeneralPreferences()) ?? [:]
        if newGenPrefs != generalPreferences { generalPreferences = newGenPrefs }
        let newLLM = (try? store.loadLLMSettings()) ?? SyncedLLMSettingsDTO()
        if newLLM != llmSettings { llmSettings = newLLM }
        let newDrafts = (try? store.listLocalDrafts()) ?? []
        if newDrafts != drafts { drafts = newDrafts }
        let newOutbox = (try? store.listOutboxMessages()) ?? []
        if newOutbox != outboxMessages { outboxMessages = newOutbox }
        if let counts = try? store.sidebarCounts() {
            if counts.byCategory != categoryCounts { categoryCounts = counts.byCategory }
            if counts.nonJunk != totalNonJunkCount { totalNonJunkCount = counts.nonJunk }
            if counts.urgent != totalUrgentCount { totalUrgentCount = counts.urgent }
        }
        if let unreadCounts = try? store.unreadSidebarCounts() {
            if unreadCounts.byCategory != unreadCategoryCounts { unreadCategoryCounts = unreadCounts.byCategory }
            if unreadCounts.nonJunk != unreadNonJunkCount { unreadNonJunkCount = unreadCounts.nonJunk }
            if unreadCounts.urgent != unreadUrgentCount { unreadUrgentCount = unreadCounts.urgent }
        }

        refreshNewMessageBuckets()
        reloadMessageWindowOnly()
    }

    private func scheduleCoalescedLocalReload() {
        let now = Date()
        let elapsed = now.timeIntervalSince(lastCoalescedReloadAt)
        if elapsed >= 1.0 && coalescedReloadTask == nil {
            lastCoalescedReloadAt = now
            reloadFromLocalStore()
            return
        }
        guard coalescedReloadTask == nil else { return }
        let remainingMs = max(150, Int((1.0 - elapsed) * 1000))
        coalescedReloadTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(remainingMs))
            guard let self, !Task.isCancelled else { return }
            self.coalescedReloadTask = nil
            self.lastCoalescedReloadAt = Date()
            self.reloadFromLocalStore()
        }
    }

    public var currentMailboxBucketKey: String? {
        guard selectedMailboxScope == .inbox else { return nil }
        if showPriorityOnly { return MailStore.priorityBucketKey }
        if let slug = selectedCategorySlug { return MailStore.categoryBucketKey(slug) }
        return MailStore.allInboxBucketKey
    }

    public func hasNewMessagesSinceLastViewed(forBucket bucketKey: String) -> Bool {
        bucketsWithNewMessages.contains(bucketKey)
    }

    public func setMessageListVisible(_ visible: Bool) {
        isMessageListVisible = visible
        if visible {
            #if os(iOS)
            scheduleDeferredBucketWatermarkRefresh(markCurrentAsViewed: true)
            #else
            markCurrentBucketViewed()
            #endif
        }
    }

    public func markCurrentBucketViewed() {
        guard let bucketKey = currentMailboxBucketKey else { return }
        markBucketViewed(bucketKey)
    }

    public func markBucketViewed(_ bucketKey: String) {
        let latest = (try? store.bucketLatestTimestamps()) ?? [:]
        let ts = latest[bucketKey] ?? 0
        let advanced = (try? store.markBucketViewed(bucketKey, upTo: ts)) ?? false
        bucketsWithNewMessages.remove(bucketKey)
        refreshOtherCategoriesNewSummaries(latestTimestamps: latest)
        if advanced && ts > 0 {
            queueBucketWatermarksSync([bucketKey: ts])
        }
    }

    private func scheduleDeferredBucketWatermarkRefresh(markCurrentAsViewed: Bool) {
        bucketWatermarkTask?.cancel()
        if markCurrentAsViewed,
           let key = currentMailboxBucketKey,
           bucketsWithNewMessages.contains(key) {
            bucketsWithNewMessages.remove(key)
        }

        let targetBucketKey = markCurrentAsViewed ? currentMailboxBucketKey : nil
        let scope = selectedMailboxScope
        let currentSlug = selectedCategorySlug
        let cats = categories
        let storeRef = self.store

        bucketWatermarkTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(120))
            guard !Task.isCancelled, let self else { return }

            let result = await Task.detached(priority: .utility) { () -> (bucketKey: String?, latestTs: Double, advanced: Bool, summaries: [OtherCategoryNewSummary]?) in
                let latest = (try? storeRef.bucketLatestTimestamps()) ?? [:]
                var advanced = false
                var latestTs: Double = 0
                if let key = targetBucketKey {
                    latestTs = latest[key] ?? 0
                    advanced = (try? storeRef.markBucketViewed(key, upTo: latestTs)) ?? false
                }
                #if os(iOS)
                let summaries: [OtherCategoryNewSummary]?
                if scope == .inbox, currentSlug != nil {
                    summaries = (try? storeRef.otherCategoryNewCounts(
                        excluding: currentSlug,
                        categories: cats,
                        latestTimestamps: latest
                    )) ?? []
                } else {
                    summaries = []
                }
                #else
                let summaries: [OtherCategoryNewSummary]? = nil
                #endif
                return (targetBucketKey, latestTs, advanced, summaries)
            }.value

            guard !Task.isCancelled else { return }
            if let key = result.bucketKey {
                self.bucketsWithNewMessages.remove(key)
                if result.advanced && result.latestTs > 0 {
                    self.queueBucketWatermarksSync([key: result.latestTs])
                }
            }
            if let summaries = result.summaries, summaries != self.otherCategoriesNewSummaries {
                self.otherCategoriesNewSummaries = summaries
            }
        }
    }

    public func dismissOtherCategoriesNewSummaries() {
        let latest = (try? store.bucketLatestTimestamps()) ?? [:]
        var updates: [String: Double] = [:]
        for item in otherCategoriesNewSummaries {
            let key = MailStore.categoryBucketKey(item.category.slug)
            let ts = latest[key] ?? 0
            let advanced = (try? store.markBucketViewed(key, upTo: ts)) ?? false
            bucketsWithNewMessages.remove(key)
            if advanced && ts > 0 {
                updates[key] = ts
            }
        }
        otherCategoriesNewSummaries = []
        if !updates.isEmpty {
            queueBucketWatermarksSync(updates)
        }
    }

    private func queueBucketWatermarksSync(_ updates: [String: Double]) {
        for (key, ts) in updates where ts > 0 {
            pendingWatermarkUpdates[key] = max(pendingWatermarkUpdates[key] ?? 0, ts)
        }
        guard !pendingWatermarkUpdates.isEmpty else { return }

        watermarkSyncTask?.cancel()
        watermarkSyncTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .milliseconds(350))
            guard !Task.isCancelled, let self else { return }
            let batch = self.pendingWatermarkUpdates
            self.pendingWatermarkUpdates = [:]
            guard !batch.isEmpty else { return }

            guard let token = self.currentToken, let client = try? self.makeClient() else {
                try? self.store.enqueueBucketWatermarksSync(batch)
                return
            }

            do {
                let synced = try await client.patchPreferences(token: token, bucketWatermarks: batch)
                try? self.store.applySyncedPreferences(synced)
            } catch {
                try? self.store.enqueueBucketWatermarksSync(batch)
            }
        }
    }

    private func refreshOtherCategoriesNewSummaries(latestTimestamps: [String: Double]? = nil) {
        guard selectedMailboxScope == .inbox, selectedCategorySlug != nil else {
            if !otherCategoriesNewSummaries.isEmpty {
                otherCategoriesNewSummaries = []
            }
            return
        }
        let updated = (try? store.otherCategoryNewCounts(
            excluding: selectedCategorySlug,
            categories: categories,
            latestTimestamps: latestTimestamps
        )) ?? []
        if updated != otherCategoriesNewSummaries {
            otherCategoriesNewSummaries = updated
        }
    }

    private func refreshNewMessageBuckets() {
        let latest = (try? store.bucketLatestTimestamps()) ?? [:]
        var (seeded, watermarks) = (try? store.bucketWatermarksState()) ?? (false, [:])

        // Upgrade path: if messages already exist locally before any sync runs, establish baseline cleanly
        if !seeded && !isFullSyncInFlight && !latest.isEmpty {
            try? store.seedBucketWatermarks(latest, categorySlugs: categories.map(\.slug))
            seeded = true
            watermarks = latest
            queueBucketWatermarksSync(latest)
        }

        guard seeded else {
            bucketsWithNewMessages = []
            return
        }

        // If the user is actively viewing a mailbox list right now, keep its watermark current
        if isMessageListVisible, let visibleKey = currentMailboxBucketKey {
            let currentMax = latest[visibleKey] ?? 0
            if currentMax > (watermarks[visibleKey] ?? 0) + 0.001 {
                let advanced = (try? store.markBucketViewed(visibleKey, upTo: currentMax)) ?? false
                watermarks[visibleKey] = currentMax
                if advanced && currentMax > 0 {
                    queueBucketWatermarksSync([visibleKey: currentMax])
                }
            }
        }

        let latestUnread = (try? store.bucketLatestTimestamps(unreadOnly: true)) ?? [:]
        var updatedSet = Set<String>()
        for (bucketKey, latestTs) in latestUnread {
            let seenTs = watermarks[bucketKey] ?? 0
            if latestTs > seenTs + 0.001 {
                updatedSet.insert(bucketKey)
            }
        }
        if updatedSet != bucketsWithNewMessages {
            bucketsWithNewMessages = updatedSet
        }
        refreshOtherCategoriesNewSummaries(latestTimestamps: latestUnread)
    }

    private static func sortSearchRows(_ rows: inout [MessageListRow]) {
        rows.sort { lhs, rhs in
            if lhs.receivedAt != rhs.receivedAt {
                return lhs.receivedAt > rhs.receivedAt
            }
            if lhs.cleanPreview.isEmpty != rhs.cleanPreview.isEmpty {
                return !lhs.cleanPreview.isEmpty
            }
            return lhs.id < rhs.id
        }
    }

    private func reloadMessageWindowOnly(refreshOtherSummaries: Bool = true) {
        let limit = max(listPageSize, currentListLimit)
        let threaded = groupByThread
        let scope = selectedMailboxScope
        let trimmedSearch = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)

        let newPriorityRows: [MessageListRow]
        let newMessageRows: [MessageListRow]
        let newHasMore: Bool

        if !trimmedSearch.isEmpty {
            newPriorityRows = []
            let freshRemoteRows: [MessageListRow] = serverSearchMatchedRows.isEmpty
                ? []
                : ((try? store.listMessageRows(matchingIds: serverSearchMatchedRows.map(\.id))) ?? serverSearchMatchedRows)
            if let page = try? store.searchMessageRowsPage(
                query: trimmedSearch,
                mailboxScope: scope,
                categorySlug: nil,
                groupByThread: threaded,
                limit: limit
            ) {
                var combined = page.rows
                var seenIds = Set(combined.flatMap(\.threadMessageIds))
                for remoteRow in freshRemoteRows where seenIds.insert(remoteRow.id).inserted {
                    combined.append(remoteRow)
                }
                Self.sortSearchRows(&combined)
                if threaded {
                    combined = MailStore.collapseIntoThreads(combined)
                }
                newMessageRows = combined
                newHasMore = page.hasMore
            } else {
                var fallbackRows = freshRemoteRows
                Self.sortSearchRows(&fallbackRows)
                if threaded {
                    fallbackRows = MailStore.collapseIntoThreads(fallbackRows)
                }
                newMessageRows = fallbackRows
                newHasMore = false
            }
        } else {
            if let page = try? store.listMessageRowsPage(
                mailboxScope: scope,
                categorySlug: selectedCategorySlug,
                priorityOnly: showPriorityOnly,
                groupByThread: threaded,
                limit: limit
            ) {
                newMessageRows = page.rows
                newHasMore = page.hasMore
            } else {
                newMessageRows = []
                newHasMore = false
            }

            if scope == .inbox && !showPriorityOnly && selectedCategorySlug != "quarantine" {
                var freshPriority = (try? store.listUnreadPriorityRows(
                    categorySlug: selectedCategorySlug,
                    groupByThread: threaded
                )) ?? []
                let freshIds = Set(freshPriority.map(\.id))
                let newMessageRowsById = Dictionary(
                    newMessageRows.map { ($0.id, $0) },
                    uniquingKeysWith: { first, _ in first }
                )
                for prevRow in unreadPriorityRows where selectedMessageIds.contains(prevRow.id) && !freshIds.contains(prevRow.id) {
                    if let updatedRow = newMessageRowsById[prevRow.id] {
                        freshPriority.append(updatedRow)
                    }
                }
                newPriorityRows = freshPriority
            } else {
                newPriorityRows = []
            }
        }

        if !selectedMessageIds.isEmpty {
            let visibleRows = newPriorityRows + newMessageRows
            let topLevelIds = Set(visibleRows.map(\.id))
            var reconciled: Set<String> = []
            var remapped = false
            for id in selectedMessageIds {
                if topLevelIds.contains(id) {
                    reconciled.insert(id)
                } else if let head = visibleRows.first(where: { $0.threadMessageIds.contains(id) }) {
                    reconciled.insert(head.id)
                    remapped = true
                } else {
                    reconciled.insert(id)
                }
            }
            if remapped && reconciled != selectedMessageIds {
                selectedMessageIds = reconciled
            }
        }

        if unreadPriorityRows != newPriorityRows {
            unreadPriorityRows = newPriorityRows
        }
        if messageRows != newMessageRows {
            messageRows = newMessageRows
        }
        if hasMoreMessages != newHasMore {
            hasMoreMessages = newHasMore
        }
        if refreshOtherSummaries {
            refreshOtherCategoriesNewSummaries()
        }
    }

    private func replayOfflineOutbox(client: CennadAPIClient, token: String) async {
        guard let pending = try? store.listPendingMutations() else { return }
        for item in pending {
            guard let id = item.id, let data = item.payloadJSON.data(using: .utf8) else { continue }
            do {
                switch item.kind {
                case "flags":
                    if let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                       let mode = dict["mode"] as? String,
                       let flags = dict["flags"] as? [String] {
                        let updated = try await client.updateFlags(token: token, messageId: item.messageId, mode: mode, flags: flags)
                        try store.upsertMessagesFromWire([updated], newSyncSeq: nil)
                    }
                case "bulk_flags":
                    if let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                       let ids = dict["message_ids"] as? [String],
                       let mode = dict["mode"] as? String,
                       let flags = dict["flags"] as? [String] {
                        let updated = try await client.bulkUpdateFlags(token: token, messageIds: ids, mode: mode, flags: flags)
                        try store.upsertMessagesFromWire(updated, newSyncSeq: nil)
                    }
                case "move":
                    if let dict = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                       let ids = dict["message_ids"] as? [String],
                       let dest = dict["destination"] as? String {
                        let updated = try await client.moveMessages(token: token, messageIds: ids, destination: dest)
                        try store.upsertMessagesFromWire(updated, newSyncSeq: nil)
                    }
                case "feedback":
                    if let dict = try JSONSerialization.jsonObject(with: data) as? [String: String],
                       let verdict = dict["verdict"],
                       let slug = dict["category_slug"] {
                        let res = try await client.submitFeedback(
                            token: token,
                            messageId: item.messageId,
                            verdict: verdict,
                            categorySlug: slug,
                            userNote: dict["user_note"],
                            bodyExcerpt: dict["body_excerpt"],
                            priority: dict["priority"],
                            recordInGuide: dict["record_in_guide"] == "true"
                        )
                        if let pb = res.playbook {
                            self.playbook = pb
                            try? store.savePlaybook(pb)
                        }
                        try store.upsertMessagesFromWire([res.message], newSyncSeq: nil)
                    }
                case "preferences":
                    let synced = try await client.patchPreferencesRaw(token: token, bodyData: data)
                    try store.removePendingMutation(id: id)
                    try store.applySyncedPreferences(synced)
                    continue
                case "draft_upsert":
                    if let draft = try? JSONDecoder().decode(ComposeDraft.self, from: data) {
                        _ = try await client.upsertDraft(token: token, draft: draft)
                    }
                case "draft_delete":
                    if let draftId = UUID(uuidString: item.messageId) {
                        try await client.deleteDraft(token: token, draftId: draftId)
                    }
                case "empty_trash":
                    _ = try await client.emptyTrash(token: token)
                default:
                    break
                }
                try store.removePendingMutation(id: id)
            } catch CennadAPIError.unauthorized {
                try? logout()
                return
            } catch let apiError as CennadAPIError {
                switch apiError {
                case .notFound, .forbidden, .invalidServerURL:
                    // Permanent 4xx poison pill: drop it so later queued edits can still drain
                    try? store.removePendingMutation(id: id)
                    continue
                case .serverError(let code, _) where (400..<500).contains(code) && code != 429:
                    try? store.removePendingMutation(id: id)
                    continue
                default:
                    // Transient 5xx / 429: keep queue intact and retry later
                    return
                }
            } catch {
                // Keep remaining queue intact if still offline
                break
            }
        }
    }
}

/// Thread-safe background cache for fetched attachment bytes so attachment loading never
/// touches `@MainActor` or triggers `@Observable` view churn across the reader pane.
actor AttachmentMemoryCache {
    private var entries: [String: Data] = [:]
    private var order: [String] = []
    private let maxEntries = 32

    func get(_ key: String) -> Data? {
        entries[key]
    }

    func set(_ key: String, data: Data) {
        if entries[key] == nil {
            order.append(key)
            if order.count > maxEntries, let oldest = order.first {
                order.removeFirst()
                entries.removeValue(forKey: oldest)
            }
        }
        entries[key] = data
    }

    func clear() {
        entries.removeAll()
        order.removeAll()
    }
}

// MARK: - Local MCP Bridge Integration

public extension SyncEngine {
    func startMCPBridgeIfEnabled(socketPath: String? = nil) {
        if let socketPath {
            mcpCustomSocketPath = socketPath
        }
        #if os(macOS)
        guard isAuthenticated, mcpSettings.enabled else {
            stopMCPBridge()
            return
        }
        let targetPath = socketPath ?? mcpCustomSocketPath ?? MCPConfigInstaller.defaultSocketURL.path
        if let existing = mcpSocketServer, existing.isRunning, existing.socketPath == targetPath {
            mcpServerRunning = true
            return
        }
        mcpSocketServer?.stop()
        let server = MCPSocketServer(
            socketPath: targetPath,
            backend: SyncEngineMCPBackend(engine: self),
            policy: mcpPolicyEngine
        )
        do {
            try server.start()
            mcpSocketServer = server
            mcpServerRunning = true
        } catch {
            mcpSocketServer = nil
            mcpServerRunning = false
            lastErrorMessage = error.localizedDescription
        }
        #else
        mcpServerRunning = false
        #endif
    }

    func stopMCPBridge() {
        #if os(macOS)
        mcpSocketServer?.stop()
        mcpSocketServer = nil
        #endif
        mcpServerRunning = false
    }

    func resolveMCPApproval(requestId: UUID, decision: MCPApprovalDecision) {
        guard let idx = mcpApprovalQueue.firstIndex(where: { $0.request.id == requestId }) else {
            return
        }
        let item = mcpApprovalQueue.remove(at: idx)
        if decision != .deny {
            mcpPolicyEngine.recordGrant(decision, for: item.request)
        }
        mcpActiveGrantCount = mcpPolicyEngine.activeGrantCount
        mcpPendingApproval = mcpApprovalQueue.first?.request
        item.continuation.resume(returning: decision)
    }

    func revokeAllMCPGrants() {
        mcpPolicyEngine.revokeAllGrants()
        mcpActiveGrantCount = 0
    }

    func clearMCPAuditLog() {
        try? store.clearMCPAuditLog()
        mcpAuditEntries = []
    }

    func refreshMCPAuditLog() {
        mcpAuditEntries = (try? store.listMCPAuditEntries(limit: 100)) ?? []
        mcpActiveGrantCount = mcpPolicyEngine.activeGrantCount
    }

    internal func enqueueMCPApproval(_ request: MCPApprovalRequest) async -> MCPApprovalDecision {
        if mcpPolicyEngine.checkGrant(for: request) {
            return .approveOnce
        }
        return await withCheckedContinuation { cont in
            mcpApprovalQueue.append((request, cont))
            if mcpPendingApproval == nil {
                mcpPendingApproval = request
            }
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(120))
                self?.resolveMCPApproval(requestId: request.id, decision: .deny)
            }
        }
    }

    internal func recordMCPAuditEntry(_ entry: MCPAuditEntry) {
        try? store.appendMCPAuditEntry(entry)
        mcpAuditEntries = (try? store.listMCPAuditEntries(limit: 100)) ?? []
        mcpActiveGrantCount = mcpPolicyEngine.activeGrantCount
    }

    internal func mcpRemoteSearch(
        query: String,
        mailbox: String,
        limit: Int,
        excludedCategories: Set<String>
    ) async throws -> [StoredMessage] {
        guard let token = currentToken else { return [] }
        let client = try makeClient()
        let found = try await client.searchMessages(
            token: token,
            query: query,
            mailbox: mailbox,
            limit: limit
        )
        let storeRef = self.store
        try await Task.detached(priority: .utility) {
            try storeRef.upsertSearchDiscoveredMessages(found)
        }.value
        var out: [StoredMessage] = []
        for dto in found {
            if let slug = dto.categorySlug?.lowercased(), excludedCategories.contains(slug) {
                continue
            }
            if let local = try? store.getMessage(id: dto.id) {
                if !excludedCategories.contains(local.categorySlug.lowercased()) {
                    out.append(local)
                }
            }
        }
        return out
    }

    internal func mcpPrepareReplyPreview(
        messageId: String,
        replyAll: Bool,
        overrideFromAddress: String?,
        overrideTo: [String]?,
        extraCc: [String],
        overrideSubject: String?
    ) throws -> MCPReplyPreview? {
        guard let msg = try store.getMessage(id: messageId) else { return nil }
        let base = replyAll
            ? ComposeDraft.replyAll(to: msg, myAddresses: allMyEmailAddresses, accounts: accounts, includeQuote: false)
            : ComposeDraft.reply(to: msg, accounts: accounts, includeQuote: false)

        let resolvedFrom: String? = {
            if let raw = overrideFromAddress?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty {
                return raw
            }
            return base.fromAddress
        }()

        let resolvedTo = (overrideTo?.isEmpty == false) ? overrideTo! : base.toRecipients
        let resolvedSubject = (overrideSubject?.isEmpty == false) ? overrideSubject! : base.subject

        var mergedCc: [String] = []
        var seen = Set(resolvedTo.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        for addr in base.ccRecipients + extraCc {
            let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
            let norm = trimmed.lowercased()
            if !trimmed.isEmpty && seen.insert(norm).inserted {
                mergedCc.append(trimmed)
            }
        }

        let originalSender: String = {
            let name = (msg.fromName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if name.isEmpty || name.lowercased() == msg.fromAddress.lowercased() {
                return msg.fromAddress
            }
            return "\(name) <\(msg.fromAddress)>"
        }()

        return MCPReplyPreview(
            fromAddress: resolvedFrom,
            to: resolvedTo,
            cc: mergedCc,
            subject: resolvedSubject,
            inReplyTo: base.inReplyTo,
            originalSubject: msg.cleanSubject,
            originalSender: originalSender
        )
    }

    internal func mcpCreateDraft(_ input: MCPDraftInput) async throws -> MCPCreatedDraftResult {
        if let replyId = input.replyToMessageId, input.includeQuote {
            await ensureMessageHydrated(replyId)
        }
        let replyMsg: StoredMessage? = input.replyToMessageId.flatMap { try? store.getMessage(id: $0) }

        let resolvedAccountId: String?
        let resolvedIdentity: MailIdentity?
        if let rawFrom = input.fromAddress?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !rawFrom.isEmpty,
           let match = accounts.lazy.compactMap({ acc in
               acc.effectiveIdentities.first(where: { $0.email.lowercased() == rawFrom }).map { (acc.id, $0) }
           }).first {
            resolvedAccountId = match.0
            resolvedIdentity = match.1
        } else if let replyMsg, let replyResolved = ComposeDraft.resolveReplySender(for: replyMsg, accounts: accounts) {
            resolvedAccountId = replyResolved.accountId
            resolvedIdentity = replyResolved.identity
        } else if let def = defaultSenderAccountAndIdentity {
            resolvedAccountId = def.account.id
            resolvedIdentity = def.identity
        } else {
            resolvedAccountId = replyMsg?.accountId
            resolvedIdentity = nil
        }

        let draftId = UUID()
        var stagedAttachments: [DraftAttachment] = []
        do {
            for path in input.attachmentPaths {
                let sourceURL = URL(fileURLWithPath: path)
                let sizeBytes = ((try? sourceURL.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
                let shouldCloud = fileSharingConfig.enabled && Int64(sizeBytes) >= fileSharingConfig.thresholdBytes
                let att = try store.stageDraftAttachment(
                    draftId: draftId,
                    sourceURL: sourceURL,
                    isCloudShare: shouldCloud
                )
                stagedAttachments.append(att)
            }
        } catch {
            store.cleanupDraftAttachments(draftId: draftId)
            throw error
        }

        let finalBody: String
        let didIncludeQuote: Bool
        if input.includeQuote, let replyMsg {
            let senderLabel = replyMsg.fromName ?? replyMsg.fromAddress
            let dateStr = replyMsg.envelope?.dateRaw ?? "earlier"
            let quoted = replyMsg.readablePlainTextBody
                .components(separatedBy: .newlines)
                .map { "> \($0)" }
                .joined(separator: "\n")
            finalBody = "\(input.bodyText)\n\nOn \(dateStr), \(senderLabel) wrote:\n\(quoted)"
            didIncludeQuote = true
        } else {
            finalBody = input.bodyText
            didIncludeQuote = false
        }

        let effectiveIdentityId: String? = {
            guard let id = resolvedIdentity?.id else { return nil }
            return id.hasPrefix("login-") ? nil : id
        }()

        let draft = ComposeDraft(
            id: draftId,
            accountId: resolvedAccountId,
            identityId: effectiveIdentityId,
            fromAddress: resolvedIdentity?.email ?? input.fromAddress,
            fromName: resolvedIdentity?.displayName,
            toRecipients: input.to,
            ccRecipients: input.cc,
            bccRecipients: input.bcc,
            subject: input.subject,
            bodyText: finalBody,
            inReplyTo: replyMsg?.threadKey,
            references: replyMsg?.threadKey.map { [$0] } ?? [],
            isReply: replyMsg != nil,
            attachments: stagedAttachments
        )

        saveDraft(draft)
        if input.openInComposer {
            mcpDraftToOpen = draft
        }

        return MCPCreatedDraftResult(
            draftId: draftId.uuidString.lowercased(),
            fromAddress: draft.fromAddress,
            to: draft.toRecipients,
            cc: draft.ccRecipients,
            bcc: draft.bccRecipients,
            subject: draft.subject,
            attachments: stagedAttachments,
            openedInComposer: input.openInComposer,
            isReply: replyMsg != nil,
            inReplyTo: replyMsg?.threadKey,
            includedQuote: didIncludeQuote
        )
    }
}

private final class SyncEngineMCPBackend: MCPBackend, @unchecked Sendable {
    private weak var engine: SyncEngine?

    init(engine: SyncEngine) {
        self.engine = engine
    }

    func currentSettings() async -> MCPSettings {
        await MainActor.run { engine?.mcpSettings ?? MCPSettings() }
    }

    func listCategories() async throws -> [CategoryRecord] {
        try await MainActor.run {
            guard let engine else { return [] }
            return try engine.store.listCategories()
        }
    }

    func searchLocal(
        query: String?,
        mailbox: String?,
        categorySlug: String?,
        after: Date?,
        before: Date?,
        excludedCategories: Set<String>,
        limit: Int
    ) async throws -> [StoredMessage] {
        try await MainActor.run {
            guard let engine else { return [] }
            return try engine.store.searchMessagesForMCP(
                query: query,
                mailbox: mailbox,
                categorySlug: categorySlug,
                after: after,
                before: before,
                excludedCategories: excludedCategories,
                limit: limit
            )
        }
    }

    func searchRemote(
        query: String,
        mailbox: String,
        limit: Int,
        excludedCategories: Set<String>
    ) async throws -> [StoredMessage] {
        guard let engine = await MainActor.run(body: { self.engine }) else { return [] }
        return try await engine.mcpRemoteSearch(
            query: query,
            mailbox: mailbox,
            limit: limit,
            excludedCategories: excludedCategories
        )
    }

    func threadOutline(threadKey: String, excludedCategories: Set<String>) async throws -> [StoredMessage] {
        try await MainActor.run {
            guard let engine else { return [] }
            return try engine.store.threadOutlineForMCP(threadKey: threadKey, excludedCategories: excludedCategories)
        }
    }

    func getMessageMetadata(id: String) async throws -> StoredMessage? {
        try await MainActor.run {
            guard let engine else { return nil }
            return try engine.store.getMessage(id: id)
        }
    }

    func hydrateAndLoadMessage(id: String) async throws -> StoredMessage? {
        guard let engine = await MainActor.run(body: { self.engine }) else { return nil }
        await engine.ensureMessageHydrated(id)
        return try await MainActor.run {
            try engine.store.getMessage(id: id)
        }
    }

    func downloadAttachment(messageId: String, partId: String, filename: String) async throws -> Data {
        guard let engine = await MainActor.run(body: { self.engine }) else {
            throw CennadAPIError.unauthorized
        }
        return try await engine.downloadAttachment(messageId: messageId, partId: partId, filename: filename)
    }

    func resolveRemoteImages(for messageId: String, fetchIfNeeded: Bool) async -> [String: String] {
        guard let engine = await MainActor.run(body: { self.engine }) else { return [:] }
        if fetchIfNeeded {
            await engine.loadRemoteImages(for: messageId)
        }
        return await MainActor.run { engine.loadedRemoteImages[messageId] ?? [:] }
    }

    func prepareReplyPreview(
        messageId: String,
        replyAll: Bool,
        overrideFromAddress: String?,
        overrideTo: [String]?,
        extraCc: [String],
        overrideSubject: String?
    ) async throws -> MCPReplyPreview? {
        try await MainActor.run {
            guard let engine else { return nil }
            return try engine.mcpPrepareReplyPreview(
                messageId: messageId,
                replyAll: replyAll,
                overrideFromAddress: overrideFromAddress,
                overrideTo: overrideTo,
                extraCc: extraCc,
                overrideSubject: overrideSubject
            )
        }
    }

    func createDraft(_ input: MCPDraftInput) async throws -> MCPCreatedDraftResult {
        guard let engine = await MainActor.run(body: { self.engine }) else {
            throw CennadAPIError.unauthorized
        }
        return try await engine.mcpCreateDraft(input)
    }

    func requestApproval(_ request: MCPApprovalRequest) async -> MCPApprovalDecision {
        guard let engine = await MainActor.run(body: { self.engine }) else { return .deny }
        return await engine.enqueueMCPApproval(request)
    }

    func recordAudit(_ entry: MCPAuditEntry) async {
        await MainActor.run {
            engine?.recordMCPAuditEntry(entry)
        }
    }
}
