import AppKit
import Combine
import Foundation
import ServiceManagement
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    private static let maxLogEntries = 400
    private static let logTrimThreshold = 500

    @Published var settings: AppSettings
    @Published var password: String = ""
    @Published var selectedSection: AppSection = .dashboard
    @Published var connectionState: ConnectionState = .idle
    @Published var logs: [LogEntry] = []
    @Published var captchaChallenge: CaptchaChallenge?
    @Published var captchaInput: String = ""
    @Published var captchaTitle: String = "输入验证码"
    @Published var captchaSubmitTitle: String = "继续登录"
    @Published var easyTierState: String = "未启动"
    @Published var webUIState: String = "未启动"
    @Published var watchdogState: String = "未启动"
    @Published var missingFields: Set<RequiredField> = []
    @Published var validationMessage: String = ""
    @Published var showLogConsole: Bool = true
    @Published var isProbing: Bool = false
    @Published var probeResults: [ProbeResult] = []
    @Published var redirectURLInput: String = ""
    @Published var showManualParseSheet: Bool = false

    private let configStore: ConfigStore
    private let credentialStore: any CredentialStoring
    private let pathObserver: NetworkPathObserving?
    private let authenticator = AuthenticationService()
    private let studentDialer = StudentDialerService()
    private let probeService: ConnectivityProbeService
    private let easyTier = EasyTierService()
    private let webUI = LocalWebServer()
    private var watchdog: WatchdogService?
    private var loginTask: Task<Void, Never>?
    private var captchaContinuation: CheckedContinuation<String?, Never>?
    private var lastSignature: String = ""
    private var cancellables = Set<AnyCancellable>()
    private var loginGeneration = 0
    private var probeGeneration = 0
    private var probeTask: Task<Void, Never>?
    private var isLogoutInProgress = false
    private var isApplyingLaunchAtLogin = false
    private var lastSessionUsername = ""
    private var automaticLoginRequest: LoginRequest?
    private var recoveryRequiresParameterRefresh = false
    private var isAutomaticLogin = false
    private var automaticConnectionPaused = false

    init(settings initialSettings: AppSettings? = nil, configStore: ConfigStore = ConfigStore(),
         credentialStore: any CredentialStoring = CredentialStore(), pathObserver: NetworkPathObserving? = nil,
         probeService: ConnectivityProbeService = ConnectivityProbeService(), startOnLaunch: Bool = true) {
        self.configStore = configStore
        self.credentialStore = credentialStore
        self.pathObserver = pathObserver
        self.probeService = probeService
        var loaded = initialSettings ?? configStore.load()
        loaded.username = loaded.username.sanitizedAccountIdentifier
        loaded.accountHistory = Self.normalizedAccountHistory(loaded.accountHistory)
        settings = loaded
        log("欢迎使用 InterKnot for macOS")
        log("配置已加载")
        bindAutoSave()
        if startOnLaunch { reconcileLaunchAtLogin() }

        if startOnLaunch && loaded.autoShare {
            startEasyTierServer()
        }
        guard startOnLaunch else { return }
        Task { @MainActor [weak self] in
            do { try await Task.sleep(nanoseconds: 600_000_000) } catch { return }
            guard let self, !self.automaticConnectionPaused else { return }
            if self.settings.enableWatchdog {
                self.enableAutomaticConnection()
            } else if self.settings.autoConnect, self.settings.savePassword, !self.settings.username.isEmpty {
                // Legacy one-shot startup login when continuous maintenance is disabled.
                self.password = self.credentialStore.password(for: self.settings.username, allowUserPrompt: false) ?? ""
                if !self.password.isEmpty { self.login() }
                else { self.log("启动登录等待可用密码，请读取密码或手动登录") }
            }
        }
    }

    func saveSettings() {
        persistSettings(settings)
        log("配置已保存")
    }

    func reloadPassword() {
        password = credentialStore.password(for: settings.username, allowUserPrompt: true) ?? ""
    }

    func selectAccount(_ account: String) {
        settings.username = account.sanitizedAccountIdentifier
        password = ""
    }

    func removeAccountFromHistory(_ account: String) {
        let sanitized = account.sanitizedAccountIdentifier
        guard !sanitized.isEmpty else { return }
        settings.accountHistory.removeAll { $0 == sanitized }
        credentialStore.delete(account: sanitized)
        if settings.username == sanitized {
            settings.username = settings.accountHistory.first ?? ""
            password = ""
        }
        log("已删除账号历史：\(sanitized)")
    }

    func login(account: MultiLoginAccount? = nil, force: Bool = false, automatic: Bool = false) {
        guard !isLogoutInProgress else {
            log("正在注销，已忽略登录请求")
            return
        }
        if case .loggingIn = connectionState, (!force || automatic) {
            log("正在登录，已忽略重复登录请求")
            return
        }
        if case .loggingIn = connectionState, force {
            log("强制重连：取消当前认证请求")
        }
        if !automatic { automaticConnectionPaused = false }
        loginTask?.cancel()
        probeTask?.cancel()
        probeGeneration += 1
        isProbing = false
        probeResults = []
        cancelPendingCaptcha()
        studentDialer.stopHeartbeat()
        loginGeneration += 1
        let generation = loginGeneration

        isAutomaticLogin = automatic
        let username = automatic ? (automaticLoginRequest?.username ?? settings.username)
            : (account?.username.isEmpty == false ? account!.username : settings.username)
        let userIP = account?.userIP.isEmpty == false ? account!.userIP : settings.wlanUserIP
        if !automatic, account == nil,
           password.isEmpty,
           settings.savePassword,
           let savedPassword = credentialStore.password(for: username, allowUserPrompt: true) {
            password = savedPassword
        }
        let request = LoginRequest(
            username: username,
            password: automatic ? (!password.isEmpty ? password : (automaticLoginRequest?.password ?? "")) : password,
            userIP: userIP,
            mode: settings.loginMode
        )

        let willUseStudentDialer = shouldUseStudentDialer(for: request)
        let shouldRefreshUserIP = account == nil && !willUseStudentDialer
            && (settings.autoUpdateUserIP || (automatic && recoveryRequiresParameterRefresh))
        guard validateBeforeLogin(request: request, allowRefreshParameters: shouldRefreshUserIP || willUseStudentDialer) else {
            return
        }

        connectionState = .loggingIn
        if settings.enableWatchdog {
            if watchdog == nil { recoveryRequiresParameterRefresh = true }
            automaticLoginRequest = request
            startWatchdogIfNeeded()
        }
        watchdog?.authenticationStarted()
        logLoginRoute(request, usesStudentDialer: willUseStudentDialer)
        log("准备认证：\(request.username)")

        loginTask = Task { [weak self] in
            guard let self else { return }
            do {
                let preparedRequest = try await self.prepareLoginRequest(request, refreshUserIP: shouldRefreshUserIP)
                try Task.checkCancellation()
                guard self.isCurrentLogin(generation) else { return }
                self.log("开始认证：\(preparedRequest.username)，IP：\(preparedRequest.userIP)")
                let result: LoginResult
                let effectiveRequest: LoginRequest
                if self.shouldUseStudentDialer(for: preparedRequest) {
                    let studentResult = try await studentDialer.login(
                        request: preparedRequest,
                        logger: { [weak self] message in
                            Task { @MainActor in
                                guard let self, self.isCurrentLogin(generation) else { return }
                                self.log(message)
                            }
                        }
                    )
                    try Task.checkCancellation()
                    guard self.isCurrentLogin(generation) else { return }
                    var updatedRequest = preparedRequest
                    updatedRequest.userIP = studentResult.userIP
                    await MainActor.run {
                        if !studentResult.userIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                           studentResult.userIP != "0.0.0.0" {
                            self.settings.wlanUserIP = studentResult.userIP
                        }
                        if !studentResult.acIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                           studentResult.acIP != "0.0.0.0" {
                            self.settings.wlanACIP = studentResult.acIP
                        }
                    }
                    result = studentResult.result
                    effectiveRequest = updatedRequest
                } else {
                    result = try await authenticator.login(
                        request: preparedRequest,
                        settings: settings,
                        captchaProvider: { [weak self] imageData, suggestedCode in
                            await self?.requestCaptcha(
                                imageData: imageData,
                                title: "输入登录验证码",
                                submitTitle: "继续登录",
                                generation: generation,
                                suggestedCode: suggestedCode
                            )
                        },
                        logger: { [weak self] message in
                            Task { @MainActor in
                                guard let self, self.isCurrentLogin(generation) else { return }
                                self.log(message)
                            }
                        }
                    )
                    effectiveRequest = preparedRequest
                }

                guard self.isCurrentLogin(generation), !Task.isCancelled else { return }
                guard result.success else {
                    self.handleLoginFailure(result.message, pauseRecovery: AuthenticationFailurePolicy.shouldPause(result.message))
                    return
                }
                // Preserve the gateway session for logout even if internet access is blocked.
                self.lastSignature = result.signature ?? ""
                self.lastSessionUsername = effectiveRequest.username
                self.log("网关返回：\(result.message)；正在验证外网连通性（最多 5 秒）")
                self.isProbing = true
                let verification = await self.probeService.measure(
                    urlStrings: self.settings.probeURLs.isEmpty ? AppSettings.defaultProbeURLs : self.settings.probeURLs,
                    stopOnFirstSuccess: true,
                    onResult: { [weak self] result in
                        await MainActor.run {
                            guard let self, self.isCurrentLogin(generation), !Task.isCancelled else { return }
                            self.logProbeResult(result)
                        }
                    })
                guard self.isCurrentLogin(generation), !Task.isCancelled else { return }
                self.isProbing = false
                self.probeResults = verification
                guard verification.contains(where: \.success) else {
                    self.studentDialer.stopHeartbeat()
                    self.handleLoginFailure("连接验证失败：5 秒内未确认外网可达，请检查认证参数或检测目标")
                    return
                }
                self.automaticLoginRequest = effectiveRequest
                self.recoveryRequiresParameterRefresh = false
                self.isAutomaticLogin = false
                self.connectionState = .connected(result.message)
                if self.settings.savePassword {
                    self.credentialStore.save(password: effectiveRequest.password, for: effectiveRequest.username)
                } else {
                    self.credentialStore.delete(account: effectiveRequest.username)
                }
                self.settings.username = effectiveRequest.username
                self.rememberAccount(effectiveRequest.username)
                self.configStore.save(self.settings)
                self.log("连接验证成功：\(result.message)")
                self.watchdog?.authenticationFinished(success: true)
                self.startWatchdogIfNeeded(verifiedConnection: true)
            } catch is CancellationError {
                await MainActor.run {
                    guard self.isCurrentLogin(generation) else { return }
                    self.log("登录已取消")
                }
            } catch {
                await MainActor.run {
                    guard self.isCurrentLogin(generation) else { return }
                    let needsConfiguration: Bool
                    switch error {
                    case AppError.invalidURL, AppError.rsaKeyUnavailable: needsConfiguration = true
                    default: needsConfiguration = false
                    }
                    self.handleLoginFailure(error.localizedDescription, pauseRecovery: needsConfiguration)
                }
            }
        }
    }

    func logout() {
        automaticConnectionPaused = true
        automaticLoginRequest = nil
        isAutomaticLogin = false
        isLogoutInProgress = true
        loginGeneration += 1
        probeGeneration += 1
        probeTask?.cancel()
        studentDialer.stopHeartbeat()
        loginTask?.cancel()
        cancelPendingCaptcha()
        isProbing = false
        stopWatchdog()
        let requestedUsername = settings.username
        let sessionSignature = requestedUsername == lastSessionUsername ? lastSignature : ""
        guard !sessionSignature.isEmpty else {
            connectionState = .loggingOut
            log("开始注销")
            Task {
                if shouldUseStudentDialerForCurrentAccount() {
                    await MainActor.run {
                        self.connectionState = .idle
                        self.isLogoutInProgress = false
                        self.lastSignature = ""
                        self.lastSessionUsername = ""
                        self.log("当前在线会话不是本程序建立的学生端会话，缺少 term-url，无法主动通知网关下线；请使用天翼校园网手动下线或等待会话过期", level: "ERROR")
                    }
                } else {
                    await MainActor.run {
                        self.connectionState = .idle
                        self.isLogoutInProgress = false
                        self.log("本地没有网页登录 signature，无法主动通知网关下线；请先重新登录或等待网关会话过期", level: "ERROR")
                    }
                }
            }
            return
        }

        connectionState = .loggingOut
        log("开始注销")
        Task {
            do {
                if sessionSignature == StudentDialerService.signatureMarker {
                    let message = try await studentDialer.logout { [weak self] logMessage in
                        Task { @MainActor in self?.log(logMessage) }
                    }
                    await MainActor.run {
                        self.connectionState = .idle
                        self.lastSignature = ""
                        self.lastSessionUsername = ""
                        self.isLogoutInProgress = false
                        self.log(message)
                    }
                    return
                }
                await MainActor.run {
                    self.log("发送下线请求：\(self.resolvedUserIP())")
                }
                let message = try await authenticator.logout(
                    settings: settings,
                    userIP: resolvedUserIP(),
                    account: lastSessionUsername,
                    signature: sessionSignature
                )
                await MainActor.run {
                    self.connectionState = .idle
                    self.lastSignature = ""
                    self.lastSessionUsername = ""
                    self.isLogoutInProgress = false
                    self.log("成功发送下线请求")
                    self.log(message)
                }
            } catch {
                await MainActor.run {
                    self.isLogoutInProgress = false
                    self.fail("下线失败：\(error.localizedDescription)")
                }
            }
        }
    }

    func runMultiLogin() {
        let accounts = settings.multiAccounts.filter { $0.enabled && !$0.username.isEmpty }
        guard !accounts.isEmpty else {
            fail("没有可用的多拨账号")
            return
        }

        log("开始多拨，共 \(accounts.count) 个账号")
        Task { [weak self] in
            guard let self else { return }
            for account in accounts {
                let request = LoginRequest(
                    username: account.username,
                    password: account.password.isEmpty ? self.password : account.password,
                    userIP: account.userIP.isEmpty ? self.resolvedUserIP() : account.userIP,
                    mode: self.settings.loginMode
                )
                await self.runSingleMultiLogin(request: request, label: account.label)
            }
            await MainActor.run {
                self.log("多拨流程结束")
                self.startWatchdogIfNeeded()
            }
        }
    }

    func detectCampusParameters() {
        log("尝试自动获取认证参数")
        Task { [weak self] in
            guard let self else { return }
            do {
                let params = try await authenticator.detectParameters()
                await MainActor.run {
                    self.settings.esurfingURL = params.esurfingURL
                    self.settings.wlanACIP = params.wlanACIP
                    self.settings.wlanUserIP = params.wlanUserIP
                    self.missingFields.subtract([.esurfingURL, .wlanACIP, .wlanUserIP])
                    self.log("自动获取成功：\(params.esurfingURL), \(params.wlanACIP), \(params.wlanUserIP)")
                }
            } catch {
                self.log("自动获取失败：\(error.localizedDescription)；请连接校园网，或使用手动解析", level: "ERROR")
            }
        }
    }

    func parseRedirectURLInput() {
        do {
            let params = try authenticator.parseParameters(from: redirectURLInput)
            settings.esurfingURL = params.esurfingURL
            settings.wlanACIP = params.wlanACIP
            settings.wlanUserIP = params.wlanUserIP
            missingFields.subtract([.esurfingURL, .wlanACIP, .wlanUserIP])
            validationMessage = ""
            showManualParseSheet = false
            log("已解析跳转地址：\(params.esurfingURL), \(params.wlanACIP), \(params.wlanUserIP)")
        } catch {
            fail("解析跳转地址失败：\(error.localizedDescription)")
        }
    }

    func restoreDefaultRSAPublicKey() {
        settings.rsaPublicKey = AppSettings.defaultRSAPublicKey
        log("已恢复默认 RSA 公钥")
    }

    func syncLaunchAtLoginStatus() {
        settings.launchAtLogin = isLaunchAtLoginEnabled()
    }

    func checkConnectivity() {
        enableAutomaticConnection()
        guard connectionState != .loggingIn else { return }
        guard !isProbing else { return }
        guard !isLogoutInProgress, connectionState != .loggingOut else { return }
        isProbing = true
        probeGeneration += 1
        let generation = probeGeneration
        probeResults = []
        log("开始访问目标检测（并发，最多 5 秒）")
        probeTask = Task { [weak self] in
            guard let self else { return }
            let results = await probeService.measure(urlStrings: settings.probeURLs, onResult: { [weak self] result in
                await MainActor.run {
                    guard let self, generation == self.probeGeneration else { return }
                    self.probeResults.append(result)
                    self.logProbeResult(result)
                }
            })
            guard generation == self.probeGeneration, !Task.isCancelled else { return }
            self.probeResults = results
            self.isProbing = false
            if let fastest = results.filter(\.success).compactMap(\.latencyMS).min() {
                self.log("访问检测完成，最快 \(fastest) ms")
                self.watchdog?.reportReachability(true)
            } else {
                self.markConnectivityLost("外网访问检测失败：所有检测点不可达，未确认连接成功")
                self.watchdog?.reportReachability(false)
            }
        }
    }

    private func logProbeResult(_ result: ProbeResult) {
        log("检测 \(result.target)：\(result.message)" + (result.latencyMS.map { "，\($0) ms" } ?? ""),
            level: result.success ? "INFO" : "ERROR")
    }

    func enableAutomaticConnection() {
        guard settings.enableWatchdog, !automaticConnectionPaused, !isLogoutInProgress, watchdog == nil else { return }
        let username = settings.username.sanitizedAccountIdentifier
        guard !username.isEmpty, username == settings.username else {
            if watchdogState != "等待账号密码" { log("自动保持联网等待有效的主账号和密码") }
            watchdogState = "等待账号密码"
            return
        }
        let availablePassword: String
        if !password.isEmpty { availablePassword = password }
        else if settings.savePassword {
            availablePassword = credentialStore.password(for: username, allowUserPrompt: false) ?? ""
        } else { availablePassword = "" }
        guard !availablePassword.isEmpty else {
            if watchdogState != "等待账号密码" { log("自动保持联网等待可用密码；请手动输入，或点击读取密码以完成 Keychain 授权") }
            watchdogState = "等待账号密码"
            return
        }
        automaticLoginRequest = LoginRequest(username: username, password: availablePassword,
                                             userIP: settings.wlanUserIP, mode: settings.loginMode)
        recoveryRequiresParameterRefresh = true
        if connectionState != .loggingIn {
            connectionState = .recovering("自动保持联网已启用，等待网络检测")
        }
        startWatchdogIfNeeded()
    }

    func startWatchdogIfNeeded(verifiedConnection: Bool = false) {
        guard settings.enableWatchdog, !automaticConnectionPaused, watchdog == nil, automaticLoginRequest != nil else { return }
        let service = WatchdogService(
            observer: pathObserver,
            probe: { [weak self] in
                guard let self else { return false }
                let targets = self.settings.probeURLs.isEmpty ? AppSettings.defaultProbeURLs : self.settings.probeURLs
                return await self.probeService.measure(urlStrings: targets, stopOnFirstSuccess: true).contains(where: \.success)
            },
            reconnect: { [weak self] in
                guard let self, !self.isLogoutInProgress, self.automaticLoginRequest != nil else { return }
                self.log("看门狗触发自动重连")
                self.login(automatic: true)
            },
            stateChanged: { [weak self] phase in
                guard let self else { return }
                self.watchdogState = phase.title
                switch phase {
                case .waitingToRetry(let seconds): self.log("看门狗保留自动恢复，\(seconds) 秒后重试")
                case .waitingForNetwork: self.log("看门狗等待网络恢复")
                default: break
                }
            },
            networkChanged: { [weak self] available in
                guard let self else { return }
                self.invalidateNetworkOperations()
                self.recoveryRequiresParameterRefresh = true
                self.connectionState = .recovering(available ? "网络发生变化，等待稳定后验证连通性" : "网络已断开，等待恢复后自动重连")
                self.log(available ? "网络已恢复或切换，2 秒后重新检测" : "网络路径不可用，暂停请求并保留自动恢复")
            },
            reachabilityChanged: { [weak self] reachable in
                guard let self, !self.isLogoutInProgress else { return }
                if reachable {
                    guard self.automaticLoginRequest != nil, self.connectionState != .loggingIn else { return }
                    self.connectionState = .connected("看门狗已验证外网可达")
                } else {
                    self.markConnectivityLost("外网不可达，将自动重连")
                }
            }
        )
        watchdog = service
        service.start(verifiedConnection: verifiedConnection)
        log("自动保持联网已启用：首次联网与掉线恢复统一监测（系统网络监听 + 30 秒兜底）")
    }

    func stopWatchdog() {
        let wasRunning = watchdog != nil
        watchdog?.stop()
        watchdog = nil
        watchdogState = "未启动"
        if wasRunning { log("看门狗已停止") }
    }

    private func invalidateNetworkOperations() {
        loginGeneration += 1
        probeGeneration += 1
        loginTask?.cancel()
        probeTask?.cancel()
        cancelPendingCaptcha()
        studentDialer.invalidateSession()
        isProbing = false
        probeResults = []
        isAutomaticLogin = false
    }

    private func markConnectivityLost(_ message: String) {
        studentDialer.stopHeartbeat()
        connectionState = watchdog == nil ? .failed(message) : .recovering(message)
        log(message, level: "ERROR")
    }

    private func handleLoginFailure(_ message: String, pauseRecovery: Bool = false) {
        isAutomaticLogin = false
        studentDialer.stopHeartbeat()
        if pauseRecovery {
            automaticConnectionPaused = true
            stopWatchdog()
            automaticLoginRequest = nil
            connectionState = .failed(message)
            log("自动恢复已暂停，请检查账号配置后手动登录", level: "ERROR")
        } else {
            connectionState = watchdog == nil ? .failed(message) : .recovering(message)
            watchdog?.authenticationFinished(success: false)
        }
        log(message, level: "ERROR")
    }

    func startEasyTierServer() {
        do {
            try easyTier.startServer(settings: settings.easyTier) { [weak self] message in
                Task { @MainActor in self?.log("ET：\(message)") }
            }
            easyTierState = "共享中"
            startWebUI()
        } catch {
            fail("启动共享失败：\(error.localizedDescription)")
        }
    }

    func startEasyTierClient() {
        do {
            try easyTier.startClient(settings: settings.easyTier) { [weak self] message in
                Task { @MainActor in self?.log("ET：\(message)") }
            }
            easyTierState = "已连接"
            startWebUI()
        } catch {
            fail("连接隧道失败：\(error.localizedDescription)")
        }
    }

    func stopEasyTier() {
        easyTier.stop()
        webUI.stop()
        easyTierState = "未启动"
        webUIState = "未启动"
        log("EasyTier 和 WebUI 已停止")
    }

    func submitCaptcha() {
        let code = captchaInput.trimmingCharacters(in: .whitespacesAndNewlines)
        captchaContinuation?.resume(returning: code.isEmpty ? nil : code)
        captchaContinuation = nil
        captchaChallenge = nil
        captchaInput = ""
    }

    func cancelCaptcha() {
        captchaContinuation?.resume(returning: nil)
        captchaContinuation = nil
        captchaChallenge = nil
        captchaInput = ""
    }

    func log(_ message: String, level: String = "INFO") {
        logs.append(LogEntry(level: level, message: message))
        if logs.count > Self.logTrimThreshold {
            logs.removeFirst(logs.count - Self.maxLogEntries)
        }
        Logger.write("[\(level)] \(message)")
    }

    private func bindAutoSave() {
        $settings
            .dropFirst()
            .removeDuplicates()
            .debounce(for: .milliseconds(600), scheduler: RunLoop.main)
            .sink { [weak self] settings in
                Task { @MainActor in
                    self?.persistSettings(settings)
                }
            }
            .store(in: &cancellables)

        $settings
            .map(\.enableWatchdog)
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] enabled in
                Task { @MainActor in
                    guard let self, self.settings.enableWatchdog == enabled else { return }
                    if enabled {
                        self.automaticConnectionPaused = false
                        if case .connected = self.connectionState, self.automaticLoginRequest != nil {
                            self.startWatchdogIfNeeded(verifiedConnection: true)
                        } else { self.enableAutomaticConnection() }
                    } else {
                        if self.isAutomaticLogin {
                            self.invalidateNetworkOperations()
                            self.connectionState = .failed("自动重连已取消")
                        }
                        self.stopWatchdog()
                    }
                }
            }
            .store(in: &cancellables)

        $settings
            .sink { [weak self] value in
                guard let self, let request = self.automaticLoginRequest,
                      request.username != value.username || request.mode != value.loginMode else { return }
                let accountChanged = request.username != value.username
                self.invalidateNetworkOperations()
                self.stopWatchdog()
                self.automaticLoginRequest = nil
                if accountChanged { self.password = "" }
                self.connectionState = .idle
                Task { @MainActor [weak self] in self?.enableAutomaticConnection() }
            }
            .store(in: &cancellables)

        Publishers.CombineLatest($password.removeDuplicates(), $settings.removeDuplicates())
            .dropFirst()
            .debounce(for: .milliseconds(800), scheduler: RunLoop.main)
            .sink { [weak self] _ in
                self?.enableAutomaticConnection()
            }
            .store(in: &cancellables)

        $settings
            .map(\.launchAtLogin)
            .removeDuplicates()
            .dropFirst()
            .sink { [weak self] enabled in
                Task { @MainActor in
                    self?.applyLaunchAtLogin(enabled)
                }
            }
            .store(in: &cancellables)

    }

    private func persistSettings(_ settings: AppSettings) {
        configStore.save(settings)
    }

    private func rememberAccount(_ account: String) {
        let sanitized = account.sanitizedAccountIdentifier
        guard !sanitized.isEmpty else { return }
        settings.accountHistory.removeAll { $0 == sanitized }
        settings.accountHistory.insert(sanitized, at: 0)
        if settings.accountHistory.count > 12 {
            settings.accountHistory.removeLast(settings.accountHistory.count - 12)
        }
    }

    private static func normalizedAccountHistory(_ history: [String]) -> [String] {
        var result: [String] = []
        for account in history {
            let sanitized = account.sanitizedAccountIdentifier
            guard !sanitized.isEmpty, !result.contains(sanitized) else { continue }
            result.append(sanitized)
            if result.count == 12 { break }
        }
        return result
    }

    private func reconcileLaunchAtLogin() {
        applyLaunchAtLogin(settings.launchAtLogin, quiet: true)
    }

    private func isLaunchAtLoginEnabled() -> Bool {
        SMAppService.mainApp.status == .enabled
    }

    private func applyLaunchAtLogin(_ enabled: Bool, quiet: Bool = false) {
        guard !isApplyingLaunchAtLogin else { return }
        isApplyingLaunchAtLogin = true
        defer { isApplyingLaunchAtLogin = false }

        do {
            if enabled {
                if SMAppService.mainApp.status != .enabled {
                    try SMAppService.mainApp.register()
                }
                if !quiet {
                    log("开机自动启动已开启")
                }
            } else {
                if SMAppService.mainApp.status == .enabled {
                    try SMAppService.mainApp.unregister()
                }
                if !quiet {
                    log("开机自动启动已关闭")
                }
            }
        } catch {
            log("设置开机自动启动失败：\(error.localizedDescription)", level: "ERROR")
            settings.launchAtLogin = isLaunchAtLoginEnabled()
        }
    }

    private func resolvedUserIP() -> String {
        if !settings.wlanUserIP.isEmpty, settings.wlanUserIP != "0.0.0.0" {
            return settings.wlanUserIP
        }
        return NetworkInterfaceService.localIPv4Address() ?? "0.0.0.0"
    }

    private func validateBeforeLogin(request: LoginRequest, allowRefreshParameters: Bool = false) -> Bool {
        var missing: Set<RequiredField> = []
        if request.username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            missing.insert(.username)
        }
        if request.username != request.username.sanitizedAccountIdentifier {
            missing.insert(.username)
        }
        if request.password.isEmpty {
            missing.insert(.password)
        }
        if !allowRefreshParameters, settings.esurfingURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            missing.insert(.esurfingURL)
        }
        if !allowRefreshParameters,
           settings.wlanACIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || settings.wlanACIP == "0.0.0.0" {
            missing.insert(.wlanACIP)
        }
        if !allowRefreshParameters && !isUsableLoginIP(request.userIP) {
            missing.insert(.wlanUserIP)
        }

        missingFields = missing
        if missing.contains(.username), request.username != request.username.sanitizedAccountIdentifier {
            validationMessage = "账号只能输入一行英文字母或数字，不能包含空格或符号"
        } else {
            validationMessage = missing.isEmpty ? "" : "请补全：\(missing.map(\.title).sorted().joined(separator: "、"))"
        }
        guard missing.isEmpty else {
            if missing.contains(.username) || missing.contains(.password) {
                selectedSection = .accounts
            } else {
                selectedSection = .accounts
            }
            handleLoginFailure(validationMessage, pauseRecovery: true)
            return false
        }
        return true
    }

    private func prepareLoginRequest(_ request: LoginRequest, refreshUserIP: Bool) async throws -> LoginRequest {
        guard refreshUserIP else { return request }

        log("自动更新认证 IP：尝试从校园网重定向获取")
        var prepared = request
        do {
            let params = try await authenticator.detectParameters()
            try Task.checkCancellation()
            settings.esurfingURL = params.esurfingURL
            settings.wlanACIP = params.wlanACIP
            settings.wlanUserIP = params.wlanUserIP
            missingFields.subtract([.esurfingURL, .wlanACIP, .wlanUserIP])
            prepared.userIP = params.wlanUserIP
            log("自动更新认证 IP 成功：\(params.wlanUserIP)，认证网关：\(settings.esurfingURL)")
        } catch {
            try Task.checkCancellation()
            throw AppError.requestFailed("自动更新认证参数失败：\(error.localizedDescription)；请手动解析跳转地址，或关闭自动更新后使用已确认的参数")
        }

        guard !settings.esurfingURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !settings.wlanACIP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              settings.wlanACIP != "0.0.0.0",
              isUsableLoginIP(prepared.userIP) else {
            throw AppError.requestFailed("自动更新认证参数失败，且当前认证参数不完整")
        }
        return prepared
    }

    private func isUsableLoginIP(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed != "0.0.0.0"
    }

    private func shouldUseStudentDialer(for request: LoginRequest) -> Bool {
        request.mode == .automatic && !request.username.lowercased().hasPrefix("t")
    }

    private func shouldUseStudentDialerForCurrentAccount() -> Bool {
        settings.loginMode == .automatic && !settings.username.lowercased().hasPrefix("t")
    }

    private func logLoginRoute(_ request: LoginRequest, usesStudentDialer: Bool) {
        if usesStudentDialer {
            log("登录路由：学生客户端协议")
        } else if request.mode == .teacher {
            log("登录路由：教师/t 网页认证（当前登录模式强制）")
        } else {
            log("登录路由：教师/t 网页认证（账号以 t 开头）")
        }
    }

    private func isCurrentLogin(_ generation: Int) -> Bool {
        generation == loginGeneration && !isLogoutInProgress && connectionState != .loggingOut
    }

    private func cancelPendingCaptcha() {
        captchaContinuation?.resume(returning: nil)
        captchaContinuation = nil
        captchaChallenge = nil
        captchaInput = ""
    }

    private func requestCaptcha(
        imageData: Data,
        title: String,
        submitTitle: String,
        generation: Int? = nil,
        suggestedCode: String? = nil
    ) async -> String? {
        if let generation, !isCurrentLogin(generation) {
            return nil
        }
        guard !isLogoutInProgress, connectionState != .loggingOut else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            captchaContinuation = continuation
            captchaTitle = title
            captchaSubmitTitle = submitTitle
            captchaChallenge = CaptchaChallenge(imageData: imageData)
            captchaInput = suggestedCode ?? ""
        }
    }

    private func runSingleMultiLogin(request: LoginRequest, label: String) async {
        let lineName = label.isEmpty ? request.userIP : label
        await MainActor.run {
            self.log("多拨线路 \(lineName)：开始登录")
        }

        do {
            let result = try await authenticator.login(
                request: request,
                settings: settings,
                captchaProvider: { [weak self] imageData, suggestedCode in
                    await self?.requestCaptcha(
                        imageData: imageData,
                        title: "输入多拨验证码",
                        submitTitle: "继续多拨",
                        suggestedCode: suggestedCode
                    )
                },
                logger: { [weak self] message in
                    Task { @MainActor in self?.log("多拨 \(lineName)：\(message)") }
                }
            )
            await MainActor.run {
                if result.success {
                    self.log("多拨线路 \(lineName)：登录成功")
                } else {
                    self.log("多拨线路 \(lineName)：\(result.message)", level: "ERROR")
                }
            }
        } catch {
            await MainActor.run {
                self.log("多拨线路 \(lineName)：\(error.localizedDescription)", level: "ERROR")
            }
        }
    }

    private func startWebUI() {
        do {
            try webUI.start(
                port: 50000,
                htmlProvider: { [weak self] in
                    self?.currentStatusHTML() ?? ""
                },
                downloadEnabledProvider: { [weak self] in
                    self?.settings.easyTier.enableWebDownload ?? false
                }
            )
            webUIState = "http://localhost:50000"
            log("WebUI 已启动：http://localhost:50000")
        } catch {
            fail("WebUI 启动失败：\(error.localizedDescription)")
        }
    }

    private func currentStatusHTML() -> String {
        """
        <!doctype html>
        <html lang="zh-CN">
        <head><meta charset="utf-8"><title>InterKnot</title></head>
        <body style="font-family:-apple-system,BlinkMacSystemFont,sans-serif;padding:32px">
        <h1>InterKnot for macOS</h1>
        <p>认证状态：\(connectionState.title)</p>
        <p>EasyTier：\(easyTierState)</p>
        <p>WebUI：\(webUIState)</p>
        </body>
        </html>
        """
    }

    private func fail(_ message: String) {
        studentDialer.stopHeartbeat()
        connectionState = .failed(message)
        log(message, level: "ERROR")
    }

}
