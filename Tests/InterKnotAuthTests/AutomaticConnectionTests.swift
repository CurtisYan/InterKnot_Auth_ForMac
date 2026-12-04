import XCTest
@testable import InterKnotAuth

private final class MemoryCredentials: CredentialStoring {
    var stored: String?
    var promptRequests: [Bool] = []
    func save(password: String, for account: String) { stored = password }
    func password(for account: String, allowUserPrompt: Bool) -> String? {
        promptRequests.append(allowUserPrompt)
        return stored
    }
    func delete(account: String) { stored = nil }
}

final class AutomaticConnectionTests: XCTestCase {
    @MainActor
    private func model(credentials: MemoryCredentials, observer: FakePathObserver, enabled: Bool = true) -> AppModel {
        var settings = AppSettings.empty
        settings.username = "t123456"
        settings.enableWatchdog = enabled
        settings.savePassword = true
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathComponent("settings.json")
        return AppModel(settings: settings, configStore: ConfigStore(fileURL: file), credentialStore: credentials,
                        pathObserver: observer, startOnLaunch: false)
    }

    @MainActor
    func testSavedCredentialsArmBeforeAnySuccessfulLoginWithoutPrompt() {
        let credentials = MemoryCredentials()
        credentials.stored = "test-password"
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        XCTAssertEqual(app.connectionState, .idle)
        app.enableAutomaticConnection()
        XCTAssertEqual(observer.starts, 1)
        XCTAssertEqual(credentials.promptRequests, [false])
        XCTAssertEqual(app.connectionState.title, "等待恢复")
        XCTAssertNotEqual(app.connectionState.title, "已连接")
        observer.emit(false)
        XCTAssertEqual(app.watchdogState, "等待网络")
        XCTAssertEqual(app.connectionState.title, "等待恢复")
        app.stopWatchdog()
    }

    @MainActor
    func testMissingCredentialsWaitsAndTypedCredentialsCanArm() {
        let credentials = MemoryCredentials()
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        app.enableAutomaticConnection()
        XCTAssertEqual(observer.starts, 0)
        XCTAssertEqual(app.watchdogState, "等待账号密码")
        app.password = "test-password"
        app.enableAutomaticConnection()
        XCTAssertEqual(observer.starts, 1)
        XCTAssertNotEqual(app.connectionState.title, "已连接")
        app.stopWatchdog()
    }

    @MainActor
    func testManualLogoutBlocksImplicitRearmingAndDetection() async {
        let credentials = MemoryCredentials()
        credentials.stored = "test-password"
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        app.enableAutomaticConnection()
        observer.emit(false)
        app.logout()
        await Task.yield()
        app.enableAutomaticConnection()
        app.password = "changed-password"
        app.enableAutomaticConnection()
        XCTAssertEqual(observer.starts, 1)
        XCTAssertEqual(app.watchdogState, "未启动")
        XCTAssertNotEqual(app.connectionState.title, "已连接")
    }

    @MainActor
    func testDisabledSettingDoesNotArmEvenWithCredentials() {
        let credentials = MemoryCredentials()
        credentials.stored = "test-password"
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer, enabled: false)
        app.enableAutomaticConnection()
        XCTAssertEqual(observer.starts, 0)
        XCTAssertTrue(credentials.promptRequests.isEmpty)
        XCTAssertEqual(app.watchdogState, "未启动")
    }

    @MainActor
    func testRepeatedArmingKeepsSingleMonitor() {
        let credentials = MemoryCredentials()
        credentials.stored = "test-password"
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        for _ in 0..<10 { app.enableAutomaticConnection() }
        XCTAssertEqual(observer.starts, 1)
        app.stopWatchdog()
    }
}

extension AutomaticConnectionTests {
    @MainActor
    func testTypedCredentialsAutomaticallyArmWithoutClickingLogin() async {
        let credentials = MemoryCredentials()
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        app.enableAutomaticConnection()
        XCTAssertEqual(app.watchdogState, "等待账号密码")
        app.password = "test-password"
        for _ in 0..<150 {
            if observer.starts == 1 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(observer.starts, 1)
        XCTAssertNotEqual(app.connectionState.title, "已连接")
        app.stopWatchdog()
    }

    @MainActor
    func testReenablingExplicitlyResumesAfterManualLogout() async {
        let credentials = MemoryCredentials()
        credentials.stored = "test-password"
        let observer = FakePathObserver()
        let app = model(credentials: credentials, observer: observer)
        app.enableAutomaticConnection()
        app.logout()
        for _ in 0..<5 { await Task.yield() }
        app.settings.enableWatchdog = false
        for _ in 0..<5 { await Task.yield() }
        app.settings.enableWatchdog = true
        for _ in 0..<30 {
            if observer.starts == 2 { break }
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        XCTAssertEqual(observer.starts, 2)
        XCTAssertEqual(app.connectionState.title, "等待恢复")
        app.stopWatchdog()
    }
}
