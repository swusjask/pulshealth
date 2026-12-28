import Foundation
import UIKit
import PulsHealthSync

/// Thread-safe one-shot gate guaranteeing that iOS's silent-push
/// `fetchCompletionHandler` is called exactly once even if a deadline backstop
/// and the async sync task race.
private final class PushCompletionGate: @unchecked Sendable {
    private let lock = NSLock()
    private var handler: ((UIBackgroundFetchResult) -> Void)?

    init(_ handler: @escaping (UIBackgroundFetchResult) -> Void) {
        self.handler = handler
    }

    func complete(_ result: UIBackgroundFetchResult) {
        let completion: ((UIBackgroundFetchResult) -> Void)? = lock.withLock {
            let current = handler
            handler = nil
            return current
        }
        completion?(result)
    }
}

/// Bridges APNs silent push registration and delivery into `AppModel`.
@MainActor
final class PushSyncDelegate: NSObject, UIApplicationDelegate {
    private weak var model: AppModel?
    private var pendingTokenHex: String?
    private var hasRequestedRegistration = false

    func attach(_ model: AppModel) {
        self.model = model
        if let tokenHex = pendingTokenHex {
            pendingTokenHex = nil
            model.updateAPNsToken(tokenHex)
        }
    }

    func ensureRegisteredIfNeeded() {
        registerForRemoteNotificationsIfAllowed(using: UIApplication.shared)
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        registerForRemoteNotificationsIfAllowed(using: application)
        return true
    }

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        let tokenHex = PushTokenHex.encode(deviceToken)
        if let model {
            model.updateAPNsToken(tokenHex)
        } else {
            pendingTokenHex = tokenHex
        }
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: any Error
    ) {
        guard let model else { return }
        let message = error.localizedDescription
        Task {
            await model.engine.eventLog.log(.warn, "Remote push registration failed: \(message)")
        }
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        guard let notification = PushSyncNotification.parse(userInfo: userInfo) else {
            if let model {
                Task {
                    await model.engine.eventLog.log(.info, "Remote push ignored: missing request_id")
                }
            }
            completionHandler(.noData)
            return
        }
        let gate = PushCompletionGate(completionHandler)
        guard let model else {
            gate.complete(.noData)
            return
        }
        let reqID = notification.requestID
        Task {
            await model.engine.eventLog.log(.info, "Remote push received: request_id=\(reqID)")
        }

        let syncTask = Task { @MainActor in
            await model.handleRemotePushSync(requestID: reqID)
        }

        // Hard backstop before iOS's ~30s silent push budget expires.
        // Cancel work before completing so running sweeps release claims instead of freezing.
        let backstop = Task { @MainActor in
            try? await Task.sleep(for: .seconds(27))
            guard !Task.isCancelled else { return }
            syncTask.cancel()
            gate.complete(.noData)
        }

        Task { @MainActor in
            let result = await syncTask.value
            backstop.cancel()
            gate.complete(result)
        }
    }

    private func registerForRemoteNotificationsIfAllowed(using application: UIApplication) {
        guard !hasRequestedRegistration else { return }
        guard !AppModel.isRunningTests else { return }
        hasRequestedRegistration = true
        // Silent pushes require no user alert authorization; register directly.
        application.registerForRemoteNotifications()
    }
}

extension AppModel {
    /// Handles an incoming silent push by syncing every applied metric on each
    /// active connected server under one shared 22-second deadline, persisting
    /// anchors, and acknowledging the request. Paused servers are never contacted.
    func handleRemotePushSync(requestID: String) async -> UIBackgroundFetchResult {
        let deadline = ContinuousClock.now + .seconds(22)
        await start()
        let resolvedDeviceID = await resolvedPushDeviceID()
        let activeServers = connections.filter { !$0.isPaused }
        guard !activeServers.isEmpty else { return .noData }

        let client = pushClient
        let tasks: [Task<Bool, Never>] = activeServers.map { server in
            Task { @MainActor in
                await server.runRemotePushSync(
                    requestID: requestID,
                    deviceID: resolvedDeviceID,
                    deadline: deadline,
                    pushClient: client
                )
            }
        }
        let anyNewData = await withTaskCancellationHandler {
            var foundNewData = false
            for task in tasks {
                if await task.value { foundNewData = true }
            }
            return foundNewData
        } onCancel: {
            for task in tasks { task.cancel() }
        }

        return anyNewData ? .newData : .noData
    }
}
