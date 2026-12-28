import Foundation

/// APNs environment the device token was issued for.
public enum PushEnvironment: String, Codable, Sendable, Equatable {
    case production
    case sandbox

    public static var current: PushEnvironment {
        #if DEBUG
        return .sandbox
        #else
        return .production
        #endif
    }
}

/// Deterministic lowercase hexadecimal encoding for raw APNs device tokens.
public enum PushTokenHex {
    private static let digits: [UInt8] = Array("0123456789abcdef".utf8)

    public static func encode(_ data: Data) -> String {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(data.count * 2)
        for byte in data {
            bytes.append(digits[Int(byte >> 4)])
            bytes.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}

/// Parsed payload from an APNs silent sync notification.
public struct PushSyncNotification: Sendable, Equatable {
    public let requestID: String

    public init(requestID: String) {
        self.requestID = requestID
    }

    public static func parse(userInfo: [AnyHashable: Any]) -> PushSyncNotification? {
        let puls = userInfo["puls"] as? [AnyHashable: Any]
        let rawID = (puls?["request_id"] as? String)
            ?? (userInfo["puls.request_id"] as? String)
        guard let requestID = rawID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !requestID.isEmpty
        else {
            return nil
        }
        return PushSyncNotification(requestID: requestID)
    }
}

/// Outcome reported back to `/v1/push/ack` after handling a silent sync push.
public enum PushAckStatus: String, Codable, Sendable, Equatable {
    case synced = "synced"
    case upToDate = "up_to_date"
    case phoneLocked = "phone_locked"
    case paused = "paused"
    case error = "error"
}

/// HTTP client for registering APNs device tokens and acknowledging silent sync pushes.
public struct PushRegistrationClient: Sendable {
    public var session: URLSession

    public init(session: URLSession = .shared) {
        self.session = session
    }

    @discardableResult
    public func registerToken(
        baseURL: URL,
        authToken: String,
        userID: String,
        deviceID: String,
        tokenHex: String,
        environment: PushEnvironment = .current,
        bundleID: String
    ) async throws -> Bool {
        struct Payload: Encodable {
            let device_id: String
            let token: String
            let environment: String
            let bundle_id: String
        }
        var request = makeRequest(
            baseURL: baseURL,
            path: "v1/push/token",
            query: [:],
            method: "POST",
            authToken: authToken,
            userID: userID
        )
        request.timeoutInterval = 10
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(Payload(
            device_id: deviceID,
            token: tokenHex,
            environment: environment.rawValue,
            bundle_id: bundleID
        ))

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw TransportError.network(URLError(.badServerResponse))
        }
        // Older servers without push support return 404; treat as a harmless no-op
        // and return false so callers do not cache it as permanently registered.
        if http.statusCode == 404 { return false }
        guard (200..<300).contains(http.statusCode) else {
            throw TransportError.fromResponse(status: http.statusCode, body: data)
        }
        return true
    }

    public func unregisterToken(
        baseURL: URL,
        authToken: String,
        userID: String,
        deviceID: String
    ) async {
        var request = makeRequest(
            baseURL: baseURL,
            path: "v1/push/token",
            query: ["device_id": deviceID],
            method: "DELETE",
            authToken: authToken,
            userID: userID
        )
        request.timeoutInterval = 10
        _ = try? await session.data(for: request)
    }

    public func sendAck(
        baseURL: URL,
        authToken: String,
        userID: String,
        deviceID: String,
        requestID: String,
        status: PushAckStatus,
        samplesSent: Int = 0,
        batchesSent: Int = 0,
        detail: String? = nil
    ) async {
        struct Payload: Encodable {
            let request_id: String
            let device_id: String
            let status: String
            let samples_sent: Int
            let batches_sent: Int
            let detail: String?
        }
        var request = makeRequest(
            baseURL: baseURL,
            path: "v1/push/ack",
            query: [:],
            method: "POST",
            authToken: authToken,
            userID: userID
        )
        request.timeoutInterval = 5
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try? JSONEncoder().encode(Payload(
            request_id: requestID,
            device_id: deviceID,
            status: status.rawValue,
            samples_sent: samplesSent,
            batches_sent: batchesSent,
            detail: detail
        ))
        _ = try? await session.data(for: request)
    }

    private func makeRequest(
        baseURL: URL,
        path: String,
        query: [String: String],
        method: String,
        authToken: String,
        userID: String
    ) -> URLRequest {
        var components = URLComponents(
            url: baseURL.appendingPathComponent(path),
            resolvingAgainstBaseURL: false
        )!
        if !query.isEmpty {
            components.queryItems = query.sorted { $0.key < $1.key }
                .map { URLQueryItem(name: $0.key, value: $0.value) }
        }
        var request = URLRequest(url: components.url!)
        request.httpMethod = method
        request.setValue("Bearer \(authToken)", forHTTPHeaderField: "Authorization")
        request.setValue(String(PulsProtocol.version), forHTTPHeaderField: PulsProtocol.headerField)
        request.setValue(userID, forHTTPHeaderField: "X-User-ID")
        return request
    }
}
