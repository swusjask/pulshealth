import Foundation
import Testing
@testable import PulsHealthSync

@Suite struct PushRegistrationTests {
    private func makeClient(
        _ handler: @escaping MockURLProtocol.Handler
    ) -> (PushRegistrationClient, URL) {
        let host = "\(UUID().uuidString.lowercased()).test"
        MockURLProtocol.register(host: host, handler)
        return (PushRegistrationClient(session: MockURLProtocol.session()), URL(string: "https://\(host)")!)
    }

    // MARK: - PushTokenHex

    @Test func encodesTokenBytesAsLowercaseHex() {
        #expect(PushTokenHex.encode(Data()) == "")
        #expect(PushTokenHex.encode(Data([0x00, 0x09, 0x0a, 0x1f, 0xab, 0xff])) == "00090a1fabff")
        let token32 = Data(repeating: 0x0d, count: 32)
        #expect(PushTokenHex.encode(token32) == String(repeating: "0d", count: 32))
    }

    // MARK: - PushSyncNotification

    @Test func parsesNestedAPNsPayload() {
        let userInfo: [AnyHashable: Any] = [
            "aps": ["content-available": 1],
            "puls": [
                "request_id": "req-123",
            ],
        ]
        let parsed = PushSyncNotification.parse(userInfo: userInfo)
        #expect(parsed == PushSyncNotification(requestID: "req-123"))
    }

    @Test func parsesFlatAPNsPayloadAndTrimsWhitespace() {
        let userInfo: [AnyHashable: Any] = [
            "aps": ["content-available": 1],
            "puls.request_id": "  req-456  ",
        ]
        let parsed = PushSyncNotification.parse(userInfo: userInfo)
        #expect(parsed == PushSyncNotification(requestID: "req-456"))
    }

    @Test func rejectsMissingOrEmptyRequestID() {
        #expect(PushSyncNotification.parse(userInfo: ["aps": ["content-available": 1]]) == nil)
        #expect(PushSyncNotification.parse(userInfo: ["puls": ["request_id": "   "]]) == nil)
        #expect(PushSyncNotification.parse(userInfo: ["puls.request_id": ""]) == nil)
    }

    // MARK: - PushRegistrationClient

    @Test func registerTokenSendsExpectedRequestAndJSON() async throws {
        let recorder = RequestRecorder()
        let (client, baseURL) = makeClient { recorded in
            recorder.append(recorded)
            return .http(200, Data("{\"ok\":true}".utf8))
        }

        let registered = try await client.registerToken(
            baseURL: baseURL,
            authToken: "tok-secret",
            userID: "user-1",
            deviceID: "dev-1",
            tokenHex: "deadbeef",
            environment: .sandbox,
            bundleID: "com.example.health"
        )

        #expect(registered == true)
        #expect(recorder.all.count == 1)
        let req = try #require(recorder.all.first)
        #expect(req.request.httpMethod == "POST")
        #expect(req.request.url?.path == "/v1/push/token")
        #expect(req.request.timeoutInterval == 10)
        #expect(req.request.value(forHTTPHeaderField: "Authorization") == "Bearer tok-secret")
        #expect(req.request.value(forHTTPHeaderField: "X-User-ID") == "user-1")
        #expect(req.request.value(forHTTPHeaderField: PulsProtocol.headerField) == String(PulsProtocol.version))
        #expect(req.request.value(forHTTPHeaderField: "Content-Type") == "application/json")

        let json = try JSONSerialization.jsonObject(with: req.body) as? [String: String]
        #expect(json?["device_id"] == "dev-1")
        #expect(json?["token"] == "deadbeef")
        #expect(json?["environment"] == "sandbox")
        #expect(json?["bundle_id"] == "com.example.health")
    }

    @Test func registerTokenTreats404AsUnregisteredNoOp() async throws {
        let (client, baseURL) = makeClient { _ in
            .http(404, Data("not found".utf8))
        }

        let registered = try await client.registerToken(
            baseURL: baseURL,
            authToken: "tok",
            userID: "user-1",
            deviceID: "dev-1",
            tokenHex: "abcd",
            environment: .production,
            bundleID: "com.example.health"
        )
        #expect(registered == false)
    }

    @Test func registerTokenThrowsOnServerError() async {
        let (client, baseURL) = makeClient { _ in
            .http(401, Data("{\"error\":\"unauthorized\"}".utf8))
        }

        await #expect(throws: TransportError.self) {
            try await client.registerToken(
                baseURL: baseURL,
                authToken: "bad-tok",
                userID: "user-1",
                deviceID: "dev-1",
                tokenHex: "abcd",
                environment: .production,
                bundleID: "com.example.health"
            )
        }
    }

    @Test func unregisterTokenSendsDeleteAndIgnoresErrors() async throws {
        let recorder = RequestRecorder()
        let (client, baseURL) = makeClient { recorded in
            recorder.append(recorded)
            return .failure(.notConnectedToInternet)
        }

        await client.unregisterToken(
            baseURL: baseURL,
            authToken: "tok",
            userID: "user-1",
            deviceID: "dev-99"
        )

        #expect(recorder.all.count == 1)
        let req = try #require(recorder.all.first)
        #expect(req.request.httpMethod == "DELETE")
        #expect(req.request.url?.path == "/v1/push/token")
        #expect(req.request.timeoutInterval == 10)
        let query = URLComponents(url: req.request.url!, resolvingAgainstBaseURL: false)?.queryItems
        #expect(query?.first(where: { $0.name == "device_id" })?.value == "dev-99")
        #expect(req.request.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(req.request.value(forHTTPHeaderField: "X-User-ID") == "user-1")
    }

    @Test func sendAckUsesShortTimeoutAndSnakeCaseStatus() async throws {
        let recorder = RequestRecorder()
        let (client, baseURL) = makeClient { recorded in
            recorder.append(recorded)
            return .http(200, Data())
        }

        await client.sendAck(
            baseURL: baseURL,
            authToken: "tok",
            userID: "user-1",
            deviceID: "dev-1",
            requestID: "req-789",
            status: .phoneLocked,
            samplesSent: 12,
            batchesSent: 2,
            detail: "device locked"
        )

        #expect(recorder.all.count == 1)
        let req = try #require(recorder.all.first)
        #expect(req.request.httpMethod == "POST")
        #expect(req.request.url?.path == "/v1/push/ack")
        #expect(req.request.timeoutInterval == 5)
        #expect(req.request.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(req.request.value(forHTTPHeaderField: "X-User-ID") == "user-1")

        let json = try JSONSerialization.jsonObject(with: req.body) as? [String: Any]
        #expect(json?["request_id"] as? String == "req-789")
        #expect(json?["device_id"] as? String == "dev-1")
        #expect(json?["status"] as? String == "phone_locked")
        #expect(json?["samples_sent"] as? Int == 12)
        #expect(json?["batches_sent"] as? Int == 2)
        #expect(json?["detail"] as? String == "device locked")
    }

    @Test func sendAckSwallowsNetworkFailures() async {
        let (client, baseURL) = makeClient { _ in
            .failure(.timedOut)
        }

        await client.sendAck(
            baseURL: baseURL,
            authToken: "tok",
            userID: "user-1",
            deviceID: "dev-1",
            requestID: "req-err",
            status: .upToDate
        )
    }
}
