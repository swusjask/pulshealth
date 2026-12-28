import Foundation
import HealthKit
import Testing
@testable import PulsHealthSync

@Suite struct RemotePushSyncTests {
    private let steps = "HKQuantityTypeIdentifierStepCount"
    private let heartRate = "HKQuantityTypeIdentifierHeartRate"
    private let workouts = HealthTypeCatalog.workoutIdentifier
    private let rings = HealthTypeCatalog.activitySummaryIdentifier

    private actor RecordingTransport: SyncTransport {
        private(set) var batches: [SyncBatch] = []

        func upload(_ batch: SyncBatch) async throws -> UploadResult {
            batches.append(batch)
            return UploadResult(bytesSent: 128, duration: 0.01)
        }
    }

    private actor QueryRecorder {
        struct Call: Sendable {
            let identifier: String
            let hasAnchor: Bool
            let start: Date
        }

        private(set) var calls: [Call] = []

        func record(identifier: String, hasAnchor: Bool, start: Date) {
            calls.append(Call(identifier: identifier, hasAnchor: hasAnchor, start: start))
        }
    }

    private func makeEngine(
        config: SyncConfiguration,
        transport: RecordingTransport = RecordingTransport()
    ) async -> (HealthSyncEngine, RecordingTransport) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("puls-remote-push-tests-\(UUID())", isDirectory: true)
        let engine = HealthSyncEngine(
            store: SyncStateStore(directory: dir, tokenStore: InMemoryTokenStore()),
            eventLog: SyncEventLog(directory: dir),
            wakeLog: WakeLog(directory: dir)
        )
        await engine.configure(config)
        await engine.setTransport(transport)
        await engine.useProtectedData(true)
        return (engine, transport)
    }

    private func encodeAnchor(_ value: Int) throws -> Data {
        try NSKeyedArchiver.archivedData(
            withRootObject: HKQueryAnchor(fromValue: value),
            requiringSecureCoding: true
        )
    }

    private func makePage(
        identifier: String,
        sampleCount: Int,
        kind: SampleKind = .quantity,
        anchorValue: Int,
        drained: Bool = true
    ) throws -> MergedPage {
        let now = Date()
        let samples: [SyncSample] = (0..<sampleCount).map { i in
            SyncSample(
                uuid: UUID(),
                type: identifier,
                kind: kind,
                start: now.addingTimeInterval(TimeInterval(-60 - i)),
                end: now.addingTimeInterval(TimeInterval(-i)),
                value: kind == .quantity ? Double(i + 1) : nil,
                unit: kind == .quantity ? "count" : nil
            )
        }
        return MergedPage(
            identifier: identifier,
            samples: samples,
            deletions: [],
            newAnchor: HKQueryAnchor(fromValue: anchorValue),
            newAnchorData: try encodeAnchor(anchorValue),
            enrichment: HealthSyncEngine.WorkoutEnrichment(),
            queryDuration: 0.01,
            drained: drained,
            rawCount: sampleCount,
            dropped: 0
        )
    }

    @Test func settledTypesUploadMergedIncrementalBatchesAndAdvanceAnchors() async throws {
        var config = SyncConfiguration(
            enabledTypes: [steps, heartRate],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        config.maxMergedBatchSamples = 1_000
        let (engine, transport) = await makeEngine(config: config)

        let initialStepsAnchor = try encodeAnchor(10)
        let initialHRAnchor = try encodeAnchor(20)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = initialStepsAnchor
        }
        await engine.store.update(heartRate) {
            $0.backfillComplete = true
            $0.anchorData = initialHRAnchor
        }

        let recorder = QueryRecorder()
        let nextStepsAnchor = try encodeAnchor(15)
        let nextHRAnchor = try encodeAnchor(23)
        let stepsID = steps
        let hrID = heartRate

        await engine.useQueryPageHook { identifier, anchor, start, _ in
            await recorder.record(identifier: identifier, hasAnchor: anchor != nil, start: start)
            if identifier == stepsID {
                return try self.makePage(identifier: identifier, sampleCount: 5, anchorValue: 15)
            }
            if identifier == hrID {
                return try self.makePage(identifier: identifier, sampleCount: 3, anchorValue: 23)
            }
            return try self.makePage(identifier: identifier, sampleCount: 0, anchorValue: 1)
        }

        await engine.syncForRemotePush()

        let calls = await recorder.calls
        #expect(calls.count == 2)
        let allAnchored = calls.allSatisfy(\.hasAnchor)
        #expect(allAnchored)

        let batches = await transport.batches
        #expect(batches.count == 1)
        #expect(batches[0].reason == .incremental)
        #expect(batches[0].samples.count == 8)

        let stepsState = await engine.store.state(for: steps)
        let hrState = await engine.store.state(for: heartRate)
        #expect(stepsState.anchorData == nextStepsAnchor)
        #expect(stepsState.totalSamplesExported == 5)
        #expect(stepsState.backfillComplete)
        #expect(hrState.anchorData == nextHRAnchor)
        #expect(hrState.totalSamplesExported == 3)
        #expect(hrState.backfillComplete)
        #expect(!(await engine.isSyncing(steps)))
        #expect(!(await engine.isSyncing(heartRate)))
    }

    @Test func unsettledTypeRunsOnlyBoundedRecentPassAndNeverMarksBackfillComplete() async throws {
        let twoYearsAgo = Date().addingTimeInterval(-730 * 86_400)
        let config = SyncConfiguration(
            enabledTypes: [steps, heartRate],
            startDate: twoYearsAgo,
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, transport) = await makeEngine(config: config)

        let settledAnchor = try encodeAnchor(100)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = settledAnchor
        }
        // heartRate remains unsettled (backfillComplete == false, anchorData == nil).

        let recorder = QueryRecorder()
        let stepsID = steps
        let hrID = heartRate
        let expectedRecentAnchor = try encodeAnchor(77)

        await engine.useQueryPageHook { identifier, anchor, start, _ in
            await recorder.record(identifier: identifier, hasAnchor: anchor != nil, start: start)
            if identifier == stepsID {
                return try self.makePage(identifier: identifier, sampleCount: 2, anchorValue: 102)
            }
            if identifier == hrID {
                return try self.makePage(identifier: identifier, sampleCount: 4, anchorValue: 77)
            }
            return try self.makePage(identifier: identifier, sampleCount: 0, anchorValue: 1)
        }

        await engine.syncForRemotePush()

        let calls = await recorder.calls
        let hrCalls = calls.filter { $0.identifier == hrID }
        let stepsCalls = calls.filter { $0.identifier == stepsID }

        // Unsettled type ran ONLY the bounded .recent pass (never the 2-year .main sweep).
        #expect(hrCalls.count == 1)
        #expect(hrCalls[0].hasAnchor == false)
        let recentFloor = Date().addingTimeInterval(-(RecentSampleWindow.span + 3_600))
        #expect(hrCalls[0].start >= recentFloor)
        #expect(hrCalls[0].start > twoYearsAgo)

        // Settled type ran its anchored .main pass.
        #expect(stepsCalls.count == 1)
        #expect(stepsCalls[0].hasAnchor == true)

        let batches = await transport.batches
        let uploadedTypes = Set(batches.flatMap { $0.samples.map(\.type) })
        #expect(uploadedTypes == [steps, heartRate])

        let hrState = await engine.store.state(for: heartRate)
        #expect(!hrState.backfillComplete)
        #expect(hrState.anchorData == nil)
        #expect(hrState.recentAnchorData == expectedRecentAnchor)
        #expect(hrState.recentWindowStart != nil)

        #expect(!(await engine.isSyncing(steps)))
        #expect(!(await engine.isSyncing(heartRate)))
    }

    @Test func skipsHeavyPhasesAggregatesActivitySummaryRoutesStreamsAndReadableHistory() async throws {
        let dailySteps = AggregateConfig(
            typeIdentifier: steps,
            function: .sum,
            intervalValue: 1,
            intervalUnit: .day
        )
        let config = SyncConfiguration(
            enabledTypes: [steps, workouts, rings],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok",
            includeWorkoutRoutes: true,
            includeWorkoutEnhancedData: true,
            aggregates: [dailySteps]
        )
        let (engine, transport) = await makeEngine(config: config)

        let stepsAnchor = try encodeAnchor(1)
        let workoutsAnchor = try encodeAnchor(2)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = stepsAnchor
        }
        await engine.store.update(workouts) {
            $0.backfillComplete = true
            $0.anchorData = workoutsAnchor
        }

        actor Counter {
            var count = 0
            func increment() { count += 1 }
        }
        let aggregateCalls = Counter()
        await engine.useAggregateSyncHook { _ in
            await aggregateCalls.increment()
        }

        let workoutsID = workouts
        await engine.useQueryPageHook { identifier, _, _, _ in
            if identifier == workoutsID {
                return try self.makePage(identifier: identifier, sampleCount: 1, kind: .workout, anchorValue: 3)
            }
            return try self.makePage(identifier: identifier, sampleCount: 2, anchorValue: 4)
        }

        await engine.syncForRemotePush()

        #expect(await aggregateCalls.count == 0)
        #expect(await engine.readableHistoryCheckedAt == nil)

        let ringState = await engine.store.activitySummaryState
        #expect(ringState.computedThrough == nil)
        #expect(ringState.totalDaysUploaded == 0)

        let routesState = await engine.store.workoutEnrichmentState(.routes)
        let streamsState = await engine.store.workoutEnrichmentState(.streams)
        #expect(routesState.computedThrough == nil)
        #expect(streamsState.computedThrough == nil)
        // New workout arrival is recorded for a future normal sync without running routes/streams now.
        #expect(routesState.recent?.arrivedAt != nil)
        #expect(streamsState.recent?.arrivedAt != nil)

        let batches = await transport.batches
        #expect(batches.count == 1)
        let onlyRawBatches = batches.allSatisfy {
            $0.aggregates.isEmpty
                && $0.activitySummaries.isEmpty
                && $0.routes.isEmpty
                && $0.series.isEmpty
        }
        #expect(onlyRawBatches)
    }

    @Test func skipsWithoutUploadingWhenDeviceLockedOrPaused() async throws {
        let config = SyncConfiguration(
            enabledTypes: [steps],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, transport) = await makeEngine(config: config)
        let stepsAnchor = try encodeAnchor(1)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = stepsAnchor
        }

        let recorder = QueryRecorder()
        await engine.useQueryPageHook { identifier, anchor, start, _ in
            await recorder.record(identifier: identifier, hasAnchor: anchor != nil, start: start)
            return try self.makePage(identifier: identifier, sampleCount: 2, anchorValue: 2)
        }

        // Device locked: no queries, no uploads.
        await engine.useProtectedData(false)
        await engine.syncForRemotePush()
        #expect(await recorder.calls.isEmpty)
        #expect(await transport.batches.isEmpty)

        // Device unlocked, server paused: no queries, no uploads.
        await engine.useProtectedData(true)
        await engine.setPaused(true)
        await engine.syncForRemotePush()
        #expect(await recorder.calls.isEmpty)
        #expect(await transport.batches.isEmpty)
    }

    @Test func cancellationReleasesAllTypeClaimsCleanly() async throws {
        let config = SyncConfiguration(
            enabledTypes: [steps, heartRate],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, _) = await makeEngine(config: config)
        let stepsAnchor = try encodeAnchor(1)
        let hrAnchor = try encodeAnchor(2)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = stepsAnchor
        }
        await engine.store.update(heartRate) {
            $0.backfillComplete = true
            $0.anchorData = hrAnchor
        }

        actor Gate {
            private var entered = false
            private var waiter: CheckedContinuation<Void, Never>?

            func markEntered() {
                entered = true
                waiter?.resume()
                waiter = nil
            }

            func waitUntilEntered() async {
                if entered { return }
                await withCheckedContinuation { waiter = $0 }
            }
        }

        let gate = Gate()
        await engine.useQueryPageHook { _, _, _, _ in
            await gate.markEntered()
            try await Task.sleep(for: .seconds(60))
            throw CancellationError()
        }

        let task = Task { await engine.syncForRemotePush() }
        await gate.waitUntilEntered()
        task.cancel()
        await task.value

        #expect(!(await engine.isSyncing(steps)))
        #expect(!(await engine.isSyncing(heartRate)))
        #expect(await engine.configure(config))
    }

    @Test func unsettledTypeWithDefault30DayStartDateUploadsViaForcedBoundedRecentPass() async throws {
        // Default SyncConfiguration uses a 30-day startDate (<= 2 * RecentSampleWindow.span),
        // where RecentSampleWindow.start(syncingFrom:now:) returns nil. Remote push must still
        // query and upload a bounded recent window without marking backfillComplete.
        let config = SyncConfiguration(
            enabledTypes: [steps],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, transport) = await makeEngine(config: config)

        let recorder = QueryRecorder()
        let expectedRecentAnchor = try encodeAnchor(55)
        await engine.useQueryPageHook { identifier, anchor, start, _ in
            await recorder.record(identifier: identifier, hasAnchor: anchor != nil, start: start)
            return try self.makePage(identifier: identifier, sampleCount: 3, anchorValue: 55)
        }

        await engine.syncForRemotePush()

        let calls = await recorder.calls
        #expect(calls.count == 1)
        #expect(calls[0].identifier == steps)
        #expect(calls[0].hasAnchor == false)

        let batches = await transport.batches
        #expect(batches.count == 1)
        #expect(batches[0].samples.count == 3)

        let state = await engine.store.state(for: steps)
        #expect(!state.backfillComplete)
        #expect(state.anchorData == nil)
        #expect(state.recentAnchorData == expectedRecentAnchor)
        #expect(state.recentWindowStart != nil)
        #expect(!(await engine.isSyncing(steps)))
    }

    @Test func settledTypesRunBeforeUnsettledTypes() async throws {
        // heartRate sorts alphabetically before steps; marking steps settled and heartRate
        // unsettled proves settled types run first due to partitioning, not sort order.
        let config = SyncConfiguration(
            enabledTypes: [heartRate, steps],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, transport) = await makeEngine(config: config)

        let settledAnchor = try encodeAnchor(10)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = settledAnchor
        }

        let recorder = QueryRecorder()
        let stepsID = steps
        let hrID = heartRate
        await engine.useQueryPageHook { identifier, anchor, start, _ in
            await recorder.record(identifier: identifier, hasAnchor: anchor != nil, start: start)
            if identifier == stepsID {
                return try self.makePage(identifier: identifier, sampleCount: 2, anchorValue: 12)
            }
            if identifier == hrID {
                return try self.makePage(identifier: identifier, sampleCount: 4, anchorValue: 44)
            }
            return try self.makePage(identifier: identifier, sampleCount: 0, anchorValue: 1)
        }

        await engine.syncForRemotePush()

        let calls = await recorder.calls
        #expect(calls.count == 2)
        #expect(calls[0].identifier == steps)
        #expect(calls[0].hasAnchor == true)
        #expect(calls[1].identifier == heartRate)
        #expect(calls[1].hasAnchor == false)

        let batches = await transport.batches
        #expect(batches.count == 2)
        let firstOnlySteps = batches[0].samples.allSatisfy { $0.type == steps }
        let secondOnlyHR = batches[1].samples.allSatisfy { $0.type == heartRate }
        #expect(firstOnlySteps)
        #expect(secondOnlyHR)
    }

    @Test func waitsForInFlightSyncHoldingTypeBeforeFinishing() async throws {
        let config = SyncConfiguration(
            enabledTypes: [steps],
            serverURL: URL(string: "https://example.test"),
            authToken: "tok"
        )
        let (engine, transport) = await makeEngine(config: config)
        let initialAnchor = try encodeAnchor(10)
        await engine.store.update(steps) {
            $0.backfillComplete = true
            $0.anchorData = initialAnchor
        }

        actor SyncGate {
            private var callCount = 0
            private var entered = false
            private var released = false
            private var enterWaiter: CheckedContinuation<Void, Never>?
            private var releaseWaiter: CheckedContinuation<Void, Never>?

            func nextCall() -> Int {
                callCount += 1
                return callCount
            }

            func enterAndWaitForRelease() async {
                entered = true
                enterWaiter?.resume()
                enterWaiter = nil
                if released { return }
                await withCheckedContinuation { releaseWaiter = $0 }
            }

            func waitUntilEntered() async {
                if entered { return }
                await withCheckedContinuation { enterWaiter = $0 }
            }

            func release() {
                released = true
                releaseWaiter?.resume()
                releaseWaiter = nil
            }
        }

        actor CompletionFlag {
            private(set) var done = false
            func markDone() { done = true }
        }

        let gate = SyncGate()
        let pushDone = CompletionFlag()

        await engine.useQueryPageHook { identifier, _, _, _ in
            let call = await gate.nextCall()
            if call == 1 {
                await gate.enterAndWaitForRelease()
                return try self.makePage(identifier: identifier, sampleCount: 2, anchorValue: 12)
            }
            if call == 2 {
                // Pending-resync follow-up inside the in-flight sync.
                return try self.makePage(identifier: identifier, sampleCount: 0, anchorValue: 12)
            }
            if call == 3 {
                // Fast post-release pass run by syncForRemotePush.
                return try self.makePage(identifier: identifier, sampleCount: 1, anchorValue: 13)
            }
            return try self.makePage(identifier: identifier, sampleCount: 0, anchorValue: 13)
        }

        let inFlight = Task { await engine.syncTypes([steps], reason: .incremental) }
        await gate.waitUntilEntered()

        let pushTask = Task {
            await engine.syncForRemotePush()
            await pushDone.markDone()
        }

        try await Task.sleep(for: .milliseconds(100))
        #expect(!(await pushDone.done))

        await gate.release()
        await inFlight.value
        await pushTask.value

        #expect(await pushDone.done)
        let batches = await transport.batches
        let totalSamples = batches.reduce(0) { $0 + $1.samples.count }
        #expect(totalSamples == 3)
        let expectedAnchor = try encodeAnchor(13)
        #expect(await engine.store.state(for: steps).anchorData == expectedAnchor)
        #expect(!(await engine.isSyncing(steps)))
    }
}

private extension HealthSyncEngine {
    func useQueryPageHook(
        _ hook: (@Sendable (String, HKQueryAnchor?, Date, SyncConfiguration) async throws -> MergedPage)?
    ) {
        queryPageHook = hook
    }
}
