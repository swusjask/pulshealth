import XCTest
import PulsHealthSync
@testable import PulsHealth

@MainActor
final class RegisAccessTests: XCTestCase {
    func testOwnerStoreSyncsEveryTypeAndAllHistory() async {
        let store = SubscriptionStore.owner()
        let policy = await store.currentPolicy()
        let serverPolicy = await store.currentPolicy(forServer: ServerModel.firstID)

        XCTAssertEqual(policy, .unrestricted)
        XCTAssertEqual(serverPolicy, .unrestricted)
        XCTAssertTrue(store.hasPro)
        XCTAssertNil(policy.earliestDate())

        let config = SyncConfiguration(enabledTypes: [
            "HKQuantityTypeIdentifierActiveEnergyBurned",
            "HKQuantityTypeIdentifierRestingHeartRate",
            "HKQuantityTypeIdentifierHeartRateVariabilitySDNN",
            "HKQuantityTypeIdentifierStepCount",
            "HKQuantityTypeIdentifierHeartRate",
            "HKQuantityTypeIdentifierOxygenSaturation",
            "HKCategoryTypeIdentifierSleepAnalysis",
        ])
        XCTAssertTrue(policy.allows(config))
    }
}
