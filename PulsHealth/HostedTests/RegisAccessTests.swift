import XCTest
import PulsHealthSync
@testable import PulsHealth

@MainActor
final class RegisAccessTests: XCTestCase {
    func testOwnerStoreSyncsEveryTypeAndAllHistory() async {
        let store = SubscriptionStore.owner()
        let policy = await store.currentPolicy()

        XCTAssertEqual(policy, .unrestricted)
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
