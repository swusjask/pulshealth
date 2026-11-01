import Foundation

extension SubscriptionStore {
    /// The owner's own build: every type and all history sync, and StoreKit
    /// is never asked for products or transactions.
    static func owner() -> SubscriptionStore {
        SubscriptionStore(entitlementReader: { true }, productReader: { [] })
    }
}
