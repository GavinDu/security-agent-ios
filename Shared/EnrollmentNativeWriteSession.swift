import Foundation

/// Trusted, synchronous custody seam for the native-only writer.
/// The production factory captures both lifetime descriptors. Tests inject
/// callbacks without touching actual Keychain or system VPN preferences.
/// No activation or App Group publication API.
struct EnrollmentNativeWriteSession {
    let prepare: (NativePreferenceCommitSnapshot) throws -> String
    let verifyBeforeSubmit: (NativePreferenceCommitSnapshot) throws -> Void
    let finish: (NativePreferenceCommitSnapshot) throws -> Void
}

/// Scoped synchronous continuation. Factory holds both descriptor leases
/// before the future native inventory request, through write/readback.
struct EnrollmentPublicCommitSession {
    let commit: (() throws -> NativePreferenceCommitSnapshot?) throws -> Void
    /// Independently reloaded inventory after publication, still under
    /// the original leases. Observation only, not durable completion.
    let finish: (() throws -> NativePreferenceCommitSnapshot?) throws -> Void
}
