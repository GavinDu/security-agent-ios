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
