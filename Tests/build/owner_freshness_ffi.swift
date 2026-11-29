import Foundation

enum OwnerFFISmokeError: Error { case refused, harnessFailure }

// Fixture-only bridge. Context and pointers never escape the synchronous
// Rust call. Rust independently retains the original absolute expiry.
private final class OwnerCallbackBox {
    let adapter: MacFreshnessJournalSignerAdapter
    var initial: MacFreshnessJournalSignerAdapter.Observation?
    init(_ adapter: MacFreshnessJournalSignerAdapter) { self.adapter = adapter }

    func observe() throws -> Data {
        let observation = try adapter.observe()
        if let initial {
            guard initial == observation else { throw OwnerFFISmokeError.refused }
        } else { initial = observation }
        guard case let .enroll(_, prior, _) = observation.lease.intent,
              let receipt = observation.record.enrollmentLedger?.latestReceipt,
              observation.record.pending == nil else { throw OwnerFFISmokeError.refused }
        var bytes = Data([0x53, 0x41, 0x4f, 0x42, 1, 0, 0, 0])
        let u = receipt.transactionID.uuid
        bytes.append(contentsOf: [u.0,u.1,u.2,u.3,u.4,u.5,u.6,u.7,u.8,u.9,u.10,u.11,u.12,u.13,u.14,u.15])
        bytes.append(receipt.slot)
        bytes.append(observation.signingPublicKey)
        for revision in [prior.revision, observation.record.current.revision] {
            for shift in stride(from: 56, through: 0, by: -8) {
                bytes.append(UInt8(truncatingIfNeeded: revision >> shift))
            }
        }
        let rosters = [prior.peers, observation.inventory.peers]
        for roster in rosters {
            guard roster.count <= 253 else { throw OwnerFFISmokeError.refused }
            bytes.append(UInt8(roster.count >> 8))
            bytes.append(UInt8(truncatingIfNeeded: roster.count))
        }
        for roster in rosters {
            for peer in roster {
                guard let key = Data(base64Encoded: peer.publicKey), key.count == 32 else {
                    throw OwnerFFISmokeError.refused
                }
                bytes.append(peer.slot)
                bytes.append(key)
            }
        }
        return bytes
    }

    func sign() throws -> Data {
        guard let initial else { throw OwnerFFISmokeError.refused }
        return try adapter.signAndVerify(initial: initial)
    }
}

private func callback(_ context: UnsafeMutableRawPointer?, _ frame: UnsafePointer<UInt8>?,
                      _ length: Int, _ remaining: UInt64, _ output: UnsafeMutablePointer<UInt8>?,
                      _ capacity: Int, signing: Bool) -> Int {
    guard let context, let frame, let output, length == 161,
          remaining > 0, remaining <= 30_000_000_000,
          capacity == (signing ? 8192 : 17000) else { return 0 }
    let box = Unmanaged<OwnerCallbackBox>.fromOpaque(context).takeUnretainedValue()
    let deadline = ContinuousClock().now.advanced(by: .nanoseconds(Int64(remaining)))
    guard Data(bytes: frame, count: length) == box.adapter.authorizedFrame else { return 0 }
    do {
        let bytes = try signing ? box.sign() : box.observe()
        guard ContinuousClock().now < deadline, !bytes.isEmpty, bytes.count <= capacity else { return 0 }
        bytes.copyBytes(to: output, count: bytes.count)
        return bytes.count
    } catch { return 0 }
}

private let observe: SAFreshnessCallback = { context, frame, length, remaining, output, capacity in
    callback(context, frame, length, remaining, output, capacity, signing: false)
}
private let sign: SAFreshnessCallback = { context, frame, length, remaining, output, capacity in
    callback(context, frame, length, remaining, output, capacity, signing: true)
}

func runOwnerFFISmoke(adapter: MacFreshnessJournalSignerAdapter) throws -> Data {
    let box = OwnerCallbackBox(adapter)
    var output = [UInt8](repeating: 0, count: 8192)
    let length = withExtendedLifetime(box) {
        adapter.authorizedFrame.withUnsafeBytes { frame in
            output.withUnsafeMutableBufferPointer { bytes in
                sa_owner_freshness_smoke(Unmanaged.passUnretained(box).toOpaque(),
                    frame.bindMemory(to: UInt8.self).baseAddress, frame.count,
                    observe, sign, bytes.baseAddress, bytes.count)
            }
        }
    }
    if length == -1 {
        guard output.allSatisfy({ $0 == 0 }) else { throw OwnerFFISmokeError.harnessFailure }
        throw OwnerFFISmokeError.refused
    }
    guard length > 0, length <= output.count else { throw OwnerFFISmokeError.harnessFailure }
    return Data(output.prefix(length))
}
