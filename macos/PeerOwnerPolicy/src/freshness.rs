//! Separate public freshness request, never a mutation operation.
//! A nonce is not an authorization. The trusted approval issuer must
//! independently authenticate the client and authorize the exact frame.

use crate::{nonzero, Error, Operation, UntrustedRequest, FRAME_LEN};

pub const FRESHNESS_FRAME_LEN: usize = FRAME_LEN + 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FreshnessRequest {
    original: UntrustedRequest,
    nonce: [u8; 32],
}

impl FreshnessRequest {
    /// SAPF + existing fixed enrollment fields + nonzero nonce. Different
    /// magic prevents the mutation decoder from accepting this operation.
    pub fn decode(frame: &[u8]) -> Result<Self, Error> {
        if frame.len() != FRESHNESS_FRAME_LEN || &frame[..4] != b"SAPF" {
            return Err(Error::InvalidFrame);
        }
        let mut original = [0; FRAME_LEN];
        original.copy_from_slice(&frame[..FRAME_LEN]);
        original[..4].copy_from_slice(b"SAPO");
        let original = UntrustedRequest::decode(&original)?;
        let nonce: [u8; 32] = frame[FRAME_LEN..].try_into().map_err(|_| Error::InvalidFrame)?;
        if original.operation() != Operation::Enroll || !nonzero(&nonce) {
            return Err(Error::InvalidFrame);
        }
        Ok(Self { original, nonce })
    }

    /// Canonical public copy of the already decoded frame for a trusted
    /// owner callback. Because decoding rejects every noncanonical field,
    /// this round-trips the exact admitted bytes. It conveys no authority
    /// by itself; only the authorized transaction may supply this to Swift.
    pub fn canonical_frame(&self) -> [u8; FRESHNESS_FRAME_LEN] {
        let mut bytes = [0; FRESHNESS_FRAME_LEN];
        bytes[..8].copy_from_slice(b"SAPF\x01\x01\x00\x00");
        bytes[8..24].copy_from_slice(&self.original.request_id());
        bytes[24..40].copy_from_slice(&self.original.generation());
        bytes[40..56].copy_from_slice(&self.original.epoch());
        bytes[56..64].copy_from_slice(&self.original.revision().to_be_bytes());
        bytes[64..96].copy_from_slice(&self.original.server());
        bytes[96..128].copy_from_slice(&self.original.client());
        // Enrollment slot is zero; mutation frames cannot be decoded here.
        bytes[FRAME_LEN..].copy_from_slice(&self.nonce);
        bytes
    }

    pub fn original(&self) -> &UntrustedRequest { &self.original }
    pub fn nonce(&self) -> [u8; 32] { self.nonce }
}

/// Distinct duplex enrollment continuation request. Its frame cannot be
/// admitted through the one-shot SAPF freshness or SAPO mutation decoder.
/// A successful decode is not authentication or permission to retain a lease.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContinuationRequest(FreshnessRequest);

impl ContinuationRequest {
    pub fn decode(frame: &[u8]) -> Result<Self, Error> {
        if frame.len() != FRESHNESS_FRAME_LEN || &frame[..4] != b"SAPC" {
            return Err(Error::InvalidFrame);
        }
        let mut original = [0u8; FRESHNESS_FRAME_LEN];
        original.copy_from_slice(frame);
        original[..4].copy_from_slice(b"SAPF");
        FreshnessRequest::decode(&original).map(Self)
    }

    pub fn canonical_frame(&self) -> [u8; FRESHNESS_FRAME_LEN] {
        let mut bytes = self.0.canonical_frame();
        bytes[..4].copy_from_slice(b"SAPC");
        bytes
    }

    pub fn freshness(&self) -> &FreshnessRequest { &self.0 }
}

#[cfg(test)]
pub(crate) fn frame() -> [u8; FRESHNESS_FRAME_LEN] {
    let mut bytes = [0; FRESHNESS_FRAME_LEN];
    bytes[..4].copy_from_slice(b"SAPF");
    bytes[4] = 1;
    bytes[5] = 1;
    bytes[8..24].fill(1);
    bytes[24..40].fill(2);
    bytes[40..56].fill(3);
    bytes[56..64].copy_from_slice(&7u64.to_be_bytes());
    bytes[64..96].fill(42);
    bytes[96..128].fill(9);
    bytes[FRAME_LEN..].fill(5);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_exact_frame_and_nonzero_nonce() {
        let bytes = frame();
        let request = FreshnessRequest::decode(&bytes).unwrap();
        assert_eq!(request.canonical_frame(), bytes);
        assert_eq!(request.nonce(), [5; 32]);
        assert_eq!(request.original().revision(), 7);
        assert!(UntrustedRequest::decode(&bytes[..FRAME_LEN]).is_err());
        for n in 0..FRESHNESS_FRAME_LEN {
            assert!(FreshnessRequest::decode(&bytes[..n]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(FreshnessRequest::decode(&extra).is_err());
        let mut invalid = bytes;
        invalid[FRAME_LEN..].fill(0);
        assert!(FreshnessRequest::decode(&invalid).is_err());
        invalid = bytes;
        invalid[5] = 2;
        invalid[128] = 2;
        assert!(FreshnessRequest::decode(&invalid).is_err());
    }

    #[test]
    fn continuation_is_distinct_and_exact() {
        let mut bytes = frame();
        assert!(ContinuationRequest::decode(&bytes).is_err());
        bytes[..4].copy_from_slice(b"SAPC");
        let request = ContinuationRequest::decode(&bytes).unwrap();
        assert_eq!(request.canonical_frame(), bytes);
        assert!(FreshnessRequest::decode(&bytes).is_err());
        assert!(UntrustedRequest::decode(&bytes[..FRAME_LEN]).is_err());
        for n in 0..FRESHNESS_FRAME_LEN {
            assert!(ContinuationRequest::decode(&bytes[..n]).is_err());
        }
        bytes[FRAME_LEN..].fill(0);
        assert!(ContinuationRequest::decode(&bytes).is_err());
    }

    #[test]
    fn swift_freshness_golden_vector_decodes_exactly() {
        let hex = include_str!("../../../Tests/build/peer_owner_freshness_vector.hex").trim();
        assert_eq!(hex.len(), FRESHNESS_FRAME_LEN * 2);
        let bytes: Vec<u8> = (0..hex.len()).step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap()).collect();
        let request = FreshnessRequest::decode(&bytes).unwrap();
        assert_eq!(request.canonical_frame().as_slice(), bytes.as_slice());
        assert_eq!(request.original().request_id(), std::array::from_fn(|i| i as u8 + 1));
        assert_eq!(request.original().generation(), std::array::from_fn(|i| i as u8 + 17));
        assert_eq!(request.original().epoch(), std::array::from_fn(|i| i as u8 + 33));
        assert_eq!(request.original().revision(), 0x8123456789abcdef);
        assert_eq!(request.original().server(), std::array::from_fn(|i| i as u8 + 49));
        assert_eq!(request.original().client(), std::array::from_fn(|i| i as u8 + 81));
        assert_eq!(request.nonce(), std::array::from_fn(|i| i as u8 + 113));
    }
}
