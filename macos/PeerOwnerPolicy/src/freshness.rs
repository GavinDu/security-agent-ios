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

    pub fn original(&self) -> &UntrustedRequest { &self.original }
    pub fn nonce(&self) -> [u8; 32] { self.nonce }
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
}
