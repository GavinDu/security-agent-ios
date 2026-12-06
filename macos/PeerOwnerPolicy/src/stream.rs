//! Private single-request stream framing. No listener or authorization.
//! The future OS-authenticated owner must authenticate the connected peer
//! and enforce its own admission/concurrency limit before invoking this.
//! A successful read only returns an untrusted request, never a capability.

use crate::{UntrustedRequest, FRAME_LEN};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub(crate) const MAX_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    InvalidBudget,
    Deadline,
    Truncated,
    TrailingData,
    InvalidFrame,
    Io,
}

/// Consumes one owned stream, so no subsequent parser can accidentally
/// interpret trailing bytes as a second request. The sender must shut down
/// its write half after exactly FRAME_LEN bytes. The EOF check is part of
/// the same absolute deadline, not a new timeout. No frame-sized allocation
/// depends on remote input. Errors close the stream; success returns the
/// same owned connection for a future bounded response. No response
/// protocol is implemented here.
pub fn read_single_request(stream: UnixStream, budget: Duration)
    -> Result<(UntrustedRequest, UnixStream), ReadError>
{
    let (frame, stream) = read_exact_frame::<FRAME_LEN>(stream, budget)?;
    let request = UntrustedRequest::decode(&frame).map_err(|_| ReadError::InvalidFrame)?;
    Ok((request, stream))
}

pub(crate) fn read_freshness_request(stream: UnixStream, budget: Duration)
    -> Result<(crate::freshness::FreshnessRequest, UnixStream), ReadError>
{
    let (frame, stream) = read_exact_frame::<{crate::freshness::FRESHNESS_FRAME_LEN}>(stream, budget)?;
    let request = crate::freshness::FreshnessRequest::decode(&frame).map_err(|_| ReadError::InvalidFrame)?;
    Ok((request, stream))
}

fn read_exact_frame<const N: usize>(mut stream: UnixStream, budget: Duration)
    -> Result<([u8; N], UnixStream), ReadError>
{
    if budget.is_zero() || budget > MAX_BUDGET {
        return Err(ReadError::InvalidBudget);
    }
    let deadline = Instant::now().checked_add(budget).ok_or(ReadError::InvalidBudget)?;
    let mut frame = [0u8; N];
    let mut offset = 0;
    while offset < frame.len() {
        let count = read_before(&mut stream, &mut frame[offset..], deadline)?;
        if count == 0 {
            return Err(ReadError::Truncated);
        }
        offset += count;
    }
    let mut extra = [0u8; 1];
    if read_before(&mut stream, &mut extra, deadline)? != 0 {
        return Err(ReadError::TrailingData);
    }
    Ok((frame, stream))
}

fn read_before(stream: &mut UnixStream, output: &mut [u8], deadline: Instant)
    -> Result<usize, ReadError>
{
    loop {
        let left = deadline.checked_duration_since(Instant::now()).ok_or(ReadError::Deadline)?;
        if left.is_zero() {
            return Err(ReadError::Deadline);
        }
        stream.set_read_timeout(Some(left)).map_err(|_| ReadError::Io)?;
        match stream.read(output) {
            Ok(count) => {
                if Instant::now() >= deadline {
                    return Err(ReadError::Deadline);
                }
                return Ok(count);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                return Err(ReadError::Deadline),
            Err(_) => return Err(ReadError::Io),
        }
    }
}

pub const MAX_FRESHNESS_RESPONSE: usize = 8192;

/// Read one bounded public response on an owned Mac-local connection.
/// Validate the four-byte prefix before allocation, use one absolute
/// deadline for prefix, payload AND EOF, and drop the stream on every
/// outcome. Call only after sending the exact request and half-closing the
/// write side. Returned bytes are UNTRUSTED; the client must independently
/// verify canonical framing, nonce, identity and both signatures. This is
/// not an iOS remote transport or proof of OS peer identity.
pub fn read_freshness_response(mut stream: UnixStream, budget: Duration)
    -> Result<Vec<u8>, ReadError>
{
    if budget.is_zero() || budget > MAX_BUDGET {
        return Err(ReadError::InvalidBudget);
    }
    let deadline = Instant::now().checked_add(budget).ok_or(ReadError::InvalidBudget)?;
    // This reader consumes the descriptor. Use nonblocking reads rather
    // than changing SO_RCVTIMEO between prefix/payload/EOF, including
    // after the peer has shut down or closed (Darwin/Linux differ).
    // The caller must not retain descriptor aliases. Never use on MainActor.
    stream.set_nonblocking(true).map_err(|_| ReadError::Io)?;
    let mut prefix = [0u8; 4];
    read_all_before(&mut stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRESHNESS_RESPONSE {
        return Err(ReadError::InvalidFrame);
    }
    let mut payload = vec![0u8; length];
    read_all_before(&mut stream, &mut payload, deadline)?;
    let mut extra = [0u8; 1];
    if read_response_before(&mut stream, &mut extra, deadline)? != 0 {
        return Err(ReadError::TrailingData);
    }
    Ok(payload)
}

fn read_all_before(stream: &mut UnixStream, mut output: &mut [u8], deadline: Instant)
    -> Result<(), ReadError>
{
    while !output.is_empty() {
        let count = read_response_before(stream, output, deadline)?;
        if count == 0 { return Err(ReadError::Truncated); }
        output = &mut output[count..];
    }
    Ok(())
}


// A single absolute budget is checked before and after each nonblocking
// read. A bounded pause only on WouldBlock avoids busy-spinning; it never
// renews the deadline or retries a failed transaction. Other I/O errors,
// including connection reset, must not be interpreted as orderly EOF.
pub(crate) fn read_response_before(stream: &mut UnixStream, output: &mut [u8], deadline: Instant)
    -> Result<usize, ReadError>
{
    loop {
        if Instant::now() >= deadline { return Err(ReadError::Deadline); }
        match stream.read(output) {
            Ok(count) => {
                if Instant::now() >= deadline { return Err(ReadError::Deadline); }
                return Ok(count);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero()).ok_or(ReadError::Deadline)?;
                std::thread::sleep(left.min(Duration::from_millis(1)));
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(ReadError::Deadline),
            Err(_) => return Err(ReadError::Io),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError { InvalidLength, Deadline, Io }

/// One bounded public response: 4-byte big-endian length + payload + EOF.
/// Only the gate's connection-bound reply path can call this crate-private
/// writer. No retry or fresh timeout after partial write.
pub(crate) fn write_freshness_response(mut stream: UnixStream, payload: &[u8], expires: Instant)
    -> Result<(), WriteError>
{
    if payload.is_empty() || payload.len() > MAX_FRESHNESS_RESPONSE {
        return Err(WriteError::InvalidLength);
    }
    let deadline = expires.min(Instant::now().checked_add(MAX_BUDGET).ok_or(WriteError::Deadline)?);
    let prefix = (payload.len() as u32).to_be_bytes();
    for mut part in [prefix.as_slice(), payload] {
        while !part.is_empty() {
            let remaining = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
                .ok_or(WriteError::Deadline)?;
            stream.set_write_timeout(Some(remaining)).map_err(|_| WriteError::Io)?;
            match stream.write(part) {
                Ok(0) => return Err(WriteError::Io),
                Ok(n) => part = &part[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                    return Err(WriteError::Deadline),
                Err(_) => return Err(WriteError::Io),
            }
        }
    }
    if Instant::now() >= deadline { return Err(WriteError::Deadline); }
    stream.shutdown(std::net::Shutdown::Write).map_err(|_| WriteError::Io)
}

/// Read an exact SAPC initial frame without EOF: the same authenticated
/// connection must remain open for the subsequent terminal acknowledgment.
/// No input-sized allocation and no extension of the original deadline.
pub(crate) fn read_continuation_request(mut stream: UnixStream, deadline: Instant)
    -> Result<(crate::freshness::ContinuationRequest, UnixStream), ReadError>
{
    stream.set_nonblocking(true).map_err(|_| ReadError::Io)?;
    let mut frame = [0u8; crate::freshness::FRESHNESS_FRAME_LEN];
    read_all_before(&mut stream, &mut frame, deadline)?;
    let request = crate::freshness::ContinuationRequest::decode(&frame)
        .map_err(|_| ReadError::InvalidFrame)?;
    Ok((request, stream))
}

/// Distinct bounded grant frame, deliberately no half-close. The terminal
/// acknowledgment is still outstanding. The owner retains the descriptor.
pub(crate) fn write_continuation_grant(stream: &mut UnixStream, payload: &[u8], expires: Instant)
    -> Result<(), WriteError>
{
    write_continuation_frame(stream, b"SACG", payload, expires)
}

/// Final signed settlement frame. The exclusive gate still owns the
/// original stream; write failure is ambiguous and must quarantine.
pub(crate) fn write_continuation_settlement(stream: &mut UnixStream, payload: &[u8], expires: Instant)
    -> Result<(), WriteError>
{
    write_continuation_frame(stream, b"SACS", payload, expires)
}

fn write_continuation_frame(stream: &mut UnixStream, magic: &[u8; 4], payload: &[u8], expires: Instant)
    -> Result<(), WriteError>
{
    if payload.is_empty() || payload.len() > MAX_FRESHNESS_RESPONSE {
        return Err(WriteError::InvalidLength);
    }
    let deadline = expires.min(Instant::now().checked_add(MAX_BUDGET).ok_or(WriteError::Deadline)?);
    stream.set_nonblocking(true).map_err(|_| WriteError::Io)?;
    let length = (payload.len() as u32).to_be_bytes();
    for mut part in [magic.as_slice(), length.as_slice(), payload] {
        while !part.is_empty() {
            let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
                .ok_or(WriteError::Deadline)?;
            match stream.write(part) {
                Ok(0) => return Err(WriteError::Io),
                Ok(n) => part = &part[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock =>
                    std::thread::sleep(left.min(Duration::from_millis(1))),
                Err(_) => return Err(WriteError::Io),
            }
        }
    }
    if Instant::now() >= deadline { return Err(WriteError::Deadline); }
    Ok(())
}

/// Read one SACA terminal frame with exact EOF on the original connection.
/// The bytes are untrusted until the independent authenticated backend
/// verifies them against the entire exact issued grant and lease scope.
pub(crate) fn read_continuation_ack(stream: &mut UnixStream, expires: Instant)
    -> Result<Vec<u8>, ReadError>
{
    stream.set_nonblocking(true).map_err(|_| ReadError::Io)?;
    let mut prefix = [0u8; 8];
    read_all_before(stream, &mut prefix, expires)?;
    if &prefix[..4] != b"SACA" { return Err(ReadError::InvalidFrame); }
    let length = u32::from_be_bytes(prefix[4..].try_into().map_err(|_| ReadError::InvalidFrame)?) as usize;
    if length == 0 || length > MAX_FRESHNESS_RESPONSE { return Err(ReadError::InvalidFrame); }
    let mut bytes = vec![0; length];
    read_all_before(stream, &mut bytes, expires)?;
    let mut extra = [0u8; 1];
    if read_response_before(stream, &mut extra, expires)? != 0 { return Err(ReadError::TrailingData); }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::Shutdown;
    use std::thread;

    fn valid_frame() -> [u8; FRAME_LEN] {
        let mut bytes = [0; FRAME_LEN];
        bytes[..4].copy_from_slice(b"SAPO");
        bytes[4] = 1;
        bytes[5] = 1;
        bytes[8..24].fill(1);
        bytes[24..40].fill(2);
        bytes[40..56].fill(3);
        bytes[56..64].copy_from_slice(&7u64.to_be_bytes());
        bytes[64..96].fill(42);
        bytes[96..128].fill(9);
        bytes
    }

    #[test]
    fn fragmented_valid_frame_requires_eof() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let frame = valid_frame();
        for part in frame.chunks(11) {
            writer.write_all(part).unwrap();
        }
        writer.shutdown(Shutdown::Write).unwrap();
        let (request, mut response) = read_single_request(reader, Duration::from_secs(2)).unwrap();
        assert_eq!(request.request_id(), [1; 16]);
        assert_eq!(request.revision(), 7);
        response.write_all(b"ok").unwrap();
        let mut reply = [0; 2];
        writer.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ok");
    }

    #[test]
    fn refuses_short_overlong_and_invalid_frame() {
        let frame = valid_frame();
        let mut overlong = frame.to_vec();
        overlong.push(0);
        let mut invalid = frame;
        invalid[4] = 2;
        for (payload, expected) in [
            (frame[..FRAME_LEN-1].to_vec(), ReadError::Truncated),
            (overlong, ReadError::TrailingData),
            (invalid.to_vec(), ReadError::InvalidFrame),
        ] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&payload).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert!(matches!(read_single_request(reader, Duration::from_secs(2)), Err(e) if e == expected));
        }
    }

    #[test]
    fn full_frame_without_eof_is_not_accepted() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&valid_frame()).unwrap();
        assert!(matches!(read_single_request(reader, Duration::from_millis(100)), Err(ReadError::Deadline)));
        drop(writer);
    }

    #[test]
    fn slow_fragments_cannot_restart_deadline() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let sending = thread::spawn(move || {
            for byte in valid_frame() {
                if writer.write_all(&[byte]).is_err() { break; }
                thread::sleep(Duration::from_millis(10));
            }
        });
        assert!(matches!(read_single_request(reader, Duration::from_millis(150)), Err(ReadError::Deadline)));
        sending.join().unwrap();
    }

    #[test]
    fn zero_or_unbounded_budget_rejected() {
        for budget in [Duration::ZERO, Duration::from_secs(6)] {
            let (reader, _writer) = UnixStream::pair().unwrap();
            assert!(matches!(read_single_request(reader, budget), Err(ReadError::InvalidBudget)));
        }
    }

    #[test]
    fn freshness_ingress_requires_exact_frame_eof_and_budget() {
        let frame = crate::freshness::frame();
        for (payload, expected) in [
            (frame[..frame.len()-1].to_vec(), ReadError::Truncated),
            ([frame.as_slice(), &[0]].concat(), ReadError::TrailingData),
        ] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&payload).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert!(matches!(read_freshness_request(reader, Duration::from_secs(2)), Err(e) if e == expected));
        }
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&frame).unwrap();
        assert!(matches!(read_freshness_request(reader, Duration::from_millis(100)), Err(ReadError::Deadline)));
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer.write_all(&frame).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(read_freshness_request(reader, Duration::from_secs(2)).unwrap().0.nonce(), [5; 32]);
    }

    #[test]
    fn reply_refuses_empty_oversized_and_expired_before_bytes() {
        for (payload, expired, expected) in [
            (vec![], false, WriteError::InvalidLength),
            (vec![1; MAX_FRESHNESS_RESPONSE + 1], false, WriteError::InvalidLength),
            (vec![1], true, WriteError::Deadline),
        ] {
            let (writer, mut reader) = UnixStream::pair().unwrap();
            reader.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let expires = if expired { Instant::now() } else { Instant::now() + Duration::from_secs(2) };
            assert_eq!(write_freshness_response(writer, &payload, expires), Err(expected));
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn response_reader_interoperates_with_writer_at_size_bound() {
        for length in [1, MAX_FRESHNESS_RESPONSE] {
            let (writer, mut reader) = UnixStream::pair().unwrap();
            let expected = vec![42; length];
            let payload = expected.clone();
            // Mirror the actual request/response contract, not a bare
            // socket with an open client write half.
            reader.write_all(&crate::freshness::frame()).unwrap();
            reader.shutdown(Shutdown::Write).unwrap();
            let send = thread::spawn(move || {
                let (_, writer) = read_freshness_request(writer, Duration::from_secs(2)).unwrap();
                write_freshness_response(writer, &payload, Instant::now() + Duration::from_secs(2)).unwrap();
            });
            let result = read_freshness_response(reader, Duration::from_secs(2));
            send.join().unwrap();
            assert_eq!(result, Ok(expected));
        }
    }

    #[test]
    fn response_reader_accepts_complete_buffer_after_writer_closed() {
        let (writer, reader) = UnixStream::pair().unwrap();
        reader.shutdown(Shutdown::Write).unwrap();
        write_freshness_response(writer, b"ok", Instant::now() + Duration::from_secs(2)).unwrap();
        assert_eq!(read_freshness_response(reader, Duration::from_secs(2)), Ok(b"ok".to_vec()));
    }

    #[test]
    fn response_reader_rejects_bad_lengths_truncation_and_trailing_bytes() {
        for (frame, error) in [
            (vec![0, 0, 0], ReadError::Truncated),
            (vec![0, 0, 0, 0], ReadError::InvalidFrame),
            (((MAX_FRESHNESS_RESPONSE + 1) as u32).to_be_bytes().to_vec(), ReadError::InvalidFrame),
            (u32::MAX.to_be_bytes().to_vec(), ReadError::InvalidFrame),
            (vec![0, 0, 0, 2, 1], ReadError::Truncated),
            (vec![0, 0, 0, 1, 1, 2], ReadError::TrailingData),
        ] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&frame).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert_eq!(read_freshness_response(reader, Duration::from_secs(2)), Err(error));
        }
    }

    #[test]
    fn response_reader_requires_eof_and_refuses_invalid_budgets() {
        for frame in [vec![0, 0], vec![0, 0, 0, 2, 1], vec![0, 0, 0, 1, 1]] {
            let (reader, mut writer) = UnixStream::pair().unwrap();
            writer.write_all(&frame).unwrap();
            // Keep the peer open: neither partial frame nor complete
            // frame without EOF is accepted at the absolute deadline.
            assert_eq!(read_freshness_response(reader, Duration::from_millis(100)), Err(ReadError::Deadline));
            drop(writer);
        }
        for budget in [Duration::ZERO, Duration::from_secs(6)] {
            let (reader, _writer) = UnixStream::pair().unwrap();
            assert_eq!(read_freshness_response(reader, budget), Err(ReadError::InvalidBudget));
        }
    }

}
