//! Unit tests of the receive credit scheduler ([`StreamsState::set_receive_scheduler`])
//!
//! Numbers are small and round: a stream window of up to 1000 bytes, a connection window of 4000,
//! a quantum of 100 and a reserve of 400 — grown credit stays within 3600.

use bytes::Bytes;

use super::*;
use crate::{ReadError, RecvStream, TransportErrorCode};

const CEILING: u64 = 1000;
const CONNECTION: u64 = 4000;
const QUANTUM: u64 = 100;
const RESERVE: u64 = 400;
const POOL: u64 = CONNECTION - RESERVE;

fn scheduled() -> StreamsState {
    let mut s = StreamsState::new(
        Side::Client,
        128u32.into(),
        128u32.into(),
        1024 * 1024,
        VarInt::from_u64(CONNECTION).unwrap(),
        VarInt::from_u64(CEILING).unwrap(),
    );
    s.set_receive_scheduler(QUANTUM, RESERVE);
    s
}

fn uni(i: u64) -> StreamId {
    StreamId::new(Side::Server, Dir::Uni, i)
}

/// The peer sends `len` bytes at `offset`.
fn send(
    s: &mut StreamsState,
    id: StreamId,
    offset: u64,
    len: usize,
    fin: bool,
) -> Result<(), TransportError> {
    s.received(
        frame::Stream {
            id,
            offset,
            fin,
            data: Bytes::from(vec![0xAB; len]),
        },
        len,
    )
    .map(|_| ())
}

fn recv(s: &StreamsState, id: StreamId) -> &Recv {
    s.recv[&id].as_ref().unwrap().as_open_recv().unwrap()
}

/// What the peer may send on the stream once the pending `MAX_STREAM_DATA` is out; a stream
/// not opened yet has the quantum.
fn limit(s: &StreamsState, id: StreamId) -> u64 {
    s.recv
        .get(&id)
        .and_then(Option::as_ref)
        .and_then(StreamRecv::as_open_recv)
        .map_or(QUANTUM, Recv::granted)
}

/// The pending `MAX_STREAM_DATA` reaches the peer.
fn announce(s: &mut StreamsState, id: StreamId) {
    let rs = s
        .recv
        .get_mut(&id)
        .and_then(Option::as_mut)
        .and_then(StreamRecv::as_open_recv_mut);
    if let Some(rs) = rs {
        let granted = rs.granted();
        rs.record_sent_max_stream_data(granted);
    }
}

/// The application reads up to `max` bytes; returns how many, and whether the stream ended.
fn read(s: &mut StreamsState, id: StreamId, max: u64) -> (u64, bool) {
    let mut pending = Retransmits::default();
    let mut stream = RecvStream {
        id,
        state: s,
        pending: &mut pending,
    };
    let mut chunks = stream.read(true).unwrap();
    let mut n = 0;
    let mut end = false;
    while n < max {
        match chunks.next((max - n) as usize) {
            Ok(Some(chunk)) => n += chunk.bytes.len() as u64,
            Ok(None) => {
                end = true;
                break;
            }
            Err(ReadError::Blocked) => break,
            Err(ReadError::Reset(_)) => {
                end = true;
                break;
            }
        }
    }
    let _ = chunks.finalize();
    (n, end)
}

/// The sum the pool keeps equals what the open streams hold, each accounted as it stands.
fn consistent(s: &StreamsState) {
    let mut held = 0;
    for r in s
        .recv
        .values()
        .filter_map(|r| r.as_ref().and_then(StreamRecv::as_open_recv))
    {
        assert_eq!(
            r.accounted,
            r.scheduled_outstanding(),
            "every stream accounted as it stands"
        );
        held += r.accounted;
    }
    assert_eq!(
        s.scheduled_outstanding(),
        Some(held),
        "pool and streams agree"
    );
}

/// Grow a stream by reading what the peer sends until its window stops growing; returns its
/// offset.
fn grow(s: &mut StreamsState, id: StreamId) -> u64 {
    let mut offset = 0;
    loop {
        let window = limit(s, id) - offset;
        send(s, id, offset, window as usize, false).unwrap();
        offset += window;
        let before = limit(s, id);
        let (n, _) = read(s, id, u64::MAX);
        assert_eq!(n, window);
        announce(s, id);
        consistent(s);
        let after = limit(s, id);
        assert!(
            after - offset <= CEILING,
            "a window never exceeds the ceiling"
        );
        if after - before <= n {
            return offset;
        }
    }
}

#[test]
fn a_stream_starts_with_the_quantum() {
    let mut s = scheduled();
    send(&mut s, uni(0), 0, QUANTUM as usize, false).unwrap();
    let e = send(&mut s, uni(0), QUANTUM, 1, false).unwrap_err();
    assert_eq!(e.code, TransportErrorCode::FLOW_CONTROL_ERROR);
    assert_eq!(
        s.scheduled_outstanding(),
        Some(QUANTUM),
        "counted from its first frame"
    );
}

#[test]
fn a_window_grows_by_reading_up_to_the_ceiling() {
    let mut s = scheduled();
    let id = uni(0);
    let mut offset = 0;
    let mut windows = Vec::new();
    for _ in 0..8 {
        let window = limit(&s, id) - offset;
        windows.push(window);
        send(&mut s, id, offset, window as usize, false).unwrap();
        offset += window;
        assert_eq!(read(&mut s, id, u64::MAX).0, window);
        announce(&mut s, id);
    }
    // Each read doubles the window: what was read comes back, and as much again from the pool.
    assert_eq!(windows, [100, 200, 400, 800, 1000, 1000, 1000, 1000]);
    // The peer may not send beyond the window it was given.
    let e = send(&mut s, id, offset + CEILING, 1, false).unwrap_err();
    assert_eq!(e.code, TransportErrorCode::FLOW_CONTROL_ERROR);
    consistent(&s);
}

#[test]
fn a_slowly_read_window_grows_only_by_what_is_read() {
    let mut s = scheduled();
    let id = uni(0);
    send(&mut s, id, 0, QUANTUM as usize, false).unwrap();
    assert_eq!(read(&mut s, id, 10).0, 10);
    // 10 read: 10 back, 10 more from the pool.
    assert_eq!(limit(&s, id), QUANTUM + 20);
    assert_eq!(recv(&s, id).window, QUANTUM + 10);
}

#[test]
fn grown_credit_stays_within_the_pool() {
    let mut s = scheduled();
    // Five streams grow as far as the pool lets them, then are not read any more: they hold their
    // windows filled.
    let mut windows = Vec::new();
    for i in 0..5 {
        let id = uni(i);
        let offset = grow(&mut s, id);
        let window = limit(&s, id) - offset;
        windows.push(window);
        send(&mut s, id, offset, window as usize, false).unwrap();
    }
    consistent(&s);
    // The first streams grew until the pool was spent; the last kept its quantum, which a new
    // stream gets whatever the pool holds.
    assert_eq!(
        windows,
        [CEILING, CEILING, CEILING, POOL - 3 * CEILING, QUANTUM]
    );
    let held = s.scheduled_outstanding().unwrap();
    assert_eq!(
        held,
        POOL + QUANTUM,
        "stuck streams hold the grown pool and one quantum"
    );
    // Unread data leaves the connection the reserve, less that quantum.
    assert_eq!(s.local_max_data - s.data_recvd, RESERVE - QUANTUM);

    // A sixth stream, read as it comes, keeps its window and makes progress all the time.
    let id = uni(5);
    let mut offset = 0;
    for _ in 0..50 {
        let window = limit(&s, id) - offset;
        assert!(window >= QUANTUM, "a stream being read keeps its quantum");
        send(&mut s, id, offset, window as usize, false).unwrap();
        offset += window;
        assert_eq!(read(&mut s, id, u64::MAX).0, window);
        announce(&mut s, id);
        consistent(&s);
    }
    assert!(offset >= 50 * QUANTUM);
}

#[test]
fn streams_leave_the_pool_when_done() {
    let mut s = scheduled();
    // Finished and read to the end.
    let a = uni(0);
    let end = grow(&mut s, a);
    send(&mut s, a, end, 10, true).unwrap();
    assert!(read(&mut s, a, u64::MAX).1);
    consistent(&s);
    // Reset by the peer, then read.
    let b = uni(1);
    let end = grow(&mut s, b);
    let _ = s
        .received_reset(frame::ResetStream {
            id: b,
            error_code: VarInt(1),
            final_offset: VarInt::from_u64(end).unwrap(),
            reliable_size: None,
        })
        .unwrap();
    assert!(read(&mut s, b, u64::MAX).1);
    consistent(&s);
    // Stopped: its credit leaves the pool at once, though the stream lives until the peer's FIN.
    let c = uni(2);
    let end = grow(&mut s, c);
    send(&mut s, c, end, 50, false).unwrap();
    let mut pending = Retransmits::default();
    RecvStream {
        id: c,
        state: &mut s,
        pending: &mut pending,
    }
    .stop(VarInt(0))
    .unwrap();
    assert_eq!(s.scheduled_outstanding(), Some(0));
    consistent(&s);
    send(&mut s, c, end + 50, 0, true).unwrap();
    assert_eq!(s.scheduled_outstanding(), Some(0));
    assert!(!s.recv.get(&c).is_some_and(Option::is_some) || recv(&s, c).accounted == 0);
}

#[test]
fn without_a_scheduler_nothing_changes() {
    let mut s = StreamsState::new(
        Side::Client,
        128u32.into(),
        128u32.into(),
        1024 * 1024,
        VarInt::from_u64(CONNECTION).unwrap(),
        VarInt::from_u64(CEILING).unwrap(),
    );
    send(&mut s, uni(0), 0, CEILING as usize, false).unwrap();
    assert_eq!(s.scheduled_outstanding(), None);
    assert_eq!(read(&mut s, uni(0), u64::MAX).0, CEILING);
}

/// A simple deterministic generator, so that a failing sequence can be replayed by its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Random sends, reads, resets, stops and finishes on eight streams: the pool always matches the
/// streams, a window never exceeds the ceiling, the peer that respects its limits never hits a
/// flow control error, unread data never exceeds the connection window, and grown credit stays
/// within the pool whenever a stream grows.
#[test]
fn random_operations_keep_the_invariants() {
    for seed in 1..=64u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut s = scheduled();
        let mut sent = [0u64; 8];
        let mut done = [false; 8];
        for _ in 0..400 {
            let i = rng.next(8) as usize;
            let id = uni(i as u64);
            if done[i] {
                continue;
            }
            match rng.next(6) {
                // The peer sends part of what it may.
                0..=2 => {
                    let room = limit(&s, id).saturating_sub(sent[i]);
                    let conn = s.local_max_data - s.data_recvd;
                    let n = rng.next(room.min(conn) + 1);
                    send(&mut s, id, sent[i], n as usize, false)
                        .unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
                    sent[i] += n;
                }
                // The application reads.
                3..=4 => {
                    let before = s.scheduled_outstanding().unwrap();
                    read(&mut s, id, rng.next(2 * CEILING) + 1);
                    let after = s.scheduled_outstanding().unwrap();
                    // Credit grows beyond what was read only within the pool.
                    if after > before {
                        assert!(after <= POOL, "seed {seed}: grew to {after}");
                    }
                    announce(&mut s, id);
                }
                // The stream ends: finished, reset or stopped.
                _ => {
                    match rng.next(3) {
                        0 => {
                            send(&mut s, id, sent[i], 0, true).unwrap();
                            while !read(&mut s, id, u64::MAX).1 {}
                        }
                        1 => {
                            let _ = s
                                .received_reset(frame::ResetStream {
                                    id,
                                    error_code: VarInt(1),
                                    final_offset: VarInt::from_u64(sent[i]).unwrap(),
                                    reliable_size: None,
                                })
                                .unwrap();
                            while !read(&mut s, id, u64::MAX).1 {}
                        }
                        _ => {
                            let mut pending = Retransmits::default();
                            let _ = RecvStream {
                                id,
                                state: &mut s,
                                pending: &mut pending,
                            }
                            .stop(VarInt(0));
                        }
                    }
                    done[i] = true;
                }
            }
            consistent(&s);
            for (j, sent) in sent.iter().enumerate() {
                let id = uni(j as u64);
                if let Some(rs) = s
                    .recv
                    .get(&id)
                    .and_then(|r| r.as_ref())
                    .and_then(StreamRecv::as_open_recv)
                {
                    let read = rs.assembler.bytes_read();
                    assert!(
                        rs.granted() - read <= CEILING,
                        "seed {seed}: window over the ceiling"
                    );
                    assert!(*sent <= rs.granted(), "seed {seed}: peer beyond its limit");
                }
            }
            assert!(
                s.data_recvd <= s.local_max_data,
                "seed {seed}: unread beyond the window"
            );
        }
    }
}
