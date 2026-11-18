//! The receive credit scheduler end to end ([`TransportConfig::receive_scheduler`]): streams the
//! application has stopped reading cannot take the whole connection window, and the streams it
//! reads keep going.

use super::*;

const CEILING: u32 = 16_000;
const CONNECTION: u32 = 64_000;
const QUANTUM: u32 = 4_000;
const RESERVE: u32 = 16_000;

fn pair(scheduler: bool) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut transport = TransportConfig {
        stream_receive_window: CEILING.into(),
        receive_window: CONNECTION.into(),
        ..TransportConfig::default()
    };
    if scheduler {
        transport.receive_scheduler(Some(ReceiveScheduler::new(QUANTUM.into(), RESERVE.into())));
    }
    let mut pair = Pair::new(
        Default::default(),
        ServerConfig {
            transport: Arc::new(transport),
            ..server_config()
        },
    );
    let (client_ch, server_ch) = pair.connect();
    (pair, client_ch, server_ch)
}

/// The client writes as much as flow control lets it on each of `streams`.
fn fill(pair: &mut Pair, client_ch: ConnectionHandle, streams: &[StreamId]) {
    for &s in streams {
        while let Ok(n) = pair.client_send(client_ch, s).write(&[0xAB; 4096]) {
            if n == 0 {
                break;
            }
        }
    }
}

/// The server reads everything that has arrived on `id`; returns the bytes read.
fn drain(pair: &mut Pair, server_ch: ConnectionHandle, id: StreamId) -> usize {
    let mut recv = pair.server_recv(server_ch, id);
    let Ok(mut chunks) = recv.read(true) else {
        return 0;
    };
    let mut n = 0;
    while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
        n += chunk.bytes.len();
    }
    let _ = chunks.finalize();
    n
}

/// Four streams the server reads for a while and then leaves unread, the client filling every
/// window it is given; then two more streams the server reads all the time. Returns the bytes
/// read on those two in 50 rounds.
fn stuck_then_active(scheduler: bool) -> usize {
    let (mut pair, client_ch, server_ch) = pair(scheduler);
    let stuck: Vec<StreamId> = (0..4)
        .map(|_| pair.client_streams(client_ch).open(Dir::Uni).unwrap())
        .collect();
    for _ in 0..20 {
        fill(&mut pair, client_ch, &stuck);
        pair.drive();
        for &s in &stuck {
            drain(&mut pair, server_ch, s);
        }
        pair.drive();
    }
    for _ in 0..3 {
        fill(&mut pair, client_ch, &stuck);
        pair.drive();
    }
    let active: Vec<StreamId> = (0..2)
        .map(|_| pair.client_streams(client_ch).open(Dir::Uni).unwrap())
        .collect();
    let mut read = 0;
    for _ in 0..50 {
        fill(&mut pair, client_ch, &stuck);
        fill(&mut pair, client_ch, &active);
        pair.drive();
        for &s in &active {
            read += drain(&mut pair, server_ch, s);
        }
        pair.drive();
    }
    read
}

#[test]
fn stuck_streams_leave_room_for_streams_being_read() {
    let _guard = subscribe();
    let read = stuck_then_active(true);
    // Each round the two streams send at least their quantum, read at once.
    assert!(
        read >= 50 * 2 * QUANTUM as usize,
        "only {read} bytes read on the active streams"
    );
}

/// The contrast: without the scheduler, four stuck streams hold four stream windows, the whole
/// connection window, and the streams being read get nothing.
#[test]
fn without_a_scheduler_stuck_streams_take_the_connection_window() {
    let _guard = subscribe();
    assert_eq!(stuck_then_active(false), 0);
}

/// The scheduler's quantum is what the server announces in its transport parameters.
#[test]
fn transport_parameters_announce_the_quantum() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = pair(true);
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert_eq!(
        pair.client_send(client_ch, s)
            .write(&[0; 2 * QUANTUM as usize]),
        Ok(QUANTUM as usize)
    );
}
