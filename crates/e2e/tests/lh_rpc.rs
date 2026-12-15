//! Eth2 RPC round-trip tests through the libp2p test client. Each
//! protocol (Ping / StatusV2 / MetaData) is exercised twice: once with
//! silver as the responder, once as the requester. The libp2p side wraps
//! the real eth2 RPC framing (`varint(ssz_len) || snappy_frames`) via
//! `Eth2RpcCodec` so any drift between silver's encoder and the spec
//! shows up here.

mod lh_common;

use std::time::{Duration, Instant};

use lh_common::{
    DUMMY_METADATA, DUMMY_STATUS, build_silver_listener, drive_until, inject_silver_rpc_request,
    libp2p_to_silver_peer_id, wait_for_silver_connect,
};
use silver_common::{
    P2pSend, PeerConnectionId, RpcInbound, RpcOutbound, RpcRequest, RpcResponse,
    RpcResponseOutbound, TCacheProducer,
    ssz_view::{METADATA_SIZE, METADATA_V4_SIZE, STATUS_V2_SIZE},
    test_util::{ShmemDir, SynthBid, SynthBlock, empty_signed_envelope_pq},
    typed,
};
use silver_e2e::{
    LhClient,
    lh_client::{self, BLOCKS_BY_RANGE_PROTOCOL, ENVELOPES_BY_RANGE_PROTOCOL, RANGE_DIGEST},
};
use tracing_subscriber::filter::LevelFilter;

const PING_PROTOCOL: &str = lh_client::PING_PROTOCOL;
const STATUS_V2_PROTOCOL: &str = lh_client::STATUS_V2_PROTOCOL;
const METADATA_V4_PROTOCOL: &str = lh_client::METADATA_V4_PROTOCOL;
const METADATA_V3_PROTOCOL: &str = lh_client::METADATA_V3_PROTOCOL;

// ─── silver-as-server tests ────────────────────────────────────────────
//
// libp2p dials silver, sends an RPC request, asserts the response.

#[test]
fn silver_responds_to_ping() {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, _td) = build_silver_listener(20);
    silver.controller.set_metadata(DUMMY_METADATA);
    let mut client = LhClient::new_dialer_for(PING_PROTOCOL);
    client.dial(silver.addr).expect("dial");

    let connected = drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.connected_peer().is_some()
    });
    assert!(connected, "no connection");

    let peer = client.connected_peer().expect("connected");
    let req_id = client.send_ping(peer, 0xdeadbeef);

    let mut response = None;
    drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        response = c.take_response(req_id);
        response.is_some()
    });
    let (result, body) = response.expect("no Pong response");
    assert_eq!(result, 0, "expected success result byte, got {result}");
    assert_eq!(body.len(), 8, "Pong body must be 8 bytes (u64 LE)");
    // Silver echoes its metadata seq_number; with DUMMY_METADATA it's 0.
    assert_eq!(body, [0u8; 8]);
}

#[test]
fn silver_responds_to_status_v2() {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, _td) = build_silver_listener(21);
    let mut canned = DUMMY_STATUS;
    canned[0] = 0xab;
    silver.controller.set_status(canned);

    let mut client = LhClient::new_dialer_for(STATUS_V2_PROTOCOL);
    client.dial(silver.addr).expect("dial");

    drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.connected_peer().is_some()
    });
    let peer = client.connected_peer().expect("connected");

    let req_id = client.send_status(peer, DUMMY_STATUS.to_vec());

    let mut response = None;
    drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        response = c.take_response(req_id);
        response.is_some()
    });
    let (result, body) = response.expect("no Status response");
    assert_eq!(result, 0);
    assert_eq!(body.len(), STATUS_V2_SIZE);
    assert_eq!(&body[..], &canned[..]);
}

#[test]
fn silver_responds_to_metadata() {
    metadata_response(22, METADATA_V3_PROTOCOL);
}

#[test]
fn silver_responds_to_metadata_v4_without_syncnets() {
    metadata_response(23, METADATA_V4_PROTOCOL);
}

fn metadata_response(seed: u8, protocol: &str) {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, _td) = build_silver_listener(seed);
    let mut canned = DUMMY_METADATA;
    canned[0] = 0x77;
    canned[8] = 0xab;
    canned[16] = 0x0f;
    canned[17] = 0x20;
    silver.controller.set_metadata(canned);

    let mut client = LhClient::new_dialer_for(protocol);
    client.dial(silver.addr).expect("dial");

    drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.connected_peer().is_some()
    });
    let peer = client.connected_peer().expect("connected");

    let req_id = client.send_request(peer, protocol, Vec::new());

    let mut response = None;
    drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        response = c.take_response(req_id);
        response.is_some()
    });
    let (result, body) = response.expect("no MetaData response");
    assert_eq!(result, 0);
    if protocol == METADATA_V4_PROTOCOL {
        assert_eq!(body.len(), METADATA_V4_SIZE);
        assert_eq!(&body[..16], &canned[..16]);
        assert_eq!(&body[16..], &canned[17..]);
    } else {
        assert_eq!(&body[..], &canned[..]);
    }
}

// ─── silver-as-client tests ────────────────────────────────────────────
//
// libp2p listens. Silver dials it, then we inject an outbound RPC
// request onto silver's spine and assert the libp2p side observed the
// request bytes correctly. libp2p auto-responds with canned bytes so
// silver's stream completes — silver's reception of that response is
// covered separately by controller unit tests.

fn drive_silver_dialer(
    seed: u8,
) -> (silver_e2e::PublisherStack, LhClient, PeerConnectionId, ShmemDir) {
    let (mut silver, td) = build_silver_listener(seed);
    let mut client = LhClient::new_listener();
    client.set_auto_response(PING_PROTOCOL, vec![0u8; 8]);
    client.set_auto_response(STATUS_V2_PROTOCOL, vec![0u8; STATUS_V2_SIZE]);
    client.set_auto_response(METADATA_V3_PROTOCOL, vec![0u8; METADATA_SIZE]);

    client.set_auto_response(METADATA_V4_PROTOCOL, vec![0u8; METADATA_V4_SIZE]);
    let lh_addr = client.listen_addr().expect("lh listening");
    let lh_silver_pid = libp2p_to_silver_peer_id(client.local_peer_id());
    silver.network.p2p_mut().connect(lh_silver_pid, lh_addr, Instant::now()).expect("connect");

    let peer = wait_for_silver_connect(&mut silver, &mut client, Duration::from_secs(5))
        .expect("silver never observed PeerConnected");
    (silver, client, peer, td)
}

#[test]
fn silver_sends_ping_to_libp2p() {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, mut client, peer, _td) = drive_silver_dialer(30);
    inject_silver_rpc_request(
        &mut silver,
        peer,
        /* application_id */ 1,
        RpcRequest::Ping(0xcafebabeu64.to_le_bytes()),
    );

    let received = drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.received_requests().iter().any(|r| r.protocol.as_ref() == PING_PROTOCOL)
    });
    assert!(received, "libp2p never observed Ping request");

    let req = client
        .received_requests()
        .iter()
        .find(|r| r.protocol.as_ref() == PING_PROTOCOL)
        .expect("ping req");
    assert_eq!(req.body.len(), 8);
    assert_eq!(req.body, 0xcafebabeu64.to_le_bytes());
}

#[test]
fn silver_sends_status_to_libp2p() {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, mut client, peer, _td) = drive_silver_dialer(31);
    let mut sent_status = DUMMY_STATUS;
    sent_status[10] = 0xee;
    inject_silver_rpc_request(
        &mut silver,
        peer,
        /* application_id */ 2,
        RpcRequest::StatusV2(sent_status),
    );

    let received = drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.received_requests().iter().any(|r| r.protocol.as_ref() == STATUS_V2_PROTOCOL)
    });
    assert!(received, "libp2p never observed Status request");

    let req = client
        .received_requests()
        .iter()
        .find(|r| r.protocol.as_ref() == STATUS_V2_PROTOCOL)
        .expect("status req");
    assert_eq!(req.body.len(), STATUS_V2_SIZE);
    assert_eq!(&req.body[..], &sent_status[..]);
}

#[test]
fn silver_sends_metadata_to_libp2p() {
    metadata_request(32, METADATA_V3_PROTOCOL, RpcRequest::MetaData);
}

#[test]
fn silver_sends_metadata_v4_to_libp2p() {
    metadata_request(33, METADATA_V4_PROTOCOL, RpcRequest::MetaDataV4);
}

fn metadata_request(seed: u8, protocol: &str, request: RpcRequest) {
    tracing_subscriber::fmt().with_max_level(LevelFilter::INFO).try_init().ok();

    let (mut silver, mut client, peer, _td) = drive_silver_dialer(seed);
    inject_silver_rpc_request(&mut silver, peer, /* application_id */ 3, request);

    let received = drive_until(&mut silver, &mut client, Duration::from_secs(5), |_, c| {
        c.received_requests().iter().any(|r| r.protocol.as_ref() == protocol)
    });
    assert!(received, "libp2p never observed MetaData request");

    let req = client
        .received_requests()
        .iter()
        .find(|r| r.protocol.as_ref() == protocol)
        .expect("metadata req");
    assert!(req.body.is_empty(), "MetaData body should be empty, got {} bytes", req.body.len());
}

#[test]
fn pq_ranges_round_trip_in_both_directions() {
    const SLOT: u64 = 100;
    for (seed, request, bytes) in [
        (
            34,
            RpcRequest::blocks_by_range(SLOT, 1),
            SynthBlock::pq(SLOT, SynthBid::new(&[])).into_bytes(),
        ),
        (35, RpcRequest::envelopes_by_range(SLOT, 1), empty_signed_envelope_pq(SLOT, [42; 32])),
    ] {
        let (protocol, body) = match request {
            RpcRequest::BlocksByRange(body) => (BLOCKS_BY_RANGE_PROTOCOL, body.to_vec()),
            RpcRequest::ExecutionPayloadEnvelopesByRange(body) => {
                (ENVELOPES_BY_RANGE_PROTOCOL, body.to_vec())
            }
            _ => unreachable!(),
        };
        let (mut silver, _td) = build_silver_listener(seed);
        let mut client = LhClient::new_dialer_for(protocol);
        client.set_auto_response(protocol, bytes.clone());
        client.dial(silver.addr).unwrap();
        let timeout = Duration::from_secs(5);
        let peer = wait_for_silver_connect(&mut silver, &mut client, timeout).unwrap();
        assert!(drive_until(&mut silver, &mut client, timeout, |_, c| c
            .connected_peer()
            .is_some()));
        let id = client.send_request(client.connected_peer().unwrap(), protocol, body.clone());
        let mut stream = None;
        assert!(drive_until(&mut silver, &mut client, timeout, |s, _| {
            s.injector_adapter.consume::<RpcInbound, _>(|event, _| {
                if let RpcInbound::Request(req) = event &&
                    req.stream_id.protocol() == request.protocol()
                {
                    match req.request {
                        RpcRequest::BlocksByRange(ssz) => assert_eq!(ssz.as_slice(), body),
                        RpcRequest::ExecutionPayloadEnvelopesByRange(ssz) => {
                            assert_eq!(ssz.as_slice(), body)
                        }
                        _ => unreachable!(),
                    }
                    stream = Some(req.stream_id);
                }
            });
            stream.is_some()
        }));
        let stream_id = stream.unwrap();
        let mut reservation = silver.rpc_out_producer.reserve(bytes.len(), true).unwrap();
        reservation.buffer().unwrap().copy_from_slice(&bytes);
        reservation.increment_offset(bytes.len());
        let ssz = typed::Read::produced(reservation.read());
        let chunk = if protocol == BLOCKS_BY_RANGE_PROTOCOL {
            RpcResponse::BeaconBlock { fork_digest: RANGE_DIGEST, ssz }
        } else {
            RpcResponse::ExecutionPayloadEnvelope { fork_digest: RANGE_DIGEST, ssz }
        };
        for response in [chunk, RpcResponse::Complete] {
            silver.injector_adapter.produce(P2pSend::Rpc(RpcOutbound::Response(
                RpcResponseOutbound { stream_id, response },
            )));
        }
        assert!(drive_until(&mut silver, &mut client, timeout, |_, c| {
            let Some((result, chunk)) = c.take_response(id) else { return false };
            assert_eq!(result, 0);
            assert_eq!(chunk, bytes);
            true
        }));

        inject_silver_rpc_request(&mut silver, peer, 42, request);
        let mut received = None;
        let mut complete = false;
        assert!(drive_until(&mut silver, &mut client, timeout, |s, _| {
            s.injector_adapter.consume::<RpcInbound, _>(|event, _| {
                if let RpcInbound::Response(resp) = event &&
                    resp.stream_id.protocol() == request.protocol()
                {
                    match resp.response {
                        RpcResponse::BeaconBlock { fork_digest, ssz } |
                        RpcResponse::ExecutionPayloadEnvelope { fork_digest, ssz } => {
                            assert_eq!(fork_digest, RANGE_DIGEST);
                            received = Some(ssz);
                        }
                        RpcResponse::Complete => complete = true,
                        _ => unreachable!(),
                    }
                }
            });
            received.is_some() && complete
        }));
        assert!(
            client
                .received_requests()
                .iter()
                .any(|req| req.protocol.as_ref() == protocol && req.body == body)
        );
        let chunk = silver.rpc_in_ra.acquire(received.unwrap());
        assert_eq!(chunk.buffer().unwrap().0, bytes);
        drop(chunk);
        silver.rpc_in_ra.free();
    }
}
