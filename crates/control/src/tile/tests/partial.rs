use buffa::{Message, MessageView};
use silver_common::{
    TCacheId, TCacheReader, TCacheTable, TReadMode,
    cell_store::{AssemblyRequest, CellStoreEvent, ColumnAvailability, CommitmentContext},
    ssz_view::{
        BYTES_PER_CELL, BYTES_PER_KZG_PROOF,
        partial_column::{
            PartialDataColumnSidecarGloasView, gloas_group_id, parts_metadata_len,
            write_parts_metadata,
        },
    },
};

use super::*;

#[path = "../../../../gossip/src/generated/protobuf.gossipsub.rs"]
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
mod protobuf;

#[test]
fn mode_off_allocates_assemblies_without_enabling_partial_exchange() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let now = Instant::now();
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        max_blobs_per_block_electra: 2,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::ZERO).unwrap();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let mut reader = TCacheReader::single(columns.cache_ref(), "", TReadMode::Strict).unwrap();
    capture.controller.spec = spec;
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::Off)
        .unwrap();
    assert!(capture.controller.partial_exchange.is_none());
    capture.crank();
    let request = AssemblyRequest {
        id: 1,
        context: CommitmentContext {
            block_root: [7; 32],
            slot: 0,
            format: ForkName::Gloas,
            blob_count: 2,
        },
        domain: GossipDomain::new([0; 4], ForkName::Gloas),
        columns: 1,
    };
    capture.observer.consume(|_: CellStoreEvent, _| {});
    capture.observer.produce(CellStoreEvent::Allocate(request));
    capture.crank();
    let mut allocated = false;
    capture.observer.consume(|event: CellStoreEvent, _| {
        if let CellStoreEvent::Allocated { request: actual, set } = event {
            assert_eq!(actual.id, request.id);
            let set = set.unwrap();
            assert_eq!(set.reservations.acquire(&mut reader).unwrap().entries().len(), 1);
            allocated = true;
        }
    });
    assert!(allocated);

    capture.controller.gossip_handler.handle_peer_control(PeerControl::P2pGossipSubscribe {
        p2p: PeerId::default(),
        p2p_connection: 1,
        topic,
        digest: [0; 4],
    });
    capture.crank();
    let mut subscriptions = 0;
    for (_, bytes) in capture.sent() {
        let (len, offset) = silver_common::decode_varint(&bytes, 0).unwrap();
        assert_eq!(bytes[offset..].len(), len as usize);
        let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
        for subscription in &rpc.subscriptions {
            subscriptions += 1;
            assert!(!subscription.requests_partial.unwrap_or(false));
            assert!(!subscription.supports_sending_partial.unwrap_or(false));
        }
    }
    assert!(subscriptions > 0);
}

#[test]
fn metadata_crosses_ingress_control_and_segmented_send_spine_queues() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let now = Instant::now();
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        max_blobs_per_block_electra: 2,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
    let mut columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    // The network side: strict on the controller's outgoing gossip, retained on
    // cells.
    let mut network_reader = TCacheReader::new(TCacheTable::from_iter([
        columns.cache_ref(),
        capture.controller.gossip_handler.mcache_publish.cache_ref(),
    ]));
    network_reader.open(TCacheId::ControlSlot, "", TReadMode::Strict).unwrap();
    network_reader.open(TCacheId::ControlGossip, "", TReadMode::Strict).unwrap();
    let mut bytes = vec![0; 56];
    bytes[8..12].copy_from_slice(&56u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&((56 + 2 * BYTES_PER_CELL) as u32).to_le_bytes());
    bytes[24..56].fill(7);
    bytes.extend_from_slice(&[0x11; BYTES_PER_CELL]);
    bytes.extend_from_slice(&[0x22; BYTES_PER_CELL]);
    bytes.extend_from_slice(&[0x33; BYTES_PER_KZG_PROOF]);
    bytes.extend_from_slice(&[0x44; BYTES_PER_KZG_PROOF]);
    let full = write_bytes(&mut columns, &bytes);
    capture.controller.spec = spec;
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::SendOnly)
        .unwrap();
    let domain = GossipDomain::new([0; 4], ForkName::Gloas);
    capture.controller.gossip_handler.set_domains(domain, None);
    capture.crank();
    capture.observer.produce(CellStoreEvent::Available(ColumnAvailability {
        block_root: [7; 32],
        column: 0,
        slot: 0,
        blob_count: 2,
        domain,
        available: 3,
        full: Some((full, 56, 56 + 2 * BYTES_PER_CELL)),
        assembly: None,
        header: None,
        expires: now + Duration::from_secs(12),
    }));
    let mut metadata = vec![0; parts_metadata_len(2)];
    write_parts_metadata(1, 2, 2, &mut metadata);
    let rpc = protobuf::RPC {
        subscriptions: vec![protobuf::rpc::SubOpts {
            subscribe: Some(true),
            topic_id: Some(topic.to_wire("00000000")),
            requests_partial: Some(true),
            supports_sending_partial: Some(false),
            ..Default::default()
        }],
        control: buffa::MessageField::some(protobuf::ControlMessage {
            extensions: buffa::MessageField::some(protobuf::ControlExtensions {
                partial_messages: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }),
        partial: buffa::MessageField::some(protobuf::PartialMessagesExtension {
            topic_id: Some(topic.to_wire("00000000").into_bytes()),
            group_id: Some(gloas_group_id(&[7; 32], 0).to_vec()),
            parts_metadata: Some(metadata),
            ..Default::default()
        }),
        ..Default::default()
    };
    let stream = P2pStreamId::new(1, 3, StreamProtocol::GossipSubV13, true);
    let mut incoming = stream.as_ref().to_vec();
    incoming.extend_from_slice(&rpc.encode_to_vec());
    let read = write_bytes(&mut capture.incoming, &incoming);
    capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache: read });
    capture.crank();
    let mut sent = None;
    capture.observer.consume(|event: P2pSend, _| {
        if let P2pSend::SegmentedGossip { peer_id, frame, partial_cells, .. } = event {
            assert_eq!(peer_id, 1);
            assert_eq!(partial_cells, Some(1));
            assert!(sent.replace(frame).is_none());
        }
    });
    let frame = sent.expect("metadata must reach the exchange coordinator");
    let view = frame.acquire(&mut network_reader, Instant::now()).unwrap();
    let descriptor = view.descriptor_range();
    let mut wire = Vec::new();
    for segment in view.segments() {
        if let Some(range) = segment.framing_range() {
            wire.extend_from_slice(&descriptor.as_ref()[range]);
        } else {
            wire.extend_from_slice(segment.acquire(&mut network_reader).unwrap().as_ref());
        }
    }
    let (len, offset) = silver_common::decode_varint(&wire, 0).unwrap();
    assert_eq!(wire[offset..].len(), len as usize);
    let decoded = protobuf::RPCView::decode_view(&wire[offset..]).unwrap();
    let payload = decoded.partial.as_option().unwrap().partial_message.unwrap();
    assert_eq!(PartialDataColumnSidecarGloasView::check_size(payload, 2), Some(2));
    assert_eq!(PartialDataColumnSidecarGloasView::cells(payload), &[0x22; BYTES_PER_CELL]);
    assert_eq!(PartialDataColumnSidecarGloasView::proofs(payload), &[0x44; BYTES_PER_KZG_PROOF]);
    // No successful-send feedback is needed to suppress duplicate responses.
    capture.crank();
    capture
        .observer
        .consume(|event: P2pSend, _| assert!(!matches!(event, P2pSend::SegmentedGossip { .. })));
}

#[test]
fn partial_payload_only_frames_stage_directly_and_require_the_receive_gate_and_v13() {
    use silver_common::ssz_view::partial_column::fulu_group_id;

    for format in [ForkName::Fulu, ForkName::Gloas] {
        let topic = GossipTopic::DataColumnSidecar(0);
        let mut capture = GossipPublications::new(topic, &[]);
        let now = Instant::now();
        let spec = Arc::new(SpecConfig {
            fulu_fork_epoch: 0,
            gloas_fork_epoch: if format == ForkName::Gloas { 0 } else { u64::MAX },
            max_blobs_per_block_electra: 2,
            blob_schedule: Vec::new(),
            ..SpecConfig::mainnet()
        });
        let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
        let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
        let cache = columns.cache_ref();
        let _reader = TCacheReader::single(cache, "", TReadMode::Strict).unwrap();
        capture.controller.spec = spec;
        capture.controller = capture
            .controller
            .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::SendOnly)
            .unwrap();
        capture.controller.gossip_handler.set_domains(GossipDomain::new([0; 4], format), None);
        capture.observer.consume(|_: CellStoreEvent, _| {});
        capture.crank();

        let fixed = if format == ForkName::Fulu { 16 } else { 12 };
        let end = fixed + 1 + BYTES_PER_CELL + BYTES_PER_KZG_PROOF;
        let mut payload = vec![0; end];
        payload[..4].copy_from_slice(&(fixed as u32).to_le_bytes());
        payload[4..8].copy_from_slice(&((fixed + 1) as u32).to_le_bytes());
        payload[8..12].copy_from_slice(&((fixed + 1 + BYTES_PER_CELL) as u32).to_le_bytes());
        if format == ForkName::Fulu {
            payload[12..16].copy_from_slice(&(end as u32).to_le_bytes());
        }
        payload[fixed] = 0b101; // Row zero, with two total rows.
        payload[fixed + 1..].fill(0x11);
        let rpc = protobuf::RPC {
            partial: buffa::MessageField::some(protobuf::PartialMessagesExtension {
                topic_id: Some(topic.to_wire("00000000").into_bytes()),
                group_id: Some(if format == ForkName::Fulu {
                    fulu_group_id(&[7; 32]).to_vec()
                } else {
                    gloas_group_id(&[7; 32], 0).to_vec()
                }),
                partial_message: Some(payload),
                ..Default::default()
            }),
            ..Default::default()
        };
        for (mode, protocol, expected) in [
            (PartialColumnsMode::Off, StreamProtocol::GossipSubV13, 0),
            (PartialColumnsMode::SendOnly, StreamProtocol::GossipSubV13, 0),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSub, 0),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSubV13, 1),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSubV13, 0),
        ] {
            capture.controller.gossip_handler.set_partial_columns_mode(mode);
            let stream = P2pStreamId::new(1, 3, protocol, true);
            let mut incoming = stream.as_ref().to_vec();
            incoming.extend_from_slice(&rpc.encode_to_vec());
            let read = write_bytes(&mut capture.incoming, &incoming);
            capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache: read });
            capture.crank();
            let mut count = 0;
            capture.observer.consume(|event: CellStoreEvent, _| {
                if let CellStoreEvent::Validate(request) = event {
                    count += 1;
                    assert_eq!(request.pending.data.reservation().read().id(), cache.id());
                    assert_eq!(request.pending.key.row, 0);
                    assert_eq!(request.domain.format(), format);
                }
            });
            assert_eq!(count, expected);
        }
    }
}

#[test]
fn enabled_subscriptions_keep_request_flags_across_the_live_fork_cutover() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 10,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let _reader = TCacheReader::single(columns.cache_ref(), "", TReadMode::Strict).unwrap();
    capture.controller.spec = spec.clone();
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, Instant::now(), PartialColumnsMode::Enabled)
        .unwrap();
    let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(3));
    ticker.set_current_slot(8 * SLOTS_PER_EPOCH);
    capture.controller.set_gossip_clock(ticker, &[0; 32]);
    for epoch in [8, 9, 10] {
        capture
            .controller
            .gossip_schedule
            .as_mut()
            .unwrap()
            .ticker
            .set_current_slot(epoch * SLOTS_PER_EPOCH);
        capture.crank();
        let mut subscriptions = 0;
        for (_, bytes) in capture.sent() {
            let (len, offset) = silver_common::decode_varint(&bytes, 0).unwrap();
            assert_eq!(bytes[offset..].len(), len as usize);
            let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
            for subscription in &rpc.subscriptions {
                if subscription.subscribe != Some(true) {
                    continue;
                }
                if subscription
                    .topic_id
                    .as_deref()
                    .is_some_and(|topic| topic.contains("/data_column_sidecar_0/"))
                {
                    subscriptions += 1;
                    assert_eq!(subscription.requests_partial, Some(true));
                    assert_eq!(subscription.supports_sending_partial, Some(true));
                } else {
                    assert_eq!(subscription.requests_partial, None);
                    assert_eq!(subscription.supports_sending_partial, None);
                }
            }
        }
        if epoch < 10 {
            assert!(subscriptions != 0);
        }
        assert_eq!(
            capture.controller.gossip_handler.current_domain().unwrap().format(),
            if epoch < 10 { ForkName::Fulu } else { ForkName::Gloas }
        );
    }
    capture.controller.gossip_handler.handle_peer_control(PeerControl::P2pGossipSubscribe {
        p2p: PeerId::default(),
        p2p_connection: 1,
        topic: GossipTopic::BeaconBlock,
        digest: [0; 4],
    });
    while let Some(event) = capture.controller.gossip_handler.pop_event() {
        if let GossipHandlerEvent::SendGossip(message) = event {
            let read = capture.outbound.acquire(message.tcache);
            let bytes = read.buffer().unwrap().0;
            let (len, offset) = silver_common::decode_varint(bytes, 0).unwrap();
            assert_eq!(bytes[offset..].len(), len as usize);
            let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
            let subscription = rpc.subscriptions.iter().next().unwrap();
            assert_eq!(subscription.requests_partial, None);
            assert_eq!(subscription.supports_sending_partial, None);
        }
    }
}

#[test]
fn pq_aggregate_crosses_the_spine_as_full_gossip_and_negotiated_pieces() {
    use silver_common::ssz_view::{
        AGGREGATE_AND_PROOF_PQ_FIXED, ATTESTATION_PQ_FIXED, SIGNED_PQ_FIXED,
        SignedAggregateAndProofPqView,
    };
    use silver_gossip::{
        AGGREGATE_PIECE_BYTES, AGGREGATE_TOPIC, AggregateHeader, AggregatePartsSource,
    };

    const SLOT: u64 = 42;
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::mainnet()
    });
    let domain =
        GossipDomain::new(spec.fork_digest_at(SLOT / SLOTS_PER_EPOCH, &[0; 32]), ForkName::Pq);
    let topic = AGGREGATE_TOPIC.to_wire(&format!("{:08x}", u32::from_be_bytes(domain.digest())));
    let node = || {
        let mut node = GossipPublications::attach_on(AGGREGATE_TOPIC, &[], Some(domain));
        node.controller.spec = spec.clone();
        let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(3));
        ticker.set_current_slot(SLOT);
        node.controller.set_gossip_clock(ticker, &[0; 32]);
        node.controller.gossip_handler.set_partial_aggregates_mode(PartialColumnsMode::Enabled);
        #[cfg(feature = "seacast")]
        {
            node.controller.gossip_handler.set_seacast_aggregates(false);
            node.controller.gossip_handler.set_seacast_payloads(false);
        }
        node.controller.reader.open(TCacheId::PqInput, "", TReadMode::Sliding).unwrap();
        node.controller.reader.open(TCacheId::ControlProcessing, "", TReadMode::Sliding).unwrap();
        node.observer.consume(|_: NewGossipMsg, _| {});
        node.crank();
        node
    };
    let inject = |node: &mut GossipPublications, peer, wire: &[u8]| {
        let (_, offset) = silver_common::decode_varint(wire, 0).unwrap();
        let stream = P2pStreamId::new(peer, 3, StreamProtocol::GossipSubV13, true);
        let mut bytes = stream.as_ref().to_vec();
        bytes.extend_from_slice(&wire[offset..]);
        let tcache = write_bytes(&mut node.incoming, &bytes);
        node.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
        node.crank();
    };
    let connect = |node: &mut GossipPublications, peer: usize, partial: bool| {
        node.observer.produce(PeerEvent::P2pNewConnection {
            p2p_peer_id: peer,
            peer_id_full: Keypair::from_secret(&[peer as u8; 32]).unwrap().peer_id(),
            ip: IpBytes::V4([10, 0, 0, peer as u8]),
            port: 4000 + peer as u16,
            local_dial: false,
        });
        let rpc = protobuf::RPC {
            subscriptions: vec![protobuf::rpc::SubOpts {
                subscribe: Some(true),
                topic_id: Some(topic.clone()),
                requests_partial: partial.then_some(true),
                ..Default::default()
            }],
            control: buffa::MessageField::some(protobuf::ControlMessage {
                extensions: buffa::MessageField::some(protobuf::ControlExtensions {
                    partial_messages: partial.then_some(true),
                    ..Default::default()
                }),
                graft: vec![protobuf::ControlGraft {
                    topic_id: Some(topic.clone()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec();
        let mut wire = Vec::new();
        buffa::encoding::encode_varint(rpc.len() as u64, &mut wire);
        wire.extend_from_slice(&rpc);
        inject(node, peer, &wire);
        node.sent();
    };

    let mut source = node();
    let mut receiver = node();
    let mut legacy = node();
    let mut fallback = node();
    let mut covered = node();
    let mut superseded = node();
    connect(&mut source, 1, true);
    connect(&mut source, 2, false);
    connect(&mut receiver, 1, true);
    connect(&mut fallback, 1, true);
    connect(&mut covered, 1, true);
    connect(&mut superseded, 1, true);

    let proof_start = SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED + ATTESTATION_PQ_FIXED + 1;
    let mut full = vec![0; proof_start + AGGREGATE_PIECE_BYTES + 17];
    full[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    full[4..SIGNED_PQ_FIXED].fill(0x53);
    full[SIGNED_PQ_FIXED + 8..SIGNED_PQ_FIXED + 12]
        .copy_from_slice(&(AGGREGATE_AND_PROOF_PQ_FIXED as u32).to_le_bytes());
    full[SIGNED_PQ_FIXED + 12..SIGNED_PQ_FIXED + 16]
        .copy_from_slice(&((proof_start - SIGNED_PQ_FIXED) as u32).to_le_bytes());
    let attestation = SIGNED_PQ_FIXED + AGGREGATE_AND_PROOF_PQ_FIXED;
    full[attestation..attestation + 4]
        .copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
    full[attestation + 4..attestation + 12].copy_from_slice(&SLOT.to_le_bytes());
    full[attestation + 132] = 1;
    full[proof_start - 1] = 0b101;
    full[proof_start..].fill(0x68);
    let expected = AggregatePartsSource::new(&full).unwrap();

    let ssz = write_bytes(&mut source.boundary, &full);
    source.observer.produce(BeaconApiRequest::LocalGossip {
        request_id: 21,
        topic: AGGREGATE_TOPIC,
        ssz,
        validation: BroadcastValidation::Gossip,
    });
    source.crank();
    let mut validated = None;
    source.observer.consume(|msg: NewGossipMsg, _| assert!(validated.replace(msg).is_none()));
    let msg = validated.expect("legacy submission reaches the state tile");
    source.observer.produce(PeerEvent::SendGossip {
        originator_stream_id: msg.stream_id,
        topic: msg.topic,
        domain: msg.domain,
        ssz_cache: msg.ssz_cache,
        msg_hash: msg.msg_hash,
        recv_ts: msg.recv_ts,
        ssz: msg.ssz,
        protobuf: msg.protobuf.unwrap(),
    });
    source.crank();

    let partial = |wire: &[u8]| {
        let (_, n) = silver_common::decode_varint(wire, 0).unwrap();
        protobuf::RPCView::decode_view(&wire[n..]).unwrap().partial.as_option().is_some()
    };
    let mut saw_offer = false;
    let mut saw_full = false;
    let mut full_frame = None;
    for (peer, frame) in source.sent() {
        if partial(&frame) {
            assert_eq!(peer, 1);
            saw_offer = true;
            inject(&mut receiver, 1, &frame);
            inject(&mut fallback, 1, &frame);
            inject(&mut covered, 1, &frame);
            inject(&mut superseded, 1, &frame);
        } else {
            let (_, offset) = silver_common::decode_varint(&frame, 0).unwrap();
            if protobuf::RPCView::decode_view(&frame[offset..])
                .unwrap()
                .publish
                .iter()
                .next()
                .is_some()
            {
                assert_eq!(peer, 2);
                saw_full = true;
                inject(&mut legacy, 1, &frame);
                full_frame = Some(frame);
            }
        }
    }
    assert!(saw_offer && saw_full);

    let header = AggregateHeader::read(expected.header(), expected.group).unwrap();
    let check_header = |node: &mut GossipPublications| {
        node.crank();
        let mut check = None;
        node.observer.consume(|message: NewGossipMsg, _| {
            assert!(check.replace(message).is_none());
        });
        let check = check.expect("the offer carries the signed header");
        assert_eq!(check.topic, GossipTopic::BeaconAggregateAndProofSegment);
        assert_eq!(node.controller.reader.acquire(check.ssz).buffer().unwrap().0, header.signed);
        assert!(!node.sent().iter().any(|(_, frame)| partial(frame)));
        check.msg_hash
    };
    let verdict = |node: &mut GossipPublications, hash, standing| {
        node.observer.produce(BeaconStateEvent::LocalGossipVerdict {
            hash,
            result: Ok(()),
            standing,
            block_root: None,
        });
        node.crank();
    };
    let later = |node: &mut GossipPublications| {
        let mut frames = Vec::new();
        node.controller.partial_aggregates.spin(
            SLOT,
            Instant::now() + Duration::from_secs(1),
            &node.controller.peer_manager,
            &mut node.controller.gossip_handler,
            &mut |message| frames.push(message),
        );
        frames
    };

    let check = check_header(&mut covered);
    assert!(later(&mut covered).is_empty(), "a pending header cannot trigger the full fallback");
    verdict(&mut covered, check, VerdictStanding::Seen);
    assert!(!covered.sent().iter().any(|(_, frame)| partial(frame)));
    assert!(later(&mut covered).is_empty(), "a covered offer cannot trigger any proof requests");

    let check = check_header(&mut superseded);
    verdict(&mut superseded, check, VerdictStanding::Final);
    assert!(superseded.sent().iter().any(|(_, frame)| partial(frame)));
    let mut superset = full.clone();
    superset[proof_start - 1] = 0b111;
    let message = silver_common::msg_id_valid_snappy(&topic, &superset);
    superseded.controller.partial_aggregates.seed(
        AggregatePartsSource::new(&superset).unwrap(),
        domain,
        message,
        1,
        SLOT,
    );
    let cancelled = later(&mut superseded);
    let [cancel] = cancelled.as_slice() else { panic!("expected one cancellation") };
    let frame = superseded.outbound.acquire(cancel.tcache);
    let bytes = frame.buffer().unwrap().0;
    let (_, offset) = silver_common::decode_varint(bytes, 0).unwrap();
    let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
    let metadata = rpc.partial.as_option().unwrap().parts_metadata.unwrap();
    assert_eq!(&metadata[8..16], &[0; 8]);
    assert!(later(&mut superseded).is_empty());

    let check = check_header(&mut fallback);
    verdict(&mut fallback, check, VerdictStanding::Final);
    let check = check_header(&mut receiver);
    verdict(&mut receiver, check, VerdictStanding::Final);

    let mut legacy_delivery = None;
    legacy.observer.consume(|msg: NewGossipMsg, _| assert!(legacy_delivery.replace(msg).is_none()));
    let legacy_delivery = legacy_delivery.unwrap();
    let wants = later(&mut fallback);
    let want = wants.into_iter().find(|message| message.traffic == GossipTraffic::IWANT).unwrap();
    let wire = fallback.outbound.acquire(want.tcache).buffer().unwrap().0.to_vec();
    inject(&mut source, 1, &wire);
    let (_, whole) = source
        .sent()
        .into_iter()
        .find(|(peer, wire)| {
            let (_, offset) = silver_common::decode_varint(wire, 0).unwrap();
            *peer == 1 &&
                protobuf::RPCView::decode_view(&wire[offset..])
                    .unwrap()
                    .publish
                    .iter()
                    .next()
                    .is_some()
        })
        .expect("the full message is still in mcache");
    inject(&mut fallback, 1, &whole);
    let mut fallback_delivery = None;
    fallback
        .observer
        .consume(|message: NewGossipMsg, _| assert!(fallback_delivery.replace(message).is_none()));
    assert_eq!(fallback_delivery.unwrap().msg_hash, msg.msg_hash);

    let mut rebuilt = None;
    for _ in 0..12 {
        for (_, frame) in receiver.sent() {
            if partial(&frame) {
                inject(&mut source, 1, &frame);
            }
        }
        for (_, frame) in source.sent() {
            if partial(&frame) {
                inject(&mut receiver, 1, &frame);
            }
        }
        receiver.observer.consume(|message: NewGossipMsg, _| {
            assert_eq!(message.topic, AGGREGATE_TOPIC);
            assert!(rebuilt.replace(message).is_none());
        });
        source.crank();
        receiver.crank();
        if rebuilt.is_some() {
            break;
        }
    }
    let rebuilt = rebuilt.expect("partial pieces reassemble into ordinary gossip");
    assert_eq!(rebuilt.msg_hash, legacy_delivery.msg_hash);
    assert_eq!(rebuilt.msg_hash, msg.msg_hash);
    assert_eq!(expected.group.root, SignedAggregateAndProofPqView::message_root(&full));
    let read = receiver.controller.reader.acquire(rebuilt.ssz);
    assert_eq!(read.buffer().unwrap().0, full);
    drop(read);
    inject(&mut receiver, 2, &full_frame.unwrap());
    receiver.observer.consume(|_: NewGossipMsg, _| panic!("full delivery must deduplicate"));
}
