use std::{
    collections::VecDeque,
    io::Write,
    str,
    time::{Duration, Instant},
};

use buffa::MessageView;
use flux::spine::SpineAdapter;
use silver_common::{
    BroadcastValidation, Error, ForkName, GOSSIP_TOPIC_COUNTER_SLOTS, GossipCategory, GossipDomain,
    GossipMsgIn, GossipMsgOut, GossipPayloadCopies, GossipTopic, GossipTraffic, GossipTrafficBytes,
    LOCAL_GOSSIP_STREAM_ID, MessageId, Nanos, NewGossipMsg, P2pStreamId, PeerControl, PeerEvent,
    RpcOffence, RpcSeverity, SelfBuiltGossip, SilverSpine, StreamProtocol, TCacheError, TCacheId,
    TCacheProducer, TCacheRead, TCacheReader, TCacheTable, TProducer, TReadMode, TileId,
    cell_store::PartialColumnsMode, msg_id_valid_snappy,
};

use crate::{
    ColumnIngress, GossipHandlerEvent, PartialInbound, PartialMetadataReceived,
    control::{
        self, copy_ihaves_to_protobuf_output, handle_grafts, handle_idontwants, handle_ihaves,
        handle_iwants, handle_prunes, handle_subscriptions, idontwant_entries_len,
        ihave_entries_len, iwant_entries_len,
    },
    dedup::DedupCache,
    field_budget::rpc_within_field_budget,
    generated::RPCView,
    mcache::MessageCache,
    message::{copy_compressed_to_protobuf_output, handle_incoming, is_pq_input},
    partial::aggregate::{
        AGGREGATE_TOPIC, AggregateGroup, AggregateParts, MAX_PARTIAL_BYTES,
        PartialAggregateReceived,
    },
    publish_budget::{Admission, PublishBudget},
};

#[cfg(feature = "seacast")]
mod seacast;
#[cfg(feature = "seacast")]
pub use seacast::SeacastTuning;

/// Reads all incoming gossip protobuf messages (sequential consumer):
/// - handles control messages and emits spine messages
/// - deduplicates individual gossip messages
///   - decompresses individual messages and writes SSZ to downstream TCache
///   - copies individual message snappy to message cache TCache wrapped in
///     protobuf ready for sending
///   - produces `NewGossipMsg` on spine for downstream consumers
///  - periodically generates new IHAVE messages
///    - produces `NewIHaveMsg`s on spine
pub struct GossipHandler {
    incoming_gossip_publish: TProducer,
    pq_input_publish: TProducer,
    domains: ActiveDomains,
    dedup_cache: DedupCache,

    // publisher of gossip message protobufs.
    pub mcache_publish: TProducer,
    mcache: MessageCache,

    // scratch buffer for iwant meessage ids.
    iwant_buffer: Vec<MessageId>,

    // snappy block-compression for locally published messages.
    snap_encoder: snap::raw::Encoder,
    snap_scratch: Vec<u8>,

    extensions: ExtensionTracker,
    publish_budget: PublishBudget,
    partial_columns: PartialColumnsMode,
    partial_aggregates: PartialColumnsMode,

    /// Our `(topic, digest)` subscriptions, and the SUBSCRIBE frame announcing
    /// them, encoded once per change rather than per connection.
    subscriptions: Vec<(GossipTopic, [u8; 4])>,
    subscriptions_frame: Vec<u8>,

    events: VecDeque<GossipHandlerEvent>,

    #[cfg(feature = "seacast")]
    seacast: seacast::Seacast,

    // Last: the mcache's acquired reads point into it.
    reader: TCacheReader,
}

impl GossipHandler {
    pub fn new(
        tcaches: TCacheTable,
        ssz_gossip_publish: TProducer,
        pq_input_publish: TProducer,
        protobuf_gossip_publish: TProducer,
        domain: Option<GossipDomain>,
        slot_duration: Duration,
    ) -> Result<Self, Error> {
        let mcache = MessageCache::new();

        Ok(Self {
            incoming_gossip_publish: ssz_gossip_publish,
            pq_input_publish,
            domains: ActiveDomains::new(domain),
            dedup_cache: DedupCache::default(),
            mcache_publish: protobuf_gossip_publish,
            mcache,
            extensions: ExtensionTracker::default(),
            publish_budget: PublishBudget::new(slot_duration),
            partial_columns: PartialColumnsMode::Off,
            partial_aggregates: PartialColumnsMode::Off,
            subscriptions: Vec::new(),
            subscriptions_frame: Vec::new(),
            iwant_buffer: Vec::with_capacity(256),
            snap_encoder: snap::raw::Encoder::new(),
            snap_scratch: Vec::new(),
            events: VecDeque::with_capacity(64),
            #[cfg(feature = "seacast")]
            seacast: seacast::Seacast::default(),
            reader: TCacheReader::new(tcaches),
        })
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open(TCacheId::NetworkIngress, "gossip_network_ingress", TReadMode::Sliding)?;
        self.reader.open_forwarder(
            TileId::Control,
            TCacheId::ControlGossip,
            TReadMode::SlidingManualFree,
        )?;
        self.reader.declare(TCacheId::ControlGossip, &[TileId::Columns]);
        Ok(())
    }

    fn generate_ihave_messages(&mut self, now: Instant, emit: &mut impl FnMut(GossipHandlerEvent)) {
        if self.mcache.generate_ihaves(now) {
            let mut seen = [[false; GOSSIP_TOPIC_COUNTER_SLOTS]; 2];
            for &(topic, domain) in self.mcache.topics() {
                // A drained domain's leftover entries advertise nothing.
                let Some((lane, hex)) = self.domains.index_hex(domain) else {
                    continue;
                };
                if seen[lane][topic.counter_slot()] {
                    continue;
                }
                seen[lane][topic.counter_slot()] = true;

                let msgs_iter = self.mcache.get_ihaves(topic, domain);
                let (msg_count, _) = msgs_iter.size_hint(); // exact size iterator
                if msg_count > 0 {
                    if let Ok(tcache) = copy_ihaves_to_protobuf_output(
                        &mut self.mcache_publish,
                        &topic.to_wire(hex),
                        msgs_iter,
                    ) {
                        emit(GossipHandlerEvent::PeerEvent(PeerEvent::OutboundIHave {
                            digest: domain.digest(),
                            topic,
                            msg_count,
                            protobuf: tcache,
                        }));
                    }
                }
            }
        }
    }

    /// Publish an already-validated message that did not arrive over gossip
    /// on `topic`: compress, wrap as protobuf into the outgoing tcache,
    /// register with dedup + mcache (so gossip copies dedupe and IWANTs can
    /// be served). Returns `None` when a gossip copy was already seen, or
    /// pre-Status (no fork digest yet).
    pub fn publish(&mut self, topic: GossipTopic, ssz: &[u8]) -> Option<SelfBuiltGossip> {
        self.publish_in_domain(topic, self.domains.current_domain()?, ssz)
    }

    pub fn publish_in_domain(
        &mut self,
        topic: GossipTopic,
        domain: GossipDomain,
        ssz: &[u8],
    ) -> Option<SelfBuiltGossip> {
        if !topic.supports_format(domain.format()) {
            return None;
        }
        #[cfg(feature = "seacast")]
        if domain.format() == ForkName::Pq &&
            topic == GossipTopic::BeaconAggregateAndProof &&
            self.woof_aggregates_enabled()
        {
            return None;
        }
        let mut encoded = [0; 8];
        let digest = if let Some((_, digest)) = self.domains.index_hex(domain) {
            digest
        } else {
            hex::encode_to_slice(domain.digest(), &mut encoded).expect("fork digest hex size");
            str::from_utf8(&encoded).expect("hex is ASCII")
        };
        let wire = topic.to_wire(digest);
        if ssz.len() > topic.max_uncompressed_size(domain.format()) {
            silver_log::error!(?topic, len = ssz.len(), "outgoing gossip payload too large");
            return None;
        }
        let n = match self.compress(ssz) {
            Ok(n) => n,
            Err(e) => {
                silver_log::error!(?e, ?topic, "publish snappy compress failed");
                return None;
            }
        };
        let msg_id = msg_id_valid_snappy(&wire, ssz);
        let fast_hash = self.dedup_cache.contains_fast(&wire, &self.snap_scratch[..n]).ok()?;
        if !self.dedup_cache.insert(fast_hash, msg_id) {
            return None;
        }
        let read = copy_compressed_to_protobuf_output(
            &mut self.mcache_publish,
            &self.snap_scratch[..n],
            &wire,
        )
        .inspect_err(|e| silver_log::error!(?e, ?topic, "publish protobuf write failed"))
        .ok()?;
        self.mcache.insert(msg_id, topic, domain, read, &mut self.reader);
        Some(SelfBuiltGossip { msg_id, domain, protobuf: read })
    }

    /// Inject a locally-originated, not-yet-validated SSZ message at the same
    /// boundary as decoded inbound gossip. The queued TCache references are
    /// retained by `NewGossipMsg` until Beacon State accepts or rejects it;
    /// mcache insertion remains on the accepted `PeerEvent::SendGossip` path.
    ///
    /// Local submissions deliberately bypass inbound deduplication so every
    /// API request receives a Beacon State validation outcome. `Ok(None)`
    /// means the fork digest is not available yet.
    pub fn inject_local(
        &mut self,
        topic: GossipTopic,
        ssz: &[u8],
        ssz_read: Option<TCacheRead>,
        validation: BroadcastValidation,
        recv_ts: Nanos,
    ) -> Result<Option<MessageId>, Error> {
        let Some((domain, wire)) = self.domains.current_wire(topic) else {
            return Ok(None);
        };
        if ssz.len() > topic.max_uncompressed_size(domain.format()) {
            return Err(Error::GossipPayloadTooLarge);
        }

        let compressed_len = self.compress(ssz)?;
        let compressed = &self.snap_scratch[..compressed_len];
        let msg_id = msg_id_valid_snappy(&wire, ssz);
        let fast_hash = self.dedup_cache.contains_fast(&wire, compressed).ok();

        let pq_input = is_pq_input(topic, domain.format());
        // The aggregator pins only `PqInput`, so a PQ vote or aggregate is
        // copied there whatever ring the caller wrote it to.
        let (ssz_read, ssz_reservation) = match ssz_read.filter(|_| !pq_input) {
            Some(read) => (read, None),
            None => {
                let publish = if pq_input {
                    &mut self.pq_input_publish
                } else {
                    &mut self.incoming_gossip_publish
                };
                let mut reservation =
                    publish.reserve(ssz.len(), false).ok_or(Error::BufferTooSmall)?;
                reservation.write_all(ssz)?;
                (reservation.descriptor(), Some(reservation))
            }
        };

        // From here onward a network duplicate must not race this local
        // candidate into Beacon State first. Roll the entry back if either
        // TCache message cannot be completed.
        let inserted =
            fast_hash.is_some_and(|fast_hash| self.dedup_cache.insert(fast_hash, msg_id));
        let protobuf =
            match copy_compressed_to_protobuf_output(&mut self.mcache_publish, compressed, &wire) {
                Ok(protobuf) => protobuf,
                Err(error) => {
                    if inserted {
                        self.dedup_cache.remove(fast_hash.unwrap(), &msg_id);
                    }
                    return Err(error);
                }
            };
        if let Err(error) = ssz_reservation.map_or(Ok(()), |mut reservation| reservation.flush()) {
            if inserted {
                self.dedup_cache.remove(fast_hash.unwrap(), &msg_id);
            }
            return Err(error.into());
        }

        let protobuf = Some(protobuf);
        // Sent as chunks alone, an envelope or an aggregate is not sent whole.
        #[cfg(feature = "seacast")]
        let protobuf = protobuf.filter(|_| !self.seacast_publish(topic, ssz));
        self.events.push_back(GossipHandlerEvent::NewGossip(NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain,
            ssz_cache: silver_common::SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::None,
            msg_hash: msg_id,
            recv_ts,
            ssz: ssz_read,
            protobuf,
            validation,
        }));
        Ok(Some(msg_id))
    }

    fn compress(&mut self, ssz: &[u8]) -> Result<usize, snap::Error> {
        let bound = snap::raw::max_compress_len(ssz.len());
        if self.snap_scratch.len() < bound {
            self.snap_scratch.resize(bound, 0);
        }
        self.snap_encoder.compress(ssz, &mut self.snap_scratch)
    }

    /// Replace the routable domains: `current` plus at most one
    /// neighbour (next during advance subscription, previous while it
    /// drains).
    pub fn set_domains(&mut self, current: GossipDomain, other: Option<GossipDomain>) {
        self.domains.set(current, other);
    }

    pub fn loop_start(&mut self) {
        self.incoming_gossip_publish.loop_start();
        self.pq_input_publish.loop_start();
        self.mcache_publish.loop_start();
    }

    pub fn handle_peer_control(&mut self, peer_control: PeerControl) {
        let mut events = std::mem::take(&mut self.events);
        self.handle_peer_control_inner(peer_control, &mut |e| events.push_back(e));
        self.events = events;
    }

    pub fn current_domain(&self) -> Option<GossipDomain> {
        self.domains.current_domain()
    }

    pub fn mcache_insert(
        &mut self,
        id: MessageId,
        topic: GossipTopic,
        domain: GossipDomain,
        protobuf: TCacheRead,
    ) {
        self.mcache.insert(id, topic, domain, protobuf, &mut self.reader);
    }

    pub fn pop_event(&mut self) -> Option<GossipHandlerEvent> {
        self.events.pop_front()
    }

    pub fn set_partial_columns_mode(&mut self, mode: PartialColumnsMode) {
        if self.partial_columns != mode {
            self.partial_columns = mode;
        }
    }

    pub fn partial_aggregates_mode(&self) -> PartialColumnsMode {
        self.partial_aggregates
    }

    pub fn request_full_aggregate(
        &mut self,
        peer_id: usize,
        message: MessageId,
    ) -> Option<GossipMsgOut> {
        if self.dedup_cache.has(&message) {
            return None;
        }
        let tcache = control::copy_iwants_to_protobuf_output(
            &mut self.mcache_publish,
            std::iter::once(&message),
        )
        .ok()?;
        Some(GossipMsgOut { peer_id, tcache, traffic: GossipTraffic::IWANT })
    }

    pub fn check_partial_aggregate_header(
        &mut self,
        domain: GossipDomain,
        header: &[u8],
    ) -> Option<MessageId> {
        let ssz = self
            .incoming_gossip_publish
            .write_with(header.len(), |out| out.copy_from_slice(header))?;
        let msg_hash = msg_id_valid_snappy(
            &format!("partial aggregate header {}", hex::encode(domain.digest())),
            header,
        );
        self.events.push_back(GossipHandlerEvent::NewGossip(NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic: GossipTopic::BeaconAggregateAndProofSegment,
            domain,
            ssz_cache: silver_common::SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::None,
            validation: BroadcastValidation::Gossip,
            msg_hash,
            recv_ts: Nanos::now(),
            ssz,
            protobuf: None,
        }));
        Some(msg_hash)
    }

    pub fn receive_reassembled_aggregate(
        &mut self,
        domain: GossipDomain,
        stream_id: P2pStreamId,
        received: Nanos,
        full: &[u8],
    ) -> Result<(), Error> {
        let topic = AGGREGATE_TOPIC.to_wire(&hex::encode(domain.digest()));
        if self.domains.parse(&topic).is_err() ||
            self.dedup_cache.has(&msg_id_valid_snappy(&topic, full))
        {
            return Ok(());
        }
        let len = self.compress(full)?;
        handle_incoming(
            &topic,
            Ok((AGGREGATE_TOPIC, domain)),
            &self.snap_scratch[..len],
            &stream_id,
            received,
            &mut self.dedup_cache,
            &mut self.incoming_gossip_publish,
            None,
            &mut self.pq_input_publish,
            &mut self.mcache_publish,
            &mut |event| self.events.push_back(event),
        )
    }

    pub fn set_partial_aggregates_mode(&mut self, mode: PartialColumnsMode) {
        self.partial_aggregates = mode;
    }

    fn partial_mode(&self, topic: GossipTopic, wire: &str) -> PartialColumnsMode {
        match topic {
            GossipTopic::DataColumnSidecar(_) => self.partial_columns,
            GossipTopic::BeaconAggregateAndProof
                if self
                    .domains
                    .parse(wire)
                    .is_ok_and(|(_, domain)| domain.format() == ForkName::Pq) =>
            {
                self.partial_aggregates
            }
            _ => PartialColumnsMode::Off,
        }
    }

    pub fn set_subscriptions(
        &mut self,
        subscriptions: impl IntoIterator<Item = (GossipTopic, [u8; 4])>,
    ) {
        self.subscriptions_frame.clear();
        for (topic, digest) in subscriptions {
            let wire = topic.to_wire(&hex::encode(digest));
            let mode = self.partial_mode(topic, &wire);
            let partial = mode.supports_sending().then_some(mode);
            control::append_subscription(&mut self.subscriptions_frame, &wire, partial);
        }
    }

    fn handle_peer_control_inner(
        &mut self,
        peer_control: PeerControl,
        emit: &mut impl FnMut(GossipHandlerEvent),
    ) {
        match peer_control {
            PeerControl::P2pGossipSubscribe { p2p: _, p2p_connection, topic, digest } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let mode = self.partial_mode(topic, &wire);
                if let Ok(tcache) =
                    control::copy_subscriptions(&mut self.mcache_publish, &[&wire], mode)
                {
                    silver_log::debug!(p2p_connection, ?topic, "Emit new gossip subscribe");
                    emit(GossipHandlerEvent::SendGossip(GossipMsgOut {
                        peer_id: p2p_connection,
                        tcache,
                        traffic: GossipTraffic::CONTROL,
                    }));
                }
            }
            PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection } => {
                if self.subscriptions_frame.is_empty() {
                    return;
                }
                match control::copy_encoded(&mut self.mcache_publish, &self.subscriptions_frame) {
                    Ok(tcache) => {
                        silver_log::debug!(
                            p2p_connection,
                            subscriptions = self.subscriptions.len(),
                            "Emit gossip subscriptions"
                        );
                        emit(GossipHandlerEvent::SendGossip(GossipMsgOut {
                            peer_id: p2p_connection,
                            tcache,
                            traffic: GossipTraffic::CONTROL,
                        }));
                    }
                    Err(e) => silver_log::warn!(p2p_connection, ?e, "subscriptions frame not sent"),
                }
            }
            PeerControl::P2pGossipUnsubscribe { p2p: _, p2p_connection, topic, digest } => {
                let wire = topic.to_wire(&hex::encode(digest));
                if let Ok(tcache) =
                    control::copy_unsubscribes_to_protobuf_output(&mut self.mcache_publish, &[
                        &wire,
                    ])
                {
                    silver_log::debug!(p2p_connection, ?topic, "Emit new gossip unsubscribe");
                    emit(GossipHandlerEvent::SendGossip(GossipMsgOut {
                        peer_id: p2p_connection,
                        tcache,
                        traffic: GossipTraffic::CONTROL,
                    }));
                }
            }
            PeerControl::P2pGossipGraft { p2p: _, p2p_connection, topic, digest } => {
                let wire = topic.to_wire(&hex::encode(digest));
                if let Ok(tcache) =
                    control::copy_grafts_to_protobuf_output(&mut self.mcache_publish, &[&wire])
                {
                    silver_log::debug!(p2p_connection, ?topic, "Emit new gossip graft");
                    emit(GossipHandlerEvent::SendGossip(GossipMsgOut {
                        peer_id: p2p_connection,
                        tcache,
                        traffic: GossipTraffic::CONTROL,
                    }));
                }
            }
            PeerControl::P2pGossipPrune {
                p2p: _,
                p2p_connection,
                topic,
                digest,
                backoff_seconds,
            } => {
                let wire = topic.to_wire(&hex::encode(digest));
                if let Ok(tcache) = control::copy_prunes_to_protobuf_output(
                    &mut self.mcache_publish,
                    &[&wire],
                    backoff_seconds,
                ) {
                    silver_log::debug!(p2p_connection, ?topic, "Emit new gossip prune");
                    emit(GossipHandlerEvent::SendGossip(GossipMsgOut {
                        peer_id: p2p_connection,
                        tcache,
                        traffic: GossipTraffic::CONTROL,
                    }));
                }
            }
            _ => {} // no_ops for this tile
        }
    }

    /// `on_ihave` gets each IHAVE frame's id count and unseen ids, and keeps
    /// the ones to IWANT.
    pub fn spin(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        data_columns: Option<&mut TProducer>,
        on_ihave: &mut impl FnMut(usize, usize, &mut Vec<MessageId>),
    ) -> bool {
        self.spin_columns(adapter, data_columns, on_ihave)
    }

    pub fn spin_columns<I: ColumnIngress>(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        data_columns: Option<&mut I>,
        on_ihave: &mut impl FnMut(usize, usize, &mut Vec<MessageId>),
    ) -> bool {
        let mut events = std::mem::take(&mut self.events);
        let did_work =
            self.spin_inner(adapter, data_columns, &mut |e| events.push_back(e), on_ihave);
        self.events = events;
        did_work
    }

    fn spin_inner<I: ColumnIngress>(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        mut data_columns: Option<&mut I>,
        emit: &mut impl FnMut(GossipHandlerEvent),
        on_ihave: &mut impl FnMut(usize, usize, &mut Vec<MessageId>),
    ) -> bool {
        let mut did_work = false;
        let now = Instant::now();
        self.dedup_cache.maybe_rotate(now);
        self.mcache.maybe_rotate(now);
        self.generate_ihave_messages(now, emit);
        #[cfg(feature = "seacast")]
        self.seacast_tick(now, emit);

        adapter.consume(|msg: GossipMsgIn, producers| {
            did_work = true;

            let acquired = self.reader.acquire(msg.tcache);
            let Ok((mut buffer, recv_ts)) = acquired.buffer() else {
                return;
            };

            // Incoming gossip messages are prefixed with P2pStreamId
            let stream_id: &P2pStreamId = buffer.into();
            silver_log::trace!(?stream_id, len = buffer.len(), "gossip protobuf recv");

            buffer = &buffer[size_of::<P2pStreamId>()..];
            // A Waggle stream's frame is one `ObjectPieces`, SEACAST's.
            if stream_id.protocol().is_waggle() {
                #[cfg(feature = "seacast")]
                self.seacast_waggle(stream_id.peer(), stream_id.topic(), buffer, now, emit);
                return;
            }
            // Published payloads count toward their topic, IHAVE and IWANT
            // entries toward their own; the rest of the frame is control.
            let mut counted = 0;

            let gossip_proto = if !rpc_within_field_budget(buffer) {
                silver_log::warn!(?stream_id, len = buffer.len(), "RPC field budget exceeded");
                emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
                    p2p_peer: stream_id.peer(),
                }));
                None
            } else {
                match RPCView::decode_view(buffer) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        silver_log::warn!(?stream_id, len = buffer.len(), ?e, "RPC decode failed");
                        None
                    }
                }
            };
            if let Some(gossip_proto) = gossip_proto {
                let announced = || {
                    gossip_proto
                        .control
                        .as_option()
                        .and_then(|control| control.extensions.as_option())
                        .and_then(|extensions| extensions.partial_messages)
                        .unwrap_or(false)
                };
                if let Some(partial_messages) = self.extensions.first_rpc(stream_id, announced) {
                    emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipExtensions {
                        p2p_peer: stream_id.peer(),
                        partial_messages,
                    }));
                }
                handle_subscriptions(stream_id, gossip_proto.subscriptions, &self.domains, emit);

                if let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(message) = partial.partial_message &&
                    let Some(topic_id) = partial.topic_id &&
                    let Ok(wire) = str::from_utf8(topic_id) &&
                    let Ok((topic, _)) = self.domains.parse(wire)
                {
                    GossipTrafficBytes::Recv.add(GossipTraffic::of(topic), message.len());
                    counted += message.len();
                }

                if self.partial_aggregates.supports_sending() &&
                    stream_id.protocol() == StreamProtocol::GossipSubV13 &&
                    let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(wire) =
                        partial.topic_id.and_then(|bytes| str::from_utf8(bytes).ok()) &&
                    let Ok((AGGREGATE_TOPIC, domain)) = self.domains.parse(wire) &&
                    domain.format() == ForkName::Pq &&
                    let Some(group) = partial.group_id.and_then(AggregateGroup::read)
                {
                    let parts = partial.parts_metadata.and_then(AggregateParts::read);
                    let piece = self
                        .partial_aggregates
                        .requests()
                        .then_some(partial.partial_message)
                        .flatten()
                        .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_PARTIAL_BYTES)
                        .and_then(|bytes| {
                            self.incoming_gossip_publish.write_with(bytes.len(), |out| {
                                out.copy_from_slice(bytes);
                            })
                        });
                    if parts.is_some() || piece.is_some() {
                        emit(GossipHandlerEvent::PartialAggregate(PartialAggregateReceived {
                            stream_id: *stream_id,
                            received: recv_ts,
                            domain,
                            group,
                            parts,
                            piece,
                        }));
                    }
                }

                if self.partial_columns.supports_sending() &&
                    let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(metadata) =
                        PartialMetadataReceived::decode(partial, *stream_id, &self.domains)
                {
                    emit(GossipHandlerEvent::PartialMetadata(metadata));
                }

                if self.partial_columns.requests() &&
                    stream_id.protocol() == StreamProtocol::GossipSubV13 &&
                    let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(message) =
                        PartialInbound::decode(partial, *stream_id, recv_ts, &self.domains) &&
                    let Some(ingress) = data_columns.as_deref_mut()
                {
                    ingress.receive_partial(message, producers);
                }

                if let Some(control) = gossip_proto.control.as_option() {
                    let ihave = ihave_entries_len(&control.ihave);
                    let iwant = iwant_entries_len(&control.iwant);
                    let idontwant = idontwant_entries_len(&control.idontwant);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IHAVE, ihave);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IWANT, iwant);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IDONTWANT, idontwant);
                    counted += ihave + iwant + idontwant;
                    handle_grafts(stream_id, &control.graft, &self.domains, emit);
                    handle_prunes(stream_id, &control.prune, &self.domains, emit);
                    handle_iwants(stream_id, &control.iwant, &mut self.mcache, emit);
                    handle_idontwants(stream_id, &control.idontwant, emit);
                    handle_ihaves(
                        stream_id,
                        &control.ihave,
                        &self.domains,
                        &self.mcache,
                        &self.dedup_cache,
                        &mut self.mcache_publish,
                        emit,
                        on_ihave,
                        &mut self.iwant_buffer,
                    );
                }

                let publish = &gossip_proto.publish;
                let admission = match publish.is_empty() {
                    true => Admission::Admitted,
                    false => self.publish_budget.admit(stream_id.peer(), publish.len(), now),
                };
                let publish = match admission {
                    Admission::Admitted => &publish[..],
                    Admission::Dropped { first } => {
                        if first {
                            silver_log::warn!(
                                ?stream_id,
                                entries = publish.len(),
                                "gossip publish budget exceeded"
                            );
                            emit(GossipHandlerEvent::PeerEvent(PeerEvent::RpcMisbehaviour {
                                p2p_peer: stream_id.peer(),
                                severity: RpcSeverity::Fatal,
                                offence: RpcOffence::GossipPublishSpam,
                            }));
                        }
                        &[]
                    }
                };
                for gossip_msg in publish {
                    let parsed = self.domains.parse(gossip_msg.topic);
                    if GossipPayloadCopies::enabled() {
                        if let (Ok((topic, _)), Some(snappy_data)) = (&parsed, gossip_msg.data) {
                            GossipPayloadCopies::Received
                                .add(GossipCategory::of(*topic), snappy_data.len());
                        }
                    }
                    if gossip_msg.key.is_some() ||
                        gossip_msg.signature.is_some() ||
                        gossip_msg.seqno.is_some() ||
                        gossip_msg.from.is_some()
                    {
                        // Spec violation
                        emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
                            p2p_peer: stream_id.peer(),
                        }));
                        continue;
                    }
                    if let Some(snappy_data) = gossip_msg.data {
                        if let Ok((topic, _)) = parsed {
                            GossipTrafficBytes::Recv
                                .add(GossipTraffic::of(topic), snappy_data.len());
                            counted += snappy_data.len();
                        }
                        #[cfg(feature = "seacast")]
                        if let Ok((GossipTopic::BeaconAggregateAndProof, domain)) = parsed &&
                            domain.format() == ForkName::Pq &&
                            self.woof_aggregates_enabled()
                        {
                            continue;
                        }
                        // A chunk is SEACAST's to read, or nobody's.
                        if matches!(
                            parsed,
                            Ok((
                                GossipTopic::ExecutionPayloadSegment |
                                    GossipTopic::BeaconAggregateAndProofSegment,
                                _
                            ))
                        ) {
                            continue;
                        }
                        if let Err(e) = handle_incoming(
                            gossip_msg.topic,
                            parsed,
                            snappy_data,
                            stream_id,
                            recv_ts,
                            &mut self.dedup_cache,
                            &mut self.incoming_gossip_publish,
                            data_columns.as_deref_mut().map(ColumnIngress::producer_mut),
                            &mut self.pq_input_publish,
                            &mut self.mcache_publish,
                            emit,
                        ) {
                            silver_log::error!(
                                ?e,
                                ?stream_id,
                                topic = gossip_msg.topic,
                                "error handling incoming gossip message"
                            );
                        }
                    }
                }
            }
            GossipTrafficBytes::Recv.add(GossipTraffic::CONTROL, buffer.len() - counted);
        });

        // Free read data.
        self.reader.free();

        did_work
    }
}

/// The routable fork domains: `current` plus at most one neighbour —
/// the next domain during advance subscription, or the previous one
/// while it drains. `current` is `None` until the first status.
#[derive(Default)]
pub struct ActiveDomains {
    current: Option<DomainState>,
    other: Option<DomainState>,
}

struct DomainState {
    domain: GossipDomain,
    hex: String,
}

impl DomainState {
    fn new(domain: GossipDomain) -> Self {
        Self { domain, hex: hex::encode(domain.digest()) }
    }
}

impl ActiveDomains {
    pub(crate) fn new(current: Option<GossipDomain>) -> Self {
        Self { current: current.map(DomainState::new), other: None }
    }

    fn set(&mut self, current: GossipDomain, other: Option<GossipDomain>) {
        if self.current.as_ref().map(|s| s.domain) != Some(current) {
            self.current = Some(DomainState::new(current));
        }
        if self.other.as_ref().map(|s| s.domain) != other {
            self.other = other.map(DomainState::new);
        }
    }

    fn states(&self) -> impl Iterator<Item = &DomainState> {
        self.current.iter().chain(self.other.iter())
    }

    /// Resolve a wire topic against the routable domains; unknown
    /// digests are ignored, never penalized.
    pub(crate) fn parse(&self, wire: &str) -> Result<(GossipTopic, GossipDomain), Error> {
        for state in self.states() {
            if let Ok(topic) = GossipTopic::from_wire(wire, &state.hex) {
                if !topic.supports_format(state.domain.format()) {
                    return Err(Error::TopicNotInFork);
                }
                return Ok((topic, state.domain));
            }
        }
        Err(Error::ParseTopicError)
    }

    /// Local sends always use the current domain.
    fn current_wire(&self, topic: GossipTopic) -> Option<(GossipDomain, String)> {
        self.current
            .as_ref()
            .filter(|s| topic.supports_format(s.domain.format()))
            .map(|s| (s.domain, topic.to_wire(&s.hex)))
    }

    fn current_domain(&self) -> Option<GossipDomain> {
        self.current.as_ref().map(|s| s.domain)
    }

    fn index_hex(&self, domain: GossipDomain) -> Option<(usize, &str)> {
        if let Some(s) = &self.current &&
            s.domain == domain
        {
            return Some((0, &s.hex));
        }
        if let Some(s) = &self.other &&
            s.domain == domain
        {
            return Some((1, &s.hex));
        }
        None
    }
}

/// Latest inbound gossip stream per peer. Gossipsub 1.3 extensions count
/// only in the first RPC of a meshsub 1.3 stream; any replacement stream
/// resets the peer's capability, so a 1.2 or announcement-less stream
/// turns it off. Keys are connection-slab indices, so the map is bounded
/// by the connection limit and slots are reused.
#[derive(Default)]
struct ExtensionTracker {
    streams: fxhash::FxHashMap<usize, P2pStreamId>,
}

impl ExtensionTracker {
    /// `Some(capability)` when this frame is the first on its stream;
    /// `None` when the announcement state is unchanged.
    fn first_rpc(
        &mut self,
        stream_id: &P2pStreamId,
        announced: impl FnOnce() -> bool,
    ) -> Option<bool> {
        match self.streams.get(&stream_id.peer()) {
            Some(seen) if seen == stream_id => None,
            _ => {
                self.streams.insert(stream_id.peer(), *stream_id);
                Some(stream_id.protocol() == StreamProtocol::GossipSubV13 && announced())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_common::{
        ForkName, TCache, TCacheId, TCacheProducer, TCacheReader, TCacheTable, TReadMode,
        ssz_view::SINGLE_ATT_SIZE,
    };

    use super::*;

    fn v13_stream(peer: usize, stream: u64) -> P2pStreamId {
        P2pStreamId::new(peer, stream, StreamProtocol::GossipSubV13, true)
    }

    #[test]
    fn pq_overlap_routes_each_topic_on_its_own_digest() {
        let gloas = GossipDomain::new([1; 4], ForkName::Gloas);
        let pq = GossipDomain::new([2; 4], ForkName::Pq);
        let mut domains = ActiveDomains::default();
        for (current, other) in [(gloas, pq), (pq, gloas)] {
            domains.set(current, Some(other));
            for topic in [
                GossipTopic::BeaconAttestation(16),
                GossipTopic::VoluntaryExit,
                GossipTopic::SyncCommittee(0),
            ] {
                assert_eq!(domains.parse(&topic.to_wire("01010101")).unwrap(), (topic, gloas));
                assert!(domains.parse(&topic.to_wire("02020202")).is_err());
                assert_eq!(domains.current_wire(topic).is_some(), current == gloas);
            }
            let shared = GossipTopic::BeaconAttestation(15);
            assert_eq!(domains.parse(&shared.to_wire("02020202")).unwrap(), (shared, pq));
            assert_eq!(domains.current_wire(shared).unwrap().0, current);
        }
        domains.set(pq, None);
        assert!(domains.parse(&GossipTopic::BeaconAttestation(15).to_wire("01010101")).is_err());
    }

    #[test]
    fn delayed_publications_keep_their_fork_and_digest_domain() {
        let old = GossipDomain::new([1; 4], ForkName::Fulu);
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut output =
            Box::new(TCacheReader::single(protobuf.cache_ref(), "", TReadMode::Sliding).unwrap());
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            TCache::producer(TCacheId::PqInput, 1 << 16),
            protobuf,
            Some(old),
            Duration::from_secs(12),
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        let topic = GossipTopic::DataColumnSidecar(3);
        for (index, current) in
            [GossipDomain::new([2; 4], ForkName::Fulu), GossipDomain::new([3; 4], ForkName::Gloas)]
                .into_iter()
                .enumerate()
        {
            handler.set_domains(current, None);
            let bytes = [index as u8; 20];
            let built = handler.publish_in_domain(topic, old, &bytes).unwrap();
            let read = output.acquire(built.protobuf);
            let mut buf = read.buffer().unwrap().0;
            let len = buffa::encoding::decode_varint(&mut buf).unwrap() as usize;
            assert_eq!(buf.len(), len);
            let rpc = RPCView::decode_view(buf).unwrap();
            let published = rpc.publish.iter().next().unwrap();
            assert_eq!(published.topic, topic.to_wire("01010101"));
            assert_eq!(built.msg_id, msg_id_valid_snappy(&topic.to_wire("01010101"), &bytes));
        }
    }

    /// One frame per connection carries every subscription; the partial
    /// options follow the mode, re-encoded when it changes.
    #[test]
    fn new_connection_gets_every_subscription_in_one_frame() {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut output =
            Box::new(TCacheReader::single(protobuf.cache_ref(), "", TReadMode::Sliding).unwrap());
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            TCache::producer(TCacheId::PqInput, 1 << 16),
            protobuf,
            None,
            Duration::from_secs(12),
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        handler.set_partial_columns_mode(PartialColumnsMode::Enabled);
        handler.set_partial_aggregates_mode(PartialColumnsMode::Enabled);
        handler.set_domains(
            GossipDomain::new([0; 4], ForkName::Gloas),
            Some(GossipDomain::new([1; 4], ForkName::Pq)),
        );

        let announce = PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection: 7 };
        handler.handle_peer_control(announce);
        assert!(handler.pop_event().is_none(), "nothing to announce");

        let column = GossipTopic::DataColumnSidecar(3);
        handler.set_subscriptions([
            (GossipTopic::BeaconBlock, [0; 4]),
            (column, [0; 4]),
            (column, [1; 4]),
            (AGGREGATE_TOPIC, [0; 4]),
            (AGGREGATE_TOPIC, [1; 4]),
        ]);

        handler.handle_peer_control(announce);
        let Some(GossipHandlerEvent::SendGossip(GossipMsgOut { peer_id: 7, tcache, .. })) =
            handler.pop_event()
        else {
            panic!("one frame to connection 7")
        };
        assert!(handler.pop_event().is_none());

        let read = output.acquire(tcache);
        let mut buf = read.buffer().unwrap().0;
        let len = buffa::encoding::decode_varint(&mut buf).unwrap() as usize;
        assert_eq!(buf.len(), len);
        let rpc = RPCView::decode_view(buf).unwrap();
        let subscriptions: Vec<_> = rpc
            .subscriptions
            .iter()
            .map(|sub| (sub.topic_id.unwrap_or_default().to_owned(), sub.requests_partial))
            .collect();
        assert_eq!(subscriptions, [
            (GossipTopic::BeaconBlock.to_wire("00000000"), None),
            (column.to_wire("00000000"), Some(true)),
            (column.to_wire("01010101"), Some(true)),
            (AGGREGATE_TOPIC.to_wire("00000000"), None),
            (AGGREGATE_TOPIC.to_wire("01010101"), Some(true)),
        ]);
    }

    /// Extensions are stream-scoped: only the first RPC counts, a
    /// replacement stream resets the capability, and a 1.2 stream can
    /// never set it.
    #[test]
    fn extension_tracker_scopes_announcements_to_streams() {
        let mut tracker = ExtensionTracker::default();
        let first = v13_stream(1, 4);

        assert_eq!(tracker.first_rpc(&first, || true), Some(true));
        // Repeated or late announcements on the same stream are ignored.
        assert_eq!(tracker.first_rpc(&first, || false), None);
        assert_eq!(tracker.first_rpc(&first, || true), None);

        // Replacement stream without an announcement resets to off.
        let reopened = v13_stream(1, 8);
        assert_eq!(tracker.first_rpc(&reopened, || false), Some(false));
        assert_eq!(tracker.first_rpc(&reopened, || true), None);

        // A renegotiated 1.2 stream cannot announce extensions.
        let downgraded = P2pStreamId::new(1, 12, StreamProtocol::GossipSub, true);
        assert_eq!(tracker.first_rpc(&downgraded, || true), Some(false));

        // Peers are tracked independently.
        assert_eq!(tracker.first_rpc(&v13_stream(2, 4), || true), Some(true));
    }

    /// The aggregator pins only `PqInput`, so a local PQ aggregate is copied
    /// there from the ring the Beacon API wrote it to.
    #[test]
    fn a_local_pq_aggregate_is_copied_into_pq_input() {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 12);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let pq_input = TCache::producer(TCacheId::PqInput, 1 << 16);
        let pq_input_reader =
            TCacheReader::single(pq_input.cache_ref(), "pq_input_test", TReadMode::Sliding);
        let mut pq_input_reader = pq_input_reader.unwrap();
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 12),
            pq_input,
            protobuf,
            Some(GossipDomain::new([1, 2, 3, 4], ForkName::Pq)),
            Duration::from_secs(12),
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        let mut api = TCache::producer(TCacheId::BoundaryProcessing, 1 << 12);
        let ssz = [7; 600];
        let api_read = api.write_with(ssz.len(), |out| out.copy_from_slice(&ssz)).unwrap();

        let topic = GossipTopic::BeaconAggregateAndProof;
        let validation = BroadcastValidation::Gossip;
        handler.inject_local(topic, &ssz, Some(api_read), validation, Nanos::now()).unwrap();
        let Some(GossipHandlerEvent::NewGossip(message)) = handler.pop_event() else {
            panic!("the aggregate enters validation")
        };
        assert_eq!(message.ssz.id(), TCacheId::PqInput);
        assert_eq!(pq_input_reader.acquire(message.ssz).buffer().unwrap().0, ssz);
    }

    #[test]
    fn local_injection_uses_inbound_tcaches_without_precaching() {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 12);

        let ssz_producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        let mut ssz_consumer = TCacheReader::single(
            ssz_producer.cache_ref(),
            "inject_local_ssz_test",
            TReadMode::Sliding,
        )
        .expect("ssz consumer");
        let protobuf_producer = TCache::producer(TCacheId::ControlGossip, 1 << 12);
        let mut protobuf_consumer = TCacheReader::single(
            protobuf_producer.cache_ref(),
            "inject_local_protobuf_test",
            TReadMode::Sliding,
        )
        .expect("protobuf consumer");

        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf_producer.cache_ref()]),
            ssz_producer,
            TCache::producer(TCacheId::PqInput, 1 << 12),
            protobuf_producer,
            Some(GossipDomain::new([1, 2, 3, 4], silver_common::ForkName::Fulu)),
            Duration::from_secs(12),
        )
        .expect("gossip handler");
        handler.open_tcaches().unwrap();
        let topic = GossipTopic::BeaconAttestation(7);
        let ssz = [42; SINGLE_ATT_SIZE];

        let msg_id = handler
            .inject_local(topic, &ssz, None, BroadcastValidation::Gossip, Nanos::now())
            .expect("local injection")
            .expect("new message");
        let message = match handler.pop_event().expect("new gossip event") {
            GossipHandlerEvent::NewGossip(message) => message,
            GossipHandlerEvent::PartialAggregate(_) |
            GossipHandlerEvent::PartialMetadata(_) |
            GossipHandlerEvent::WoofMeasurement(_) |
            GossipHandlerEvent::PeerEvent(_) |
            GossipHandlerEvent::SendGossip(_) |
            GossipHandlerEvent::SendWaggle { .. } |
            GossipHandlerEvent::OpenWaggle { .. } => {
                panic!("unexpected local injection event")
            }
        };

        assert_eq!(message.stream_id, LOCAL_GOSSIP_STREAM_ID);
        assert_eq!(message.topic, topic);
        assert_eq!(message.msg_hash, msg_id);
        assert_eq!(ssz_consumer.acquire(message.ssz).buffer().unwrap().0, ssz);
        let protobuf = message.protobuf.expect("local gossip has a relay copy");
        assert!(!protobuf_consumer.acquire(protobuf).buffer().unwrap().0.is_empty());
        assert!(handler.dedup_cache.has(&msg_id));
        assert!(!handler.mcache.has(&msg_id));

        assert_eq!(
            handler
                .inject_local(topic, &ssz, None, BroadcastValidation::Gossip, Nanos::now())
                .unwrap(),
            Some(msg_id)
        );
        let duplicate = match handler.pop_event().expect("duplicate local gossip event") {
            GossipHandlerEvent::NewGossip(message) => message,
            GossipHandlerEvent::PartialAggregate(_) |
            GossipHandlerEvent::PartialMetadata(_) |
            GossipHandlerEvent::WoofMeasurement(_) |
            GossipHandlerEvent::PeerEvent(_) |
            GossipHandlerEvent::SendGossip(_) |
            GossipHandlerEvent::SendWaggle { .. } |
            GossipHandlerEvent::OpenWaggle { .. } => {
                panic!("unexpected duplicate local injection event")
            }
        };
        assert_eq!(duplicate.msg_hash, msg_id);

        handler.mcache_insert(msg_id, topic, message.domain, protobuf);
        assert!(handler.mcache.has(&msg_id));
    }
}
