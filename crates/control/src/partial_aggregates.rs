use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use silver_common::{
    GossipDomain, GossipMsgOut, GossipTraffic, MessageId, Nanos, P2pStreamId, PeerEvent, TProducer,
};
use silver_gossip::{
    AGGREGATE_PIECE_BYTES, AGGREGATE_TOPIC, AggregateGroup, AggregateHeader, AggregateParts,
    AggregatePartsSource, AggregatePiece, GossipHandler, PartialAggregateReceived,
    write_aggregate_partial,
};
use silver_peer::PeerManager;

const MAX_SOURCES: usize = 64;
const MAX_FETCHES: usize = 256;
const MAX_ACTIVE_FETCHES: usize = 16;
const MAX_FETCHES_PER_PEER: usize = 32;
const MAX_PEERS: usize = 24;
const SENDS_PER_SPIN: usize = 16;
const RETRY: Duration = Duration::from_millis(250);
const FULL_FALLBACK: Duration = Duration::from_millis(750);

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key {
    domain: GossipDomain,
    group: AggregateGroup,
}

impl Key {
    fn live(self, slot: u64) -> bool {
        self.group.slot <= slot && slot - self.group.slot <= 1
    }

    fn send(
        self,
        producer: &mut TProducer,
        peer_id: usize,
        parts: AggregateParts,
        piece: Option<&[u8]>,
        emit: &mut impl FnMut(GossipMsgOut),
    ) -> bool {
        let Some(tcache) = write_aggregate_partial(producer, self.domain, self.group, parts, piece)
        else {
            return false;
        };
        let traffic = if piece.is_some() {
            GossipTraffic::of(AGGREGATE_TOPIC)
        } else {
            GossipTraffic::CONTROL
        };
        emit(GossipMsgOut { peer_id, tcache, traffic });
        true
    }

    fn peer(self, peers: &PeerManager, peer: usize) -> bool {
        peers.partial_peer(peer, AGGREGATE_TOPIC, self.domain.digest()).is_some()
    }
}

pub(super) struct PartialAggregates {
    coverage_check: bool,
    slot: Option<u64>,
    sources: HashMap<Key, Source>,
    fetches: HashMap<Key, Fetch>,
}

impl Default for PartialAggregates {
    fn default() -> Self {
        Self { coverage_check: true, slot: None, sources: HashMap::new(), fetches: HashMap::new() }
    }
}

struct Source {
    parts: AggregatePartsSource,
    message: MessageId,
    origin: usize,
    peers: Vec<ServePeer>,
    next_announce: Option<Instant>,
}

struct ServePeer {
    peer: usize,
    announced: bool,
    pending: u64,
    sent: u64,
}

#[derive(Default)]
struct Fetch {
    offers: Vec<(usize, AggregateParts)>,
    ask: Option<Ask>,
    assembly: Option<Assembly>,
    alternate: Option<Assembly>,
    delivered: bool,
    last_peer: Option<usize>,
    started: Option<Instant>,
    full_requested: bool,
}

struct Ask {
    peer: usize,
    rows: u64,
    until: Instant,
}

struct Assembly {
    header: Vec<u8>,
    verdict: Option<MessageId>,
    stream: P2pStreamId,
    received: Nanos,
    proof: Vec<u8>,
    have: u64,
    all: u64,
    authenticated: bool,
}

impl Assembly {
    fn copy_piece(&mut self, piece: AggregatePiece<'_>, proof_len: usize) {
        if self.proof.is_empty() {
            self.proof.resize(proof_len, 0);
        }
        let start = piece.index * AGGREGATE_PIECE_BYTES;
        self.proof[start..start + piece.data.len()].copy_from_slice(piece.data);
        self.have |= 1 << piece.index;
    }
}

impl PartialAggregates {
    pub(super) fn set_coverage_check(&mut self, enabled: bool) {
        self.coverage_check = enabled;
    }

    fn expire(&mut self, slot: u64) {
        if self.slot != Some(slot) {
            self.slot = Some(slot);
            self.sources.retain(|key, _| key.live(slot));
            self.fetches.retain(|key, _| key.live(slot));
        }
    }

    pub(super) fn seed(
        &mut self,
        source: AggregatePartsSource,
        domain: GossipDomain,
        message: MessageId,
        origin: usize,
        slot: u64,
    ) {
        self.expire(slot);
        let key = Key { domain, group: source.group };
        if !key.live(slot) {
            return;
        }
        if let Some(fetch) = self.fetches.get_mut(&key) {
            fetch.finish();
        }
        if self.coverage_check {
            for (offered, fetch) in &mut self.fetches {
                if offered.domain == domain &&
                    offered.group.slot == key.group.slot &&
                    let Some(assembly) = &fetch.assembly &&
                    let Some(header) = AggregateHeader::read(&assembly.header, offered.group) &&
                    source.covers(&header)
                {
                    fetch.finish();
                }
            }
        }
        if self.sources.contains_key(&key) || self.sources.len() >= MAX_SOURCES {
            return;
        }
        self.sources.insert(key, Source {
            parts: source,
            message,
            origin,
            peers: Vec::new(),
            next_announce: None,
        });
    }

    pub(super) fn verdict(&mut self, message: MessageId, accepted: bool, covered: bool) -> bool {
        let Some(fetch) = self.fetches.values_mut().find(|fetch| {
            fetch.assembly.as_ref().is_some_and(|assembly| assembly.verdict == Some(message))
        }) else {
            return false;
        };
        if let Some(assembly) = &mut fetch.assembly &&
            accepted
        {
            assembly.authenticated = true;
            fetch.alternate = None;
        } else {
            fetch.delivered = covered;
            if let Some(assembly) = fetch.assembly.take() {
                fetch.offers.retain(|(peer, _)| *peer != assembly.stream.peer());
            }
            let alternate = fetch.alternate.take();
            if !covered {
                fetch.assembly = alternate;
            }
        }
        true
    }

    pub(super) fn receive(
        &mut self,
        input: PartialAggregateReceived,
        payload: Option<&[u8]>,
        slot: u64,
        peers: &PeerManager,
        requests: bool,
    ) {
        self.expire(slot);
        let key = Key { domain: input.domain, group: input.group };
        let peer = input.stream_id.peer();
        if !key.live(slot) || !key.peer(peers, peer) {
            return;
        }
        if let Some(source) = self.sources.get_mut(&key) {
            if let Some(parts) = input.parts &&
                peers
                    .partial_peer(peer, AGGREGATE_TOPIC, key.domain.digest())
                    .is_some_and(|p| p.requests)
            {
                source.request(peer, parts);
            }
            return;
        }
        if !requests {
            return;
        }
        if !self.fetches.contains_key(&key) {
            if self.fetches.len() >= MAX_FETCHES ||
                input.parts.is_none_or(|parts| parts.have == 0) ||
                self.fetches
                    .values()
                    .filter(|fetch| fetch.offers.iter().any(|offer| offer.0 == peer))
                    .take(MAX_FETCHES_PER_PEER)
                    .count() ==
                    MAX_FETCHES_PER_PEER
            {
                return;
            }
            self.fetches.insert(key, Fetch::default());
        }
        let fetch = self.fetches.get_mut(&key).expect("admitted fetch");
        if fetch.delivered {
            return;
        }
        if let Some(parts) = input.parts {
            fetch.offer(peer, parts);
            if parts.have != 0 {
                fetch.started.get_or_insert_with(Instant::now);
            }
        }
        let Some(bytes) = payload else { return };
        if let Some(piece) = AggregatePiece::read(bytes) {
            if let Some(assembly) = &mut fetch.assembly &&
                assembly.authenticated &&
                fetch
                    .ask
                    .as_ref()
                    .is_some_and(|ask| ask.peer == peer && ask.rows & (1 << piece.index) != 0) &&
                let Some(header) = AggregateHeader::read(&assembly.header, key.group) &&
                piece.verify(&header)
            {
                let proof_len = header.proof_len;
                assembly.copy_piece(piece, proof_len);
                assembly.received = input.received;
            }
            return;
        }
        let Some(header) = AggregateHeader::read(bytes, key.group) else { return };
        let destination = match &fetch.assembly {
            None => &mut fetch.assembly,
            Some(assembly)
                if !assembly.authenticated &&
                    assembly.stream.peer() != peer &&
                    assembly.header != bytes &&
                    fetch.alternate.is_none() =>
            {
                &mut fetch.alternate
            }
            Some(_) => return,
        };
        *destination = Some(Assembly {
            header: bytes.to_vec(),
            verdict: None,
            stream: input.stream_id,
            received: input.received,
            proof: Vec::new(),
            have: 0,
            all: header.all(),
            authenticated: false,
        });
    }

    pub(super) fn spin(
        &mut self,
        slot: u64,
        now: Instant,
        peers: &PeerManager,
        handler: &mut GossipHandler,
        emit: &mut impl FnMut(GossipMsgOut),
    ) -> bool {
        self.expire(slot);
        let mut budget = SENDS_PER_SPIN;
        let mut delivered = false;
        let mut active = self.fetches.values().filter(|fetch| fetch.active()).count();
        for (key, fetch) in &mut self.fetches {
            if fetch.delivered && fetch.ask.is_none() {
                continue;
            }
            let was_active = fetch.active();
            if active < MAX_ACTIVE_FETCHES &&
                let Some(assembly) = &mut fetch.assembly &&
                assembly.verdict.is_none() &&
                let Some(header) = AggregateHeader::read(&assembly.header, key.group)
            {
                assembly.verdict =
                    handler.check_partial_aggregate_header(key.domain, header.signed);
                delivered |= assembly.verdict.is_some();
            }
            if let Some(assembly) = &fetch.assembly &&
                assembly.authenticated &&
                assembly.have == assembly.all &&
                !fetch.delivered &&
                let Some(header) = AggregateHeader::read(&assembly.header, key.group)
            {
                let full = header.assemble(&assembly.proof);
                if handler
                    .receive_reassembled_aggregate(
                        key.domain,
                        assembly.stream,
                        assembly.received,
                        &full,
                    )
                    .is_ok()
                {
                    fetch.finish();
                    delivered = true;
                }
            }
            if budget != 0 &&
                !fetch.delivered &&
                !fetch.full_requested &&
                fetch.assembly.as_ref().is_some_and(|assembly| assembly.authenticated) &&
                fetch.started.is_some_and(|start| now >= start + FULL_FALLBACK) &&
                let Some((peer, message)) = fetch.offers.iter().find_map(|(peer, parts)| {
                    key.peer(peers, *peer).then_some((*peer, parts.full?))
                }) &&
                let Some(frame) = handler.request_full_aggregate(peer, message)
            {
                emit(frame);
                budget -= 1;
                fetch.full_requested = true;
            }
            if budget != 0 {
                budget -= fetch.drive(*key, now, peers, &mut handler.mcache_publish, emit);
            }
            let is_active = fetch.active();
            active = active + usize::from(is_active) - usize::from(was_active);
        }
        for (key, source) in &mut self.sources {
            if budget == 0 {
                break;
            }
            budget -= source.drive(*key, now, peers, &mut handler.mcache_publish, budget, emit);
        }
        delivered || budget != SENDS_PER_SPIN
    }

    pub(super) fn serving(&self, domain: GossipDomain, message: MessageId) -> bool {
        self.sources.iter().any(|(key, source)| key.domain == domain && source.message == message)
    }

    pub(super) fn peer_event(&mut self, event: PeerEvent) {
        let peer = match event {
            PeerEvent::P2pNewConnection { p2p_peer_id, .. } => p2p_peer_id,
            PeerEvent::P2pDisconnect { p2p_peer, .. } |
            PeerEvent::P2pGossipExtensions { p2p_peer, .. } |
            PeerEvent::P2pGossipTopicUnsubscribe { p2p_peer, topic: AGGREGATE_TOPIC, .. } => {
                p2p_peer
            }
            _ => return,
        };
        for source in self.sources.values_mut() {
            source.peers.retain(|entry| entry.peer != peer);
        }
        for fetch in self.fetches.values_mut() {
            fetch.offers.retain(|&(candidate, _)| candidate != peer);
            if fetch.ask.as_ref().is_some_and(|ask| ask.peer == peer) {
                fetch.ask = None;
            }
        }
    }
}

impl Source {
    fn peer(&mut self, peer: usize) -> Option<&mut ServePeer> {
        let at = match self.peers.iter().position(|entry| entry.peer == peer) {
            Some(at) => at,
            None if self.peers.len() < MAX_PEERS => {
                self.peers.push(ServePeer { peer, announced: false, pending: 0, sent: 0 });
                self.peers.len() - 1
            }
            None => return None,
        };
        self.peers.get_mut(at)
    }

    fn request(&mut self, peer: usize, parts: AggregateParts) {
        let all = self.parts.all();
        if (parts.have | parts.want) & !all != 0 {
            return;
        }
        if let Some(entry) = self.peer(peer) {
            entry.sent &= parts.want;
            entry.pending = parts.want & !entry.sent;
        }
    }

    fn drive(
        &mut self,
        key: Key,
        now: Instant,
        peers: &PeerManager,
        producer: &mut TProducer,
        mut budget: usize,
        emit: &mut impl FnMut(GossipMsgOut),
    ) -> usize {
        let before = budget;
        if self.next_announce.is_none_or(|at| now >= at) {
            self.next_announce = Some(now + RETRY);
            self.peers.retain(|entry| key.peer(peers, entry.peer));
            let mut lazy = peers.lazy_gossip_limit();
            for peer in peers.partial_peers(AGGREGATE_TOPIC, key.domain.digest()) {
                if peer.connection == self.origin || (!peer.meshed && lazy == 0) {
                    continue;
                }
                if !peer.meshed {
                    lazy -= 1;
                }
                self.peer(peer.connection);
            }
        }
        let parts = AggregateParts { have: self.parts.all(), want: 0, full: Some(self.message) };
        for entry in &mut self.peers {
            if budget == 0 {
                break;
            }
            if entry.announced && entry.pending == 0 {
                continue;
            }
            let Some(peer) = peers.partial_peer(entry.peer, AGGREGATE_TOPIC, key.domain.digest())
            else {
                continue;
            };
            if entry.pending != 0 && peer.requests {
                let index = entry.pending.trailing_zeros() as usize;
                let piece = self.parts.piece(index);
                if key.send(producer, entry.peer, parts, Some(&piece), emit) {
                    let bit = 1 << index;
                    entry.pending &= !bit;
                    entry.sent |= bit;
                    entry.announced = true;
                    budget -= 1;
                }
            } else if !entry.announced {
                let header = peer.requests.then(|| self.parts.header());
                if key.send(producer, entry.peer, parts, header, emit) {
                    entry.announced = true;
                    budget -= 1;
                }
            }
        }
        if self.peers.len() > 1 {
            self.peers.rotate_left(1);
        }
        before - budget
    }
}

impl Fetch {
    fn finish(&mut self) {
        self.delivered = true;
        self.assembly = None;
        self.alternate = None;
    }

    fn active(&self) -> bool {
        !self.delivered && self.assembly.as_ref().is_some_and(|assembly| assembly.verdict.is_some())
    }

    fn offer(&mut self, peer: usize, parts: AggregateParts) {
        if let Some(entry) = self.offers.iter_mut().find(|entry| entry.0 == peer) {
            entry.1 = parts;
        } else if parts.have != 0 && self.offers.len() < MAX_PEERS {
            self.offers.push((peer, parts));
        }
    }

    fn drive(
        &mut self,
        key: Key,
        now: Instant,
        peers: &PeerManager,
        producer: &mut TProducer,
        emit: &mut impl FnMut(GossipMsgOut),
    ) -> usize {
        let have = self.assembly.as_ref().map_or(0, |assembly| assembly.have);
        if let Some(ask) = &self.ask {
            let offered = self
                .offers
                .iter()
                .find(|(peer, _)| *peer == ask.peer)
                .map_or(0, |(_, offered)| offered.have);
            if !self.delivered &&
                key.peer(peers, ask.peer) &&
                offered & ask.rows & !have != 0 &&
                now < ask.until
            {
                return 0;
            }
            let peer = ask.peer;
            self.last_peer = Some(peer);
            if key.peer(peers, peer) {
                if !key.send(
                    producer,
                    peer,
                    AggregateParts { have, want: 0, full: None },
                    None,
                    emit,
                ) {
                    return 0;
                }
                self.ask = None;
                return 1;
            }
            self.ask = None;
        }
        let Some(assembly) = &self.assembly else { return 0 };
        if self.delivered || !assembly.authenticated {
            return 0;
        }
        self.offers.retain(|&(peer, parts)| parts.have != 0 && key.peer(peers, peer));
        let missing = assembly.all & !have;
        let Some((peer, offered)) = self
            .offers
            .iter()
            .map(|(peer, parts)| (*peer, parts.have))
            .filter(|(_, offered)| offered & missing != 0)
            .max_by_key(|&(peer, offered)| {
                (Some(peer) != self.last_peer, (offered & missing).count_ones())
            })
        else {
            return 0;
        };
        let want = offered & missing;
        if !key.send(producer, peer, AggregateParts { have, want, full: None }, None, emit) {
            return 0;
        }
        self.ask = Some(Ask { peer, rows: want, until: now + RETRY });
        1
    }
}
