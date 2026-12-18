use fxhash::FxHashMap;
use silver_common::{
    GossipDomain, GossipTopic, MAX_ROUTABLE_GOSSIP_DOMAINS, MAX_WAGGLE_TOPIC, PeerConnectionId,
    PeerId, ProtoIdentify, StreamProtocol, TCacheError, TCacheProducer, TProducer,
    WAGGLE_AGGREGATE_TOPIC, WAGGLE_TOPICS, routes,
    ssz_view::{DATA_COLUMN_SIDECAR_MAX, MAX_PAYLOAD_SIZE},
    typed, waggle_control_topic,
};

use crate::{RemotePeer, p2p::streams::gossip_in::MAX_GOSSIP_RESERVATION_LEN};

/// The Waggle topics of the routable gossip domains: a peer's subscription
/// is taken under the digest of any of them, as gossipsub takes a topic
/// around a fork.
#[derive(Debug, Clone, Copy, Default)]
pub struct WaggleTopics {
    domains: [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS],
    woof_aggregates: bool,
}

impl WaggleTopics {
    pub fn new(woof_aggregates: bool) -> Self {
        Self { woof_aggregates, ..Self::default() }
    }

    pub fn set_domains(&mut self, domains: [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS]) {
        self.domains = domains;
    }

    /// The ID of `topic` under `fork_digest`, written in `out`: the digest
    /// and the topic's name, or under WOOF the EIP-8529 aggregate topic.
    /// `None`: not a topic. Under WOOF the aggregates have no control topic.
    pub fn id<'a>(
        &self,
        topic: u8,
        fork_digest: [u8; 4],
        out: &'a mut [u8; MAX_WAGGLE_TOPIC],
    ) -> Option<&'a [u8]> {
        let name = WAGGLE_TOPICS.get(topic as usize)?;
        let woof = self.woof_aggregates && topic as usize == WAGGLE_AGGREGATE_TOPIC;
        if woof {
            let digest = format!("{:08x}", u32::from_be_bytes(fork_digest));
            let wire = GossipTopic::BeaconAggregateAndProof.to_wire(&digest);
            out.get_mut(..wire.len())?.copy_from_slice(wire.as_bytes());
            return Some(&out[..wire.len()]);
        }
        if self.woof_aggregates && topic == waggle_control_topic(WAGGLE_AGGREGATE_TOPIC) {
            return None;
        }
        let len = fork_digest.len() + name.len();
        out[..4].copy_from_slice(&fork_digest);
        out.get_mut(4..len)?.copy_from_slice(name);
        Some(&out[..len])
    }

    /// The topic of a subscription to `id`, and its digest. The WOOF
    /// aggregate topic is taken only under a domain that moved them to WOOF.
    pub fn find(&self, id: &[u8]) -> Option<(u8, [u8; 4])> {
        self.domains.iter().flatten().find_map(|domain| {
            let digest = domain.digest();
            let mut known = [0; MAX_WAGGLE_TOPIC];
            let topic = (0..WAGGLE_TOPICS.len() as u8)
                .find(|&t| self.id(t, digest, &mut known) == Some(id))?;
            let woof = self.woof_aggregates && topic as usize == WAGGLE_AGGREGATE_TOPIC;
            let taken =
                !woof || GossipTopic::BeaconAggregateAndProof.moved_to_woof(domain.format());
            taken.then_some((topic, digest))
        })
    }
}

pub struct Context {
    pub gossip_producer: TProducer,
    pub rpc_producer: TProducer,
    /// Column sidecars fetched ahead wait for their blocks; in their own ring
    /// they lap neither those blocks nor envelopes.
    pub rpc_columns_producer: TProducer,
    /// Local identify record.
    pub identify: Option<ProtoIdentify>,
    pub cluster_nodes: Option<ClusterNodes>,
    pub cluster_inbound_producer: TProducer,
    /// An ingress reservation the gossip readers are asked to give up.
    pub evict_ingress: Option<u64>,
    /// Opens the retained data-columns consumer for partial column sends.
    pub partial_columns: bool,
    pub reader: typed::Reader<routes::Network>,
    pub waggle: WaggleTopics,
}

impl Context {
    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()?;
        // A negotiated capability. Frame segments are checked dynamically.
        if self.partial_columns {
            self.reader.open_partial_columns()?;
        }
        Ok(())
    }

    /// A frame larger than its cache retries its reservation forever.
    pub fn assert_ingress_capacity(&self) {
        let gossip = self.gossip_producer.cache_ref().max_payload_len();
        assert!(
            gossip >= MAX_GOSSIP_RESERVATION_LEN,
            "gossip ingress tcache holds {gossip} bytes, need {MAX_GOSSIP_RESERVATION_LEN}"
        );
        let rpc = self.rpc_producer.cache_ref().max_payload_len();
        assert!(
            rpc >= MAX_PAYLOAD_SIZE,
            "rpc ingress tcache holds {rpc} bytes, need {MAX_PAYLOAD_SIZE}"
        );
        let columns = self.rpc_columns_producer.cache_ref().max_payload_len();
        assert!(
            columns >= DATA_COLUMN_SIDECAR_MAX,
            "rpc columns tcache holds {columns} bytes, need {DATA_COLUMN_SIDECAR_MAX}"
        );
    }

    pub fn response_producer(&mut self, protocol: StreamProtocol) -> &mut TProducer {
        match protocol {
            StreamProtocol::DataColumnSidecarsByRange |
            StreamProtocol::DataColumnSidecarsByRoot => &mut self.rpc_columns_producer,
            _ => &mut self.rpc_producer,
        }
    }

    pub fn loop_start(&mut self) {
        self.gossip_producer.loop_start();
        self.rpc_producer.loop_start();
        self.rpc_columns_producer.loop_start();
        self.cluster_inbound_producer.loop_start();
    }

    pub fn cluster_peer(&self, raft_id: u64) -> Option<PeerConnectionId> {
        self.cluster_nodes.as_ref().and_then(|n| n.connection_id(raft_id))
    }

    pub fn raft_id(&self, conn: PeerConnectionId) -> Option<u64> {
        self.cluster_nodes.as_ref().and_then(|n| n.raft_id(&conn))
    }
}

#[derive(Default)]
pub struct ClusterNodes {
    /// Membership keyed by authenticated peer identity.
    by_peer_id: FxHashMap<PeerId, u64>,
    /// Mapping of raft id to connection id, used in the dispatch
    /// of outbound cluster messages.
    by_raft_id: FxHashMap<u64, PeerConnectionId>,
    /// Mapping of connection id to raft id, used in the dispatch of incoming
    /// cluster messages.
    by_conn_id: FxHashMap<PeerConnectionId, u64>,
}

impl ClusterNodes {
    pub fn raft_id(&self, conn_id: &PeerConnectionId) -> Option<u64> {
        self.by_conn_id.get(conn_id).copied()
    }

    pub fn raft_ids(&self) -> impl Iterator<Item = u64> {
        self.by_peer_id.values().copied()
    }

    pub fn connection_id(&self, raft_id: u64) -> Option<PeerConnectionId> {
        self.by_raft_id.get(&raft_id).copied()
    }

    /// The peer's open connections become cluster links through `connected`.
    pub fn set_member(&mut self, raft_id: u64, peer_id: PeerId) {
        self.by_peer_id.retain(|_, id| *id != raft_id);
        self.by_peer_id.insert(peer_id, raft_id);
    }

    pub fn remove(&mut self, raft_id: u64) {
        self.by_peer_id.retain(|_, id| *id != raft_id);
        self.by_conn_id.retain(|_, id| *id != raft_id);
        self.by_raft_id.remove(&raft_id);
    }

    pub fn connected(&mut self, peer: &RemotePeer) {
        // A connection handle can be reused for a different identity.
        self.disconnected(peer.connection);
        if let Some(&raft_id) = self.by_peer_id.get(&peer.peer_id) {
            self.by_conn_id.insert(peer.connection, raft_id);
            self.by_raft_id.entry(raft_id).or_insert(peer.connection);
        }
    }

    pub fn disconnected(&mut self, connection: PeerConnectionId) {
        let Some(raft_id) = self.by_conn_id.remove(&connection) else {
            return;
        };
        if self.by_raft_id.get(&raft_id) != Some(&connection) {
            return;
        }

        match self.by_conn_id.iter().find_map(|(&conn, &id)| (id == raft_id).then_some(conn)) {
            Some(conn) => {
                self.by_raft_id.insert(raft_id, conn);
            }
            None => {
                self.by_raft_id.remove(&raft_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_common::Keypair;

    use super::*;

    fn cluster() -> (ClusterNodes, RemotePeer) {
        let keypair = Keypair::from_secret(&[1; 32]).unwrap();
        let mut nodes = ClusterNodes::default();
        nodes.set_member(7, keypair.peer_id());
        let peer = RemotePeer {
            peer_id: keypair.peer_id(),
            connection: PeerConnectionId::new(10, 0),
            addr: "127.0.0.1:9000".parse().unwrap(),
        };
        (nodes, peer)
    }

    #[test]
    fn members_set_at_runtime_are_mapped_and_removed() {
        let (mut nodes, peer) = cluster();
        let joiner = Keypair::from_secret(&[2; 32]).unwrap().peer_id();
        nodes.set_member(8, joiner);
        let joined = RemotePeer {
            peer_id: joiner,
            connection: PeerConnectionId::new(20, 0),
            addr: peer.addr,
        };
        nodes.connected(&joined);
        assert_eq!(nodes.connection_id(8), Some(PeerConnectionId::new(20, 0)));

        nodes.remove(8);
        assert_eq!(
            (nodes.connection_id(8), nodes.raft_id(&PeerConnectionId::new(20, 0))),
            (None, None)
        );
        nodes.connected(&joined);
        assert_eq!(
            nodes.raft_id(&PeerConnectionId::new(20, 0)),
            None,
            "a removed member is an ordinary peer"
        );

        nodes.set_member(7, joiner);
        nodes.connected(&peer);
        assert_eq!(nodes.raft_id(&peer.connection), None, "the old key no longer maps to 7");
    }

    #[test]
    fn closing_duplicate_or_unregistered_connection_preserves_selected_route() {
        let (mut nodes, mut peer) = cluster();
        nodes.connected(&peer);
        nodes.disconnected(PeerConnectionId::new(11, 0));
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(10, 0)));

        peer.connection = PeerConnectionId::new(11, 0);
        nodes.connected(&peer);
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(10, 0)));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(10, 0)), Some(7));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(11, 0)), Some(7));

        nodes.disconnected(PeerConnectionId::new(11, 0));
        nodes.disconnected(PeerConnectionId::new(11, 0));
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(10, 0)));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(10, 0)), Some(7));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(11, 0)), None);
    }

    #[test]
    fn closing_selected_connection_uses_surviving_duplicate() {
        let (mut nodes, mut peer) = cluster();
        nodes.connected(&peer);
        peer.connection = PeerConnectionId::new(11, 0);
        nodes.connected(&peer);

        nodes.disconnected(PeerConnectionId::new(10, 0));
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(11, 0)));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(10, 0)), None);
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(11, 0)), Some(7));

        nodes.disconnected(PeerConnectionId::new(10, 0));
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(11, 0)));

        nodes.disconnected(PeerConnectionId::new(11, 0));
        assert_eq!(nodes.connection_id(7), None);
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(11, 0)), None);
    }

    #[test]
    fn reused_connection_handle_cannot_authenticate_non_member() {
        let (mut nodes, mut peer) = cluster();
        nodes.connected(&peer);
        let member = peer.peer_id;

        peer.peer_id = Keypair::from_secret(&[2; 32]).unwrap().peer_id();
        nodes.connected(&peer);
        assert_eq!(nodes.connection_id(7), None);
        assert_eq!(nodes.raft_id(&peer.connection), None);

        peer.peer_id = member;
        nodes.connected(&peer);
        assert_eq!(nodes.connection_id(7), Some(peer.connection));
        assert_eq!(nodes.raft_id(&peer.connection), Some(7));
    }

    #[test]
    fn connection_handle_reuse_preserves_other_members_routes() {
        let (mut nodes, mut peer) = cluster();
        let other_keypair = Keypair::from_secret(&[2; 32]).unwrap();
        nodes.by_peer_id.insert(other_keypair.peer_id(), 8);
        nodes.connected(&peer);
        peer.connection = PeerConnectionId::new(11, 0);
        nodes.connected(&peer);

        peer.connection = PeerConnectionId::new(10, 0);
        peer.peer_id = other_keypair.peer_id();
        nodes.connected(&peer);
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(11, 0)));
        assert_eq!(nodes.connection_id(8), Some(PeerConnectionId::new(10, 0)));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(10, 0)), Some(8));
        assert_eq!(nodes.raft_id(&PeerConnectionId::new(11, 0)), Some(7));

        nodes.disconnected(PeerConnectionId::new(10, 0));
        assert_eq!(nodes.connection_id(7), Some(PeerConnectionId::new(11, 0)));
        assert_eq!(nodes.connection_id(8), None);
    }
}

#[cfg(test)]
mod waggle_tests {
    use silver_common::ForkName;

    use super::*;

    const HEZE: GossipDomain = GossipDomain::new([0, 1, 0xcc, 0xdd], ForkName::Heze);
    const PQ: GossipDomain = GossipDomain::new([0, 2, 0xcc, 0xdd], ForkName::Pq);

    fn topic_id(topics: &WaggleTopics, topic: u8, fork_digest: [u8; 4]) -> Option<Vec<u8>> {
        topics.id(topic, fork_digest, &mut [0; MAX_WAGGLE_TOPIC]).map(<[u8]>::to_vec)
    }

    /// A legacy topic id is the fork digest, then the name; none is taken
    /// before the domains are known.
    #[test]
    fn waggle_topic_ids() {
        let mut topics = WaggleTopics::default();
        let digest = [0xaa, 0xbb, 0xcc, 0xdd];
        let id = topic_id(&topics, 1, digest).unwrap();
        assert_eq!(&id[..4], &digest);
        assert_eq!(&id[4..], WAGGLE_TOPICS[1]);
        assert_eq!(topics.find(&id), None);
        topics.set_domains([Some(GossipDomain::new(digest, ForkName::Gloas)), None, None]);
        assert_eq!(topics.find(&id), Some((1, digest)));
        assert_eq!(topics.find(b"other"), None);
        assert_eq!(topic_id(&topics, WAGGLE_TOPICS.len() as u8, digest), None);
    }

    #[test]
    fn woof_uses_one_full_wire_topic_for_aggregates() {
        let mut topics = WaggleTopics::new(true);
        let aggregate = WAGGLE_AGGREGATE_TOPIC as u8;
        let expected = b"/eth2/0002ccdd/beacon_aggregate_and_proof/ssz_snappy";
        assert_eq!(topic_id(&topics, aggregate, PQ.digest()).unwrap(), expected);
        let control = waggle_control_topic(WAGGLE_AGGREGATE_TOPIC);
        assert_eq!(topic_id(&topics, control, PQ.digest()), None);
        let payloads = topic_id(&topics, 0, PQ.digest()).unwrap();
        assert_eq!(payloads, b"\0\x02\xcc\xddexecution_payload_segment");
        topics.set_domains([Some(PQ), None, None]);
        assert_eq!(topics.find(expected), Some((aggregate, PQ.digest())));
        let old = [&PQ.digest()[..], WAGGLE_TOPICS[WAGGLE_AGGREGATE_TOPIC]].concat();
        assert_eq!(topics.find(&old), None);
    }

    /// Around the PQ fork a node takes the aggregate topic of the PQ digest
    /// on either side of it, and never that of a digest before PQ.
    #[test]
    fn the_aggregate_topic_is_taken_under_every_routable_pq_digest() {
        let mut topics = WaggleTopics::new(true);
        let aggregate = WAGGLE_AGGREGATE_TOPIC as u8;
        let pq = topic_id(&topics, aggregate, PQ.digest()).unwrap();
        let heze = topic_id(&topics, aggregate, HEZE.digest()).unwrap();

        // Still on Heze, with PQ next.
        topics.set_domains([Some(HEZE), Some(PQ), None]);
        assert_eq!(topics.find(&pq), Some((aggregate, PQ.digest())));
        assert_eq!(topics.find(&heze), None);

        // On PQ, Heze draining.
        topics.set_domains([Some(PQ), Some(HEZE), None]);
        assert_eq!(topics.find(&pq), Some((aggregate, PQ.digest())));
        assert_eq!(topics.find(&heze), None);
        let payloads = topic_id(&topics, 0, HEZE.digest()).unwrap();
        assert_eq!(topics.find(&payloads), Some((0, HEZE.digest())));
    }
}
