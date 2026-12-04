use flux::spine::SpineProducers;
use silver_beacon_state_data::Slot;
use silver_common::{
    BroadcastValidation, ForkName, GossipDomain, GossipTopic, MessageId, Nanos, NewGossipMsg,
    P2pStreamId, SilverSpine, SszCache, StreamProtocol, TCacheProducer, TProducer,
    compute_subnet_for_attestation, ssz_view::SINGLE_ATT_PQ_SIZE,
};

use super::COMMITTEES_PER_SLOT;
use crate::utils::SYNTH_PEER_CONN_ID;

type Producers = <SilverSpine as flux::spine::FluxSpine>::Producers;

/// Hands votes to the beacon tile as the controller does: SSZ in the
/// `PqInput` tcache, then `NewGossipMsg` stamped on receipt.
pub struct GossipWriter {
    producer: TProducer,
    domain: GossipDomain,
}

impl GossipWriter {
    pub fn new(producer: TProducer, fork_digest: [u8; 4]) -> Self {
        Self { producer, domain: GossipDomain::new(fork_digest, ForkName::Pq) }
    }

    pub fn loop_start(&mut self) {
        self.producer.loop_start();
    }

    /// Returns the receive time it stamped.
    pub fn send(
        &mut self,
        slot: Slot,
        validator: u32,
        write: impl FnOnce(&mut [u8]),
        producers: &mut Producers,
    ) -> Nanos {
        let ssz = self.producer.write_with(SINGLE_ATT_PQ_SIZE, write).expect("gossip tcache full");
        let mut id = [0; 20];
        id[..8].copy_from_slice(&slot.to_le_bytes());
        id[8..12].copy_from_slice(&validator.to_le_bytes());
        let recv_ts = Nanos::now();
        producers.produce(NewGossipMsg {
            stream_id: P2pStreamId::new(SYNTH_PEER_CONN_ID, 0, StreamProtocol::GossipSub, true),
            topic: GossipTopic::BeaconAttestation(compute_subnet_for_attestation(
                ForkName::Pq,
                COMMITTEES_PER_SLOT,
                slot,
                0,
            )),
            domain: self.domain,
            ssz_cache: SszCache::Gossip,
            woof_aggregate: silver_common::WoofAggregateInput::None,
            validation: BroadcastValidation::Gossip,
            msg_hash: MessageId { id },
            recv_ts,
            ssz,
            // Relay republishes this; with no peers the SSZ stands in for
            // the wire form.
            protobuf: Some(ssz),
        });
        recv_ts
    }
}
