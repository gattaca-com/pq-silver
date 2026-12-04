use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, Nanos, SilverSpine, SlotSubnets, TCacheProducer, TProducer,
};

use super::COMMITTEES_PER_SLOT;

type Producers = <SilverSpine as flux::spine::FluxSpine>::Producers;

/// An aggregate read the validator client makes `at` since genesis.
pub struct ApiRead {
    pub at: Nanos,
    pub slot: Slot,
    pub data_root: B256,
}

/// What the API tile would send for a validator client holding aggregator
/// duties: the duties once, then the aggregate reads at their times.
pub struct ApiStandIn {
    producer: TProducer,
    duties: Vec<SlotSubnets>,
    reads: Vec<ApiRead>,
    next_read: usize,
    answered: usize,
}

impl ApiStandIn {
    /// `positions` are the local aggregators' places in each slot's
    /// aggregation committee.
    pub fn new(
        producer: TProducer,
        slots: &[Slot],
        positions: &[u64],
        mut reads: Vec<ApiRead>,
    ) -> Self {
        let duties = slots
            .iter()
            .flat_map(|&slot| {
                positions.iter().map(move |&position| {
                    SlotSubnets::pq_aggregator(slot, COMMITTEES_PER_SLOT, 0, position)
                })
            })
            .collect();
        reads.sort_by_key(|read| read.at);
        Self { producer, duties, reads, next_read: 0, answered: 0 }
    }

    pub fn send_duties(&mut self, producers: &mut Producers) {
        let subscriptions = self
            .producer
            .write_with(self.duties.len() * SlotSubnets::SIZE, |out| {
                let records = out.as_chunks_mut::<{ SlotSubnets::SIZE }>().0;
                for (record, duty) in records.iter_mut().zip(&self.duties) {
                    duty.encode(record);
                }
            })
            .expect("boundary tcache holds the duties");
        producers.produce(BeaconApiRequest::BeaconCommitteeSubscriptions { subscriptions });
    }

    /// Sends the reads due by `now`; returns when the next one is due.
    pub fn send_reads(&mut self, now: Nanos, producers: &mut Producers) -> Option<Nanos> {
        while let Some(read) = self.reads.get(self.next_read).filter(|read| read.at <= now) {
            producers.produce(BeaconApiRequest::AggregateAttestation {
                request_id: self.next_read as u64,
                slot: read.slot,
                committee_index: 0,
                data_root: read.data_root,
                woof_aggregator: None,
            });
            self.next_read += 1;
        }
        self.reads.get(self.next_read).map(|read| read.at)
    }

    pub fn on_response(&mut self, response: BeaconApiResponse) {
        if let BeaconApiResponse::AggregateAttestation { .. } = response {
            self.answered += 1;
        }
    }

    pub fn sent_reads_answered(&self) -> bool {
        self.answered > 0 && self.answered == self.next_read
    }

    pub fn all_answered(&self) -> bool {
        self.answered == self.reads.len()
    }
}
