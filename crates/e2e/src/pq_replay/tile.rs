use std::{
    os::fd::RawFd,
    sync::{Arc, mpsc::Sender},
    time::{Duration, Instant},
};

use flux::{spine::SpineAdapter, tile::Tile};
use silver_beacon_state_data::Slot;
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, Nanos, SilverSpine, SyncUpdate,
    ticker::{ReplayClock, SlotTicker},
};

use super::{
    api_stand_in::ApiStandIn, gossip_writer::GossipWriter, report::Report,
    vote_builder::VoteBuilder,
};

/// How long the last vote has to come out of the beacon tile's batch.
const DRAIN: Nanos = Nanos::from_secs(1);

/// A vote due `at` since genesis, from committee `position` of `slot`.
pub struct DueVote {
    pub at: Nanos,
    pub slot: Slot,
    pub position: usize,
}

/// Stands in for the controller and the API tile: sends the beacon tile the
/// replayed votes, the aggregator duties and the aggregate reads, and reports
/// what the node made of them.
pub struct MockedPqTile {
    ticker: SlotTicker,
    votes: Vec<DueVote>,
    next_vote: usize,
    builder: VoteBuilder,
    writer: GossipWriter,
    api: ApiStandIn,
    report: Option<Report>,
    clock: Arc<ReplayClock>,
    warm_up: usize,
    following: bool,
    wake_at: Instant,
    outcome: Sender<Result<String, String>>,
}

impl MockedPqTile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ticker: SlotTicker,
        mut votes: Vec<DueVote>,
        builder: VoteBuilder,
        writer: GossipWriter,
        api: ApiStandIn,
        report: Report,
        clock: Arc<ReplayClock>,
        warm_up: usize,
        outcome: Sender<Result<String, String>>,
    ) -> Self {
        votes.sort_by_key(|vote| vote.at);
        Self {
            ticker,
            votes,
            next_vote: 0,
            builder,
            writer,
            api,
            report: Some(report),
            clock,
            warm_up,
            following: false,
            wake_at: Instant::now(),
            outcome,
        }
    }

    fn send_votes(&mut self, now: Nanos, adapter: &mut SpineAdapter<SilverSpine>) -> Option<Nanos> {
        let report = self.report.as_mut().expect("report until teardown");
        while let Some(due) = self.votes.get(self.next_vote).filter(|due| due.at <= now) {
            let (slot, position) = (due.slot, due.position);
            if position == 0 {
                adapter.produce(BeaconApiRequest::AttestationDataServed {
                    slot,
                    data_root: self.builder.data_root(slot),
                });
            }
            let validator = self.builder.validator(slot, position);
            let builder = &self.builder;
            let written = self.writer.send(
                slot,
                validator,
                |out| builder.write(slot, position, out),
                &mut adapter.producers,
            );
            report.on_written(slot, written + self.clock.skipped());
            self.next_vote += 1;
        }
        self.votes.get(self.next_vote).map(|due| due.at)
    }
}

impl Tile<SilverSpine> for MockedPqTile {
    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.writer.loop_start();
        let now = self.ticker.since_genesis();
        if !self.following {
            // The beacon tile drops gossip and API requests while syncing.
            adapter.produce(SyncUpdate::Following);
            self.api.send_duties(&mut adapter.producers);
            self.following = true;
        }
        let api = &mut self.api;
        adapter.consume(|response: BeaconApiResponse, _| api.on_response(response));
        let next_vote = self.send_votes(now, adapter);
        let next_read = self.api.send_reads(now, &mut adapter.producers);
        let report = self.report.as_mut().expect("report until teardown");
        report.consume(adapter, self.clock.skipped());

        let reads_answered = next_read.is_none() && self.api.all_answered();
        let drained =
            next_vote.is_none() && self.votes.last().is_none_or(|last| now >= last.at + DRAIN);
        if reads_answered && (report.merges_settled() || drained) {
            let report = self.report.take().expect("report until teardown");
            let _ = self.outcome.send(report.finish(self.warm_up));
            adapter.request_stop_scope();
            return;
        }
        let next = [next_vote, next_read].into_iter().flatten().min().unwrap_or(now + DRAIN);
        let mut wait = Duration::from_nanos(next.saturating_sub(now).0);
        if next_read.is_some() &&
            wait > Duration::from_millis(1) &&
            self.api.sent_reads_answered() &&
            report.can_skip_idle()
        {
            self.clock.idle_until(next);
            // The beacon advances the shared clock through its remaining
            // tick phases. Recheck the input deadline after it does so.
            wait = Duration::from_millis(1);
        }
        self.wake_at = Instant::now() + wait;
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        Some(self.wake_at)
    }
}
