use std::collections::VecDeque;

use silver_common::{LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, routes::GossipPin};

/// The pin holds the reader's tail, so the bytes stay readable until the
/// tcache's lag eviction drops it.
pub(super) struct ParkedSlashing {
    pub(super) msg: NewGossipMsg,
    pub(super) pin: GossipPin,
}

impl ParkedSlashing {
    pub(super) fn log_lost(&self, reason: &'static str) {
        silver_log::warn!(
            msg_hash = ?self.msg.msg_hash,
            p2p_peer = ?self.msg.stream_id.peer(),
            reason,
            since_receipt = %self.msg.recv_ts.elapsed(),
            "PQ attester slashing lost"
        );
    }
}

#[derive(Default)]
pub(super) struct ParkedSlashings(VecDeque<ParkedSlashing>);

impl ParkedSlashings {
    const CAPACITY: usize = 16;

    /// When full, hands back the newest entry of the peer holding the most,
    /// or the arrival itself when its own peer holds the most.
    pub(super) fn park(&mut self, slashing: ParkedSlashing) -> Option<ParkedSlashing> {
        debug_assert_ne!(slashing.msg.stream_id, LOCAL_GOSSIP_STREAM_ID);
        let mut dropped = None;
        if self.0.len() == Self::CAPACITY {
            let held = |peer| self.0.iter().filter(|s| s.msg.stream_id.peer() == peer).count();
            let (newest, most) = (self.0.iter().enumerate())
                .map(|(i, s)| (i, held(s.msg.stream_id.peer())))
                .max_by_key(|&(_, held)| held)
                .expect("a full queue");
            if held(slashing.msg.stream_id.peer()) >= most {
                return Some(slashing);
            }
            dropped = self.0.remove(newest);
        }
        self.0.push_back(slashing);
        dropped
    }

    pub(super) fn pop_front(&mut self) -> Option<ParkedSlashing> {
        self.0.pop_front()
    }
}
