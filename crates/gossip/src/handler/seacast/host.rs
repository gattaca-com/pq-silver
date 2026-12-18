//! The node's host: the groups it admits, the slot clock, timers, and what the
//! node hands back to be done after a call.

use std::{cmp::Ordering, collections::BinaryHeap};

use seacast_core::{
    Bytes32, DecodeJob, GroupId, NodeId, PeerId, PenaltyReason, RuntimeEnv, Shape, TimerEvent,
    Timestamp, ValidationResult,
};
use seacast_gossipsub::PayloadHost;
use silver_common::ticker::MAXIMUM_GOSSIP_CLOCK_DISPARITY;

use super::{store::Buf, woof::TRACKED_SLOTS};

const ACCEPTED: usize = 256;
const BLOCKS: usize = 64;

/// The application's word on a group's header, which is the group's level 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Level1 {
    /// Asked, or not yet tellable.
    Pending,
    Passed,
    /// Not wanted, and no fault of a sender.
    Ignored,
    Rejected,
}

/// The slot and the aggregator of an aggregate in EIP-8529's messages.
pub(super) type Seat = (u64, u64);
pub(super) const NO_SEAT: Seat = (u64::MAX, u64::MAX);

/// The domain, as a stand-in: the bid commits no descriptor yet, so the first
/// groups seen in a slot are taken as authentic, as Prysm's interim authority
/// takes them. A chunk's slot is held to its block's where the block is known.
/// A group's slot is the wall slot at its first chunk. Whether the body is a
/// block's payload is Beacon State's to say, of the envelope decoded.
pub(super) struct Host {
    /// The groups admitted, newest last written, each with its slot.
    accepted: [(GroupId, u64); ACCEPTED],
    next_accepted: usize,
    /// The blocks Beacon State announced, newest last written, each with its
    /// slot.
    blocks: [(Bytes32, u64); BLOCKS],
    next_block: usize,
    /// Groups admitted in one slot of our clock.
    groups_per_slot: usize,
    node_ids: Vec<NodeId>,
    pub(super) wall_slot: u64,
    /// Every group may be asked for, admitted or not.
    pub(super) any_group: bool,
    /// A group is authentic by the application's word on its header, in
    /// place of the first groups of a slot being taken as such.
    pub(super) by_header: bool,
    /// The groups whose header went to the application, newest last written,
    /// each with its slot, the word on it and its aggregate's seat.
    headers: [(GroupId, u64, Level1, Seat); ACCEPTED],
    next_header: usize,
    /// The groups whose header is to go to the application.
    pub(super) to_check: Vec<GroupId>,
    /// The start of `wall_slot` on the node's clock, and a slot's length.
    pub(super) slot_start: Timestamp,
    pub(super) slot_secs: f64,
    /// Whole slots a group is kept after its own. Where any, it is kept past
    /// the last by the disparity of the clocks.
    pub(super) kept: u64,
    /// The slot the assemblies were last freed up to (`first_kept`).
    pub(super) expired: u64,
}

impl Host {
    pub(super) fn new(max_peers: usize, groups_per_slot: usize) -> Self {
        Self {
            accepted: [(GroupId::default(), u64::MAX); ACCEPTED],
            next_accepted: 0,
            blocks: [([0; 32], u64::MAX); BLOCKS],
            next_block: 0,
            groups_per_slot,
            node_ids: vec![[0; 32]; max_peers],
            wall_slot: 0,
            any_group: false,
            by_header: false,
            headers: [(GroupId::default(), u64::MAX, Level1::Pending, NO_SEAT); ACCEPTED],
            next_header: 0,
            to_check: Vec::with_capacity(ACCEPTED),
            slot_start: 0.0,
            slot_secs: 0.0,
            kept: 0,
            expired: 0,
        }
    }

    pub(super) fn set_node_id(&mut self, peer: PeerId, id: NodeId) {
        if let Some(slot) = self.node_ids.get_mut(peer as usize) {
            *slot = id;
        }
    }

    pub(super) fn note_block(&mut self, root: Bytes32, slot: u64) {
        if self.block_slot(&root).is_none() {
            self.blocks[self.next_block] = (root, slot);
            self.next_block = (self.next_block + 1) % BLOCKS;
        }
    }

    pub(super) fn block_slot(&self, root: &[u8]) -> Option<u64> {
        self.blocks.iter().find(|(r, slot)| r == root && *slot != u64::MAX).map(|b| b.1)
    }

    /// How long a group is kept past the end of its slot.
    fn kept_secs(&self) -> f64 {
        match self.kept {
            0 => 0.0,
            kept => kept as f64 * self.slot_secs + MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_secs_f64(),
        }
    }

    /// The first slot whose groups are not past their deadline at `now`.
    pub(super) fn first_kept(&self, now: Timestamp) -> u64 {
        if self.slot_secs <= 0.0 {
            return 0;
        }
        let slots = ((now - self.slot_start - self.kept_secs()) / self.slot_secs).floor();
        (self.wall_slot as f64 + slots).max(0.0) as u64
    }

    /// EIP-8529 IGNOREs a message about an aggregate of `slot` outside its
    /// tracking window: from the slot's start to the end of slot
    /// `slot + TRACKED_SLOTS`, each widened by the disparity of the clocks.
    /// `Some`: outside, and which side. Before the clock is read, inside.
    pub(super) fn untracked(&self, slot: u64, now: Timestamp) -> Option<&'static str> {
        if self.slot_secs <= 0.0 {
            return None;
        }
        let disparity = MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_secs_f64();
        let start = self.slot_start + (slot as f64 - self.wall_slot as f64) * self.slot_secs;
        if now + disparity < start {
            return Some("future slot");
        }
        let end = start + (1 + TRACKED_SLOTS) as f64 * self.slot_secs + disparity;
        (now > end).then_some("window ended")
    }

    fn slot_of(&self, group: &GroupId) -> Option<u64> {
        self.accepted.iter().find(|(g, slot)| g == group && *slot != u64::MAX).map(|a| a.1)
    }

    /// Admits `group` in the wall slot. Our own group is admitted whatever
    /// the slot holds.
    pub(super) fn admit(&mut self, group: GroupId) {
        if self.slot_of(&group).is_none() {
            self.accepted[self.next_accepted] = (group, self.wall_slot);
            self.next_accepted = (self.next_accepted + 1) % ACCEPTED;
        }
    }
}

impl Host {
    pub(super) fn level1(&self, group: &GroupId) -> Option<Level1> {
        self.headers.iter().find(|h| h.0 == *group && h.1 != u64::MAX).map(|h| h.2)
    }

    /// A group other than `group` passed with the header of an aggregate of
    /// `seat`. EIP-8529: a node holds the header of one aggregate of a slot
    /// and aggregator, the first valid one, and takes nothing of another.
    pub(super) fn seated(&self, seat: Seat, group: &GroupId) -> bool {
        let other = |h: &(GroupId, u64, Level1, Seat)| {
            h.3 == seat && h.2 == Level1::Passed && h.0 != *group
        };
        seat != NO_SEAT && self.headers.iter().any(other)
    }

    /// The application's word on the header of `group`, whose aggregate is
    /// of `seat`. Passed, the group is admitted.
    pub(super) fn set_level1(&mut self, group: GroupId, word: Level1, seat: Seat) {
        if word == Level1::Passed {
            self.admit(group);
        }
        let held = self.headers.iter_mut().find(|h| h.0 == group && h.1 != u64::MAX);
        match held {
            Some(header) => (header.2, header.3) = (word, seat),
            None => {
                self.headers[self.next_header] = (group, self.wall_slot, word, seat);
                self.next_header = (self.next_header + 1) % ACCEPTED;
            }
        }
    }

    pub(super) fn forget_rejected_header(&mut self, group: GroupId) {
        if let Some(h) = self.headers.iter_mut().find(|h| h.0 == group && h.1 != u64::MAX) {
            h.1 = u64::MAX;
        }
    }

    /// Level 1 of a group whose header the application tells of: `Defer`
    /// until its word, and the header goes to it at the group's first chunk.
    fn authenticate_by_header(&mut self, group: &GroupId) -> ValidationResult {
        match self.level1(group) {
            Some(Level1::Passed) => return ValidationResult::Accept,
            Some(Level1::Pending) => return ValidationResult::Defer,
            Some(Level1::Ignored) => return ValidationResult::Ignore,
            Some(Level1::Rejected) => return ValidationResult::Reject,
            None => {}
        }
        // A header the application rejected leaves its place in the slot.
        let slot = self.wall_slot;
        let of_slot = |h: &&(GroupId, u64, Level1, Seat)| h.1 == slot && h.2 != Level1::Rejected;
        if self.headers.iter().filter(of_slot).count() >= self.groups_per_slot ||
            self.to_check.len() == self.to_check.capacity()
        {
            return ValidationResult::Ignore;
        }
        self.set_level1(*group, Level1::Pending, NO_SEAT);
        self.to_check.push(*group);
        ValidationResult::Defer
    }
}

impl PayloadHost for Host {
    fn authenticate(
        &mut self,
        group: &GroupId,
        _header_id: &Bytes32,
        _context: &[u8],
    ) -> ValidationResult {
        if self.by_header {
            return self.authenticate_by_header(group);
        }
        if self.slot_of(group).is_some() {
            return ValidationResult::Accept;
        }
        let slot = self.wall_slot;
        // No fault of the sender: two peers that disagree prove nothing.
        if self.accepted.iter().filter(|a| a.1 == slot).count() >= self.groups_per_slot {
            return ValidationResult::Ignore;
        }
        self.admit(*group);
        ValidationResult::Accept
    }

    /// Whether the node can ask from an offer alone or needs the group admitted
    /// first.
    fn authenticable(&self, group: &GroupId) -> bool {
        self.any_group || self.slot_of(group).is_some()
    }

    fn authentication_pending(&self, group: &GroupId) -> bool {
        self.by_header && matches!(self.level1(group), None | Some(Level1::Pending))
    }

    /// The end of the group's slot and of what it is kept after, when its
    /// assembly is freed.
    fn deadline(&self, group: &GroupId, _context: &[u8]) -> Option<Timestamp> {
        let slot = self.slot_of(group).unwrap_or(self.wall_slot);
        let slots = (slot + 1) as f64 - self.wall_slot as f64;
        Some(self.slot_start + slots * self.slot_secs + self.kept_secs())
    }

    fn node_id(&self, peer: PeerId) -> NodeId {
        self.node_ids.get(peer as usize).copied().unwrap_or_default()
    }
}

struct Timer {
    due: Timestamp,
    seq: u64,
    event: TimerEvent,
}

impl PartialEq for Timer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Timer {}

impl PartialOrd for Timer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Earliest first out of a max-heap, in the order scheduled among equals.
impl Ord for Timer {
    fn cmp(&self, other: &Self) -> Ordering {
        other.due.total_cmp(&self.due).then(other.seq.cmp(&self.seq))
    }
}

pub(super) struct Env {
    pub(super) now: Timestamp,
    timers: BinaryHeap<Timer>,
    seq: u64,
    /// Peers the node has something to send to.
    pub(super) to_write: Vec<PeerId>,
    pub(super) to_decode: Vec<(GroupId, Shape)>,
    pub(super) delivered: Vec<(GroupId, Buf)>,
    pub(super) penalties: Vec<(PeerId, PenaltyReason)>,
}

impl Env {
    pub(super) fn new() -> Self {
        Self {
            now: 0.0,
            timers: BinaryHeap::with_capacity(4096),
            seq: 0,
            to_write: Vec::with_capacity(256),
            to_decode: Vec::with_capacity(16),
            delivered: Vec::with_capacity(16),
            penalties: Vec::with_capacity(64),
        }
    }

    pub(super) fn pop_due(&mut self) -> Option<TimerEvent> {
        (self.timers.peek()?.due <= self.now).then(|| self.timers.pop().unwrap().event)
    }
}

impl RuntimeEnv<Buf> for Env {
    fn now(&self) -> Timestamp {
        self.now
    }

    fn schedule_after(&mut self, delay: f64, event: TimerEvent) {
        self.seq += 1;
        self.timers.push(Timer { due: self.now + delay, seq: self.seq, event });
    }

    fn wake_writer(&mut self, peer: PeerId) {
        if !self.to_write.contains(&peer) {
            self.to_write.push(peer);
        }
    }

    /// Level 2 runs in place in the store, after the node's call returns: the
    /// job's chunks are the assembly's.
    fn start_decode(&mut self, group: GroupId, job: DecodeJob<'_, Buf>) {
        self.to_decode.push((group, *job.shape));
    }

    fn deliver(&mut self, group: GroupId, object: Buf) {
        self.delivered.push((group, object));
    }

    fn penalise(&mut self, peer: PeerId, reason: PenaltyReason) {
        self.penalties.push((peer, reason));
    }
}
