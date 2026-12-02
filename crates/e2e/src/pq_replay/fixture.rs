use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use silver_beacon_state_data::{Slot, SpecConfig};
use silver_common::ssz_view::{ATTESTATION_DATA_SIZE, XMSS_SIGNATURE_SIZE, XMSSSignature};
use silver_config::Network;

const CONFIG: &str = "config.yaml";
const STATE: &str = "state.ssz";
const VOTES: &str = "votes.bin";

/// A slot's committee in position order, each member with its signature of
/// `data`.
pub struct SlotVotes {
    pub slot: Slot,
    pub data: [u8; ATTESTATION_DATA_SIZE],
    pub votes: Vec<SignedVote>,
}

pub struct SignedVote {
    pub validator: u32,
    pub signature: XMSSSignature,
}

/// A devnet-shaped directory: the spec, an anchor state, and every replayed
/// slot's signed committee.
pub struct PqFixture {
    pub spec: SpecConfig,
    pub state: Vec<u8>,
    pub slots: Vec<SlotVotes>,
}

impl PqFixture {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let read = |name: &str| {
            let path = dir.join(name);
            fs::read(&path).map_err(|e| format!("{}: {e}; run `pq_fixtures synth`", path.display()))
        };
        let spec = Network::Devnet(PathBuf::from(dir)).spec().map_err(|e| e.to_string())?;
        Ok(Self { spec, state: read(STATE)?, slots: SlotVotes::decode_all(&read(VOTES)?)? })
    }

    pub fn write(dir: &Path, config: &str, state: &[u8], slots: &[SlotVotes]) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join(CONFIG), config)?;
        fs::write(dir.join(STATE), state)?;
        let mut votes = io::BufWriter::new(fs::File::create(dir.join(VOTES))?);
        for slot in slots {
            slot.encode(&mut votes)?;
        }
        votes.flush()
    }
}

const VOTE_SIZE: usize = 4 + XMSS_SIGNATURE_SIZE;
const HEADER_SIZE: usize = 8 + ATTESTATION_DATA_SIZE + 4;

impl SlotVotes {
    fn encode(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&self.slot.to_le_bytes())?;
        out.write_all(&self.data)?;
        out.write_all(&(self.votes.len() as u32).to_le_bytes())?;
        for vote in &self.votes {
            out.write_all(&vote.validator.to_le_bytes())?;
            out.write_all(&vote.signature)?;
        }
        Ok(())
    }

    fn decode_all(mut bytes: &[u8]) -> Result<Vec<Self>, String> {
        let mut slots = Vec::new();
        while !bytes.is_empty() {
            let (header, rest) =
                bytes.split_at_checked(HEADER_SIZE).ok_or("votes.bin: truncated slot header")?;
            let count = u32::from_le_bytes(header[HEADER_SIZE - 4..].try_into().unwrap()) as usize;
            let (records, rest) =
                rest.split_at_checked(count * VOTE_SIZE).ok_or("votes.bin: truncated votes")?;
            let votes = records
                .as_chunks::<VOTE_SIZE>()
                .0
                .iter()
                .map(|record| SignedVote {
                    validator: u32::from_le_bytes(record[..4].try_into().unwrap()),
                    signature: record[4..].try_into().unwrap(),
                })
                .collect();
            slots.push(Self {
                slot: u64::from_le_bytes(header[..8].try_into().unwrap()),
                data: header[8..8 + ATTESTATION_DATA_SIZE].try_into().unwrap(),
                votes,
            });
            bytes = rest;
        }
        Ok(slots)
    }
}
