//! The signed slot-zero block defined by the PQ spec's
//! create_signed_genesis_block.
use std::io;

use silver_beacon_state_data::{B256, SlotState, hash_tree_root_block_header};
use silver_common::{
    block_root_pq,
    ssz_hash_pq::EMPTY_EXECUTION_REQUESTS_PQ,
    ssz_view::{
        BEACON_BLOCK_FIXED, ETH1_DATA_SIZE, SIGNED_PQ_FIXED, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE,
    },
};
use silver_ssz::block_body::BeaconBlockBodyPq;

pub fn signed_genesis_block(state: &SlotState, state_root: B256) -> io::Result<Vec<u8>> {
    if state.slot != 0 {
        return Err(io::Error::other("genesis block requires a slot-zero state"));
    }
    let mut signed_bid = Vec::new();
    state.latest_execution_payload_bid.write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut signed_bid);
    let body = BeaconBlockBodyPq {
        randao_reveal: &[0; VRF_PROOF_SIZE],
        eth1_data: &[0; ETH1_DATA_SIZE],
        graffiti: &[0; 32],
        proposer_slashings: &[],
        attester_slashings: &[],
        attestations: &[],
        deposits: &[],
        signed_execution_payload_bid: &signed_bid,
        parent_execution_requests: &EMPTY_EXECUTION_REQUESTS_PQ,
        proof: &[],
    };
    let mut signed = vec![0; SIGNED_PQ_FIXED + BEACON_BLOCK_FIXED + body.ssz_len()];
    signed[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let message = &mut signed[SIGNED_PQ_FIXED..];
    message[48..80].copy_from_slice(&state_root);
    message[80..84].copy_from_slice(&(BEACON_BLOCK_FIXED as u32).to_le_bytes());
    body.encode(&mut message[BEACON_BLOCK_FIXED..]);

    let mut header = state.latest_block_header;
    header.state_root = state_root;
    if block_root_pq(&signed) != hash_tree_root_block_header(&header) {
        return Err(io::Error::other("PQ genesis block does not match the genesis state's header"));
    }
    Ok(signed)
}
