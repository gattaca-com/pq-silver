"""Regenerate the import fixtures after gen_genesis_epochs.py.

Pass the silver_leanvm test executable built by `just test` as the argument.
Set LEANVM_TEST_CORES to a comma-separated list of available CPU IDs.
"""

import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import cramjam
from eth_consensus_specs.pq import mainnet as spec
from eth_consensus_specs.test.helpers.attestations import get_valid_attestation
from eth_consensus_specs.test.helpers.block import build_empty_block, get_block_proof
from eth_consensus_specs.test.helpers.keys import pubkey_to_privkey
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block
from eth_consensus_specs.utils import stark

dest = Path(__file__).parent
genesis = bytes(cramjam.snappy.decompress_raw((dest / "genesis.ssz_snappy").read_bytes()))


def prove(records):
    with TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "signatures").write_bytes(b"".join(records))
        subprocess.run(
            [sys.argv[1], "--ignored", "--exact", "tests::generate_block_proof"],
            env={**os.environ, "LEANVM_FIXTURE_DIR": directory},
            check=True,
        )
        return (path / "proof").read_bytes()


def generate(name, changed):
    state = spec.BeaconState.decode_bytes(genesis)
    block = build_empty_block(spec, state, spec.Slot(2))
    attestation = get_valid_attestation(spec, state, index=0, signed=False)
    block.body.attestations.append(attestation)
    statements = spec.get_attestation_statements(state, attestation)
    signatures = bytes(get_block_proof(spec, state, [attestation]))
    assert stark.VerifyAggregates(statements, signatures)
    records = []
    for statement in statements:
        message = bytearray(statement.message)
        if changed:
            message[0] ^= 1
        for key in statement.pubkeys:
            signature = spec.xmss_sign(
                pubkey_to_privkey[key], 3 if changed else 2, spec.Bytes40(message)
            )
            records.append(bytes(key) + message + bytes(signature))
    proof = prove(records)
    block.body.proof = spec.AttestationProof(data=proof)

    # The pyspec only understands concatenated signatures. Check those while
    # signing both blocks so only Silver's proof gate rejects the changed one.
    check = stark.VerifyAggregates

    def check_block(claims, data):
        return bytes(data) == proof and check(claims, signatures)

    with patch.object(stark, "VerifyAggregates", check_block):
        signed = state_transition_and_sign_block(spec, state, block)
    (dest / name).write_bytes(bytes(cramjam.snappy.compress_raw(signed.encode_bytes())))
    print(name, len(records), len(proof), signed.message.hash_tree_root().hex())


generate("proved_block.ssz_snappy", False)
generate("changed_message_block.ssz_snappy", True)
