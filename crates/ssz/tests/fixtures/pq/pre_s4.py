"""Print the pq mainnet pyspec with only the pre-S4 wire sizes restored.

The layout and hashing code comes from consensus-specs pq at 4aa9b2e5d.
The prover still uses 32-byte keys, 2,404-byte signatures and the old VRF.
Silver also retains the 512-member PTC until S4.
"""

from pathlib import Path

from eth_consensus_specs.pq import mainnet

source = Path(mainnet.__file__).read_text()
for native, compatible in [
    ("VRF_TREE_DEPTH = Uint64(32)", "VRF_TREE_DEPTH = Uint64(31)"),
    ("PTC_SIZE_PQ = Uint64(32)", "PTC_SIZE_PQ = Uint64(512)"),
    ("XMSS_SIGNATURE_SIZE = Uint64(2264)", "XMSS_SIGNATURE_SIZE = Uint64(2404)"),
    ("class VRFProof(Vector[Bytes40])", "class VRFProof(Vector[Bytes32])"),
    ("class VRFRoot(Bytes40)", "class VRFRoot(Bytes32)"),
    ("class XMSSPubkey(Bytes40)", "class XMSSPubkey(Bytes32)"),
]:
    if source.count(native) != 1:
        raise ValueError(f"unexpected pq mainnet pyspec at {native}")
    source = source.replace(native, compatible)
print(source, end="")
