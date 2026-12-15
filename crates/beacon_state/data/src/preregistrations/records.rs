use std::io::{self, Write};

use silver_ssz::ssz_view::{
    BUILDER_PREREGISTRATION_REQUEST_SIZE, BuilderPreregistrationRequestView,
    VALIDATOR_PREREGISTRATION_REQUEST_SIZE, VRF_NODE_SIZE, VRFNode,
    ValidatorPreregistrationRequestView, XMSS_PUBKEY_SIZE, XMSSPubkey,
};

use crate::{
    decompose::u64_le,
    merkle::{hash_fixed_bytes, merkleize, uint64_chunk},
    types::{B256, Epoch},
};

/// A binding of an XMSS key to the credentials its deposit must carry, held
/// until the epoch sweep after `expiry_epoch`, as the state stores it.
pub trait Preregistration: Copy + Default + PartialEq {
    const SSZ_SIZE: usize;

    fn from_ssz(ssz: &[u8]) -> Self;

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()>;

    fn hash_tree_root(&self) -> B256;

    fn pubkey(&self) -> &XMSSPubkey;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPreregistration {
    pub pubkey: XMSSPubkey,
    pub withdrawal_credentials: B256,
    pub vrf_root: VRFNode,
    pub expiry_epoch: Epoch,
}

impl Default for ValidatorPreregistration {
    fn default() -> Self {
        Self {
            pubkey: [0; XMSS_PUBKEY_SIZE],
            withdrawal_credentials: B256::default(),
            vrf_root: [0; VRF_NODE_SIZE],
            expiry_epoch: 0,
        }
    }
}

impl Preregistration for ValidatorPreregistration {
    const SSZ_SIZE: usize = VALIDATOR_PREREGISTRATION_REQUEST_SIZE + 8;
    fn from_ssz(s: &[u8]) -> Self {
        let request = s.first_chunk().unwrap();
        Self {
            pubkey: *ValidatorPreregistrationRequestView::pubkey(request),
            withdrawal_credentials: *ValidatorPreregistrationRequestView::withdrawal_credentials(
                request,
            ),
            vrf_root: *ValidatorPreregistrationRequestView::vrf_root(request),
            expiry_epoch: u64_le(s, VALIDATOR_PREREGISTRATION_REQUEST_SIZE),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.pubkey)?;
        w.write_all(&self.withdrawal_credentials)?;
        w.write_all(&self.vrf_root)?;
        w.write_all(&self.expiry_epoch.to_le_bytes())
    }

    fn hash_tree_root(&self) -> B256 {
        merkleize(&[
            hash_fixed_bytes(&self.pubkey),
            self.withdrawal_credentials,
            hash_fixed_bytes(&self.vrf_root),
            uint64_chunk(self.expiry_epoch),
        ])
    }

    #[inline]
    fn pubkey(&self) -> &XMSSPubkey {
        &self.pubkey
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderPreregistration {
    pub pubkey: XMSSPubkey,
    pub withdrawal_credentials: B256,
    pub expiry_epoch: Epoch,
}

impl Default for BuilderPreregistration {
    fn default() -> Self {
        Self {
            pubkey: [0; XMSS_PUBKEY_SIZE],
            withdrawal_credentials: B256::default(),
            expiry_epoch: 0,
        }
    }
}

impl Preregistration for BuilderPreregistration {
    const SSZ_SIZE: usize = BUILDER_PREREGISTRATION_REQUEST_SIZE + 8;
    fn from_ssz(s: &[u8]) -> Self {
        let request = s.first_chunk().unwrap();
        Self {
            pubkey: *BuilderPreregistrationRequestView::pubkey(request),
            withdrawal_credentials: *BuilderPreregistrationRequestView::withdrawal_credentials(
                request,
            ),

            expiry_epoch: u64_le(s, BUILDER_PREREGISTRATION_REQUEST_SIZE),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.pubkey)?;
        w.write_all(&self.withdrawal_credentials)?;
        w.write_all(&self.expiry_epoch.to_le_bytes())
    }

    fn hash_tree_root(&self) -> B256 {
        merkleize(&[
            hash_fixed_bytes(&self.pubkey),
            self.withdrawal_credentials,
            uint64_chunk(self.expiry_epoch),
        ])
    }

    #[inline]
    fn pubkey(&self) -> &XMSSPubkey {
        &self.pubkey
    }
}
