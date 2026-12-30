#![allow(dead_code)]

use ml_dsa::{Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use sha3::{Digest, Sha3_256};
use std::cell::RefCell;
use std::collections::BTreeMap;

pub const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

#[derive(Clone, Debug)]
pub struct MockBucket {
    pub bucket_id: [u8; 32],
    pub epoch: u64,
    pub owner_id: [u8; 32],
    pub beneficiary_id: [u8; 32],
    pub balance: u128,
    pub encumbered: u128,
    pub acceptance_expiry: u64,
    pub final_reclaim_height: u64,
    pub state: solid::chain_ctx::custody::BucketState,
}

#[derive(Clone, Debug)]
pub struct MockChain {
    pub height: u64,
    pub caller_tag: [u8; 32],
    pub contract_addr: [u8; 32],
    pub attached: Option<u128>,
    pub accepted: bool,
    pub slots: BTreeMap<[u8; 32], Vec<u8>>,
    pub buckets: BTreeMap<[u8; 32], MockBucket>,
    pub custody_free: u128,
    pub custody_burned: u128,
    pub emitted_total: u128,
}

impl Default for MockChain {
    fn default() -> Self {
        Self {
            height: 100,
            caller_tag: [0x42u8; 32],
            contract_addr: [0x34u8; 32],
            attached: None,
            accepted: false,
            slots: BTreeMap::new(),
            buckets: BTreeMap::new(),
            custody_free: 0,
            custody_burned: 0,
            emitted_total: 0,
        }
    }
}

thread_local! {
    pub static CHAIN: RefCell<MockChain> = RefCell::new(MockChain::default());
}

pub fn reset_chain() {
    CHAIN.with(|c| *c.borrow_mut() = MockChain::default());
}

pub fn set_height(h: u64) {
    CHAIN.with(|c| c.borrow_mut().height = h);
}

pub fn state_snapshot() -> MockChain {
    CHAIN.with(|c| c.borrow().clone())
}

pub fn call_contract(payload: Vec<u8>, attached: Option<u128>) -> Result<Vec<u8>, String> {
    let snap = CHAIN.with(|c| {
        let mut st = c.borrow_mut();
        let snap = st.clone();
        st.attached = attached;
        st.accepted = false;
        snap
    });
    let res = <crate::Frc134Settlement as Guest>::execute(payload);
    match res {
        Ok(out) => {
            let unaccepted = CHAIN.with(|c| {
                let st = c.borrow();
                st.attached.is_some() && !st.accepted
            });
            if unaccepted {
                CHAIN.with(|c| *c.borrow_mut() = snap);
                return Err("attached value not accepted".into());
            }
            Ok(out)
        }
        Err(e) => {
            CHAIN.with(|c| *c.borrow_mut() = snap);
            Err(e)
        }
    }
}

pub struct MockKp {
    pub sk_seed: [u8; 32],
    pub pubkey: Vec<u8>,
}

impl MockKp {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
        let pubkey = sk.verifying_key().encode().to_vec();
        Self { sk_seed: seed, pubkey }
    }

    pub fn sign(&self, digest: &[u8]) -> Vec<u8> {
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&self.sk_seed.into());
        let sig = sk
            .expanded_key()
            .sign_deterministic(digest, FORT_SIG_CONTEXT)
            .expect("sign_deterministic");
        sig.encode().to_vec()
    }

    pub fn pk_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(17 + self.pubkey.len());
        buf.extend_from_slice(b"fort:frc134:pk:v1:");
        buf.extend_from_slice(&self.pubkey);
        sha3(&buf)
    }
}

pub fn sha3(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(data);
    h.finalize().into()
}

pub trait Guest {
    fn execute(input: Vec<u8>) -> Result<Vec<u8>, String>;
}

pub mod solid {
    pub mod chain_ctx {
        pub mod context {
            pub fn block_height() -> u64 {
                crate::host_mock::CHAIN.with(|c| c.borrow().height)
            }
            pub fn caller_tag() -> Vec<u8> {
                crate::host_mock::CHAIN.with(|c| c.borrow().caller_tag.to_vec())
            }
            pub fn contract_address() -> Vec<u8> {
                crate::host_mock::CHAIN.with(|c| c.borrow().contract_addr.to_vec())
            }
            pub fn disclosed_value_le() -> Option<Vec<u8>> {
                crate::host_mock::CHAIN.with(|c| c.borrow().attached.map(|v| v.to_le_bytes().to_vec()))
            }
        }

        pub mod custody {
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub enum BucketState {
                Active,
                Draining,
                Closed,
            }

            #[derive(Clone, Debug)]
            pub struct BucketInfo {
                pub bucket_id: Vec<u8>,
                pub epoch: u64,
                pub owner_id: Vec<u8>,
                pub beneficiary_id: Vec<u8>,
                pub balance_le: Vec<u8>,
                pub encumbered_balance_le: Vec<u8>,
                pub acceptance_expiry: u64,
                pub final_reclaim_height: u64,
                pub state: BucketState,
            }

            pub struct RebalanceOp {
                pub bucket_id: Vec<u8>,
                pub is_expand: bool,
                pub delta_le: Vec<u8>,
                pub new_acceptance_expiry: Option<u64>,
            }

            pub struct SealedNoteEnvelope {
                pub spend_pk: Vec<u8>,
                pub blinding: Vec<u8>,
                pub kem_ciphertext: Vec<u8>,
                pub aead_ciphertext: Vec<u8>,
            }

            fn u128_from(b: &[u8]) -> Result<u128, String> {
                let arr: [u8; 16] = b.try_into().map_err(|_| "bad u128".to_string())?;
                Ok(u128::from_le_bytes(arr))
            }

            fn arr32(b: &[u8]) -> Result<[u8; 32], String> {
                b.try_into().map_err(|_| "bad 32".to_string())
            }

            pub fn accept_custody() -> Result<Vec<u8>, String> {
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let val = st.attached.ok_or_else(|| "no disclosed value".to_string())?;
                    if st.accepted {
                        return Err("already accepted".into());
                    }
                    st.accepted = true;
                    st.custody_free += val;
                    Ok(val.to_le_bytes().to_vec())
                })
            }

            pub fn burn_custody(val_le: &[u8]) -> Result<(), String> {
                let val = u128_from(val_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    if st.custody_free < val {
                        return Err("insufficient free custody".into());
                    }
                    st.custody_free -= val;
                    st.custody_burned += val;
                    Ok(())
                })
            }

            pub fn emit_sealed_output(val_le: &[u8], _env: &SealedNoteEnvelope) -> Result<Vec<u8>, String> {
                let val = u128_from(val_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    if st.custody_free < val {
                        return Err("insufficient free custody".into());
                    }
                    st.custody_free -= val;
                    st.emitted_total += val;
                    Ok(vec![0xE1u8; 32])
                })
            }

            pub fn reserve_bucket(
                bid: &[u8],
                oid: &[u8],
                ben: &[u8],
                amt_le: &[u8],
                exp: u64,
            ) -> Result<u64, String> {
                let b32 = arr32(bid)?;
                let o32 = arr32(oid)?;
                let ben32 = arr32(ben)?;
                let amt = u128_from(amt_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    if st.buckets.get(&b32).map(|b| b.state != BucketState::Closed).unwrap_or(false) {
                        return Err("bucket exists".into());
                    }
                    if st.custody_free < amt {
                        return Err("insufficient free custody".into());
                    }
                    st.custody_free -= amt;
                    let next_ep = st.buckets.get(&b32).map(|b| b.epoch + 1).unwrap_or(1);
                    st.buckets.insert(
                        b32,
                        crate::host_mock::MockBucket {
                            bucket_id: b32,
                            epoch: next_ep,
                            owner_id: o32,
                            beneficiary_id: ben32,
                            balance: amt,
                            encumbered: 0,
                            acceptance_expiry: exp,
                            final_reclaim_height: 0,
                            state: BucketState::Active,
                        },
                    );
                    Ok(next_ep)
                })
            }

            pub fn get_bucket(bid: &[u8]) -> Option<BucketInfo> {
                let b32 = arr32(bid).ok()?;
                crate::host_mock::CHAIN.with(|c| {
                    let st = c.borrow();
                    st.buckets.get(&b32).map(|b| BucketInfo {
                        bucket_id: b.bucket_id.to_vec(),
                        epoch: b.epoch,
                        owner_id: b.owner_id.to_vec(),
                        beneficiary_id: b.beneficiary_id.to_vec(),
                        balance_le: b.balance.to_le_bytes().to_vec(),
                        encumbered_balance_le: b.encumbered.to_le_bytes().to_vec(),
                        acceptance_expiry: b.acceptance_expiry,
                        final_reclaim_height: b.final_reclaim_height,
                        state: b.state,
                    })
                })
            }

            pub fn resize_bucket(bid: &[u8], new_amt_le: &[u8], new_exp: Option<u64>) -> Result<(), String> {
                let b32 = arr32(bid)?;
                let nbal = u128_from(new_amt_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let obal = st.buckets.get(&b32).ok_or("no bucket")?.balance;
                    if nbal > obal {
                        let d = nbal - obal;
                        if st.custody_free < d {
                            return Err("insufficient free custody".into());
                        }
                        st.custody_free -= d;
                    } else {
                        st.custody_free += obal - nbal;
                    }
                    let b = st.buckets.get_mut(&b32).unwrap();
                    b.balance = nbal;
                    if let Some(e) = new_exp {
                        b.acceptance_expiry = e;
                    }
                    Ok(())
                })
            }

            pub fn encumber_bucket(bid: &[u8], add_le: &[u8], final_h: u64) -> Result<(), String> {
                let b32 = arr32(bid)?;
                let add = u128_from(add_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    if b.encumbered + add > b.balance {
                        return Err("encumber > balance".into());
                    }
                    b.encumbered += add;
                    if final_h > b.final_reclaim_height {
                        b.final_reclaim_height = final_h;
                    }
                    Ok(())
                })
            }

            pub fn expire_encumbrance(bid: &[u8]) -> Result<Vec<u8>, String> {
                let b32 = arr32(bid)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let h = st.height;
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    if h < b.final_reclaim_height {
                        return Err("before final_reclaim_height".into());
                    }
                    let old = b.encumbered;
                    b.encumbered = 0;
                    Ok(old.to_le_bytes().to_vec())
                })
            }

            pub fn release_bucket_to_free(bid: &[u8], val_le: &[u8]) -> Result<(), String> {
                let b32 = arr32(bid)?;
                let val = u128_from(val_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    if b.balance - b.encumbered < val {
                        return Err("insufficient unencumbered balance".into());
                    }
                    b.balance -= val;
                    st.custody_free += val;
                    Ok(())
                })
            }

            pub fn close_bucket(bid: &[u8]) -> Result<(), String> {
                let b32 = arr32(bid)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    b.state = BucketState::Closed;
                    Ok(())
                })
            }

            pub fn burn_from_bucket(bid: &[u8], val_le: &[u8], fe_le: &[u8]) -> Result<(), String> {
                let b32 = arr32(bid)?;
                let val = u128_from(val_le)?;
                let fe = u128_from(fe_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    if b.balance < val || b.encumbered < fe {
                        return Err("burn_from_bucket underflow".into());
                    }
                    b.balance -= val;
                    b.encumbered -= fe;
                    st.custody_burned += val;
                    Ok(())
                })
            }

            pub fn payout_from_bucket_sealed(
                bid: &[u8],
                val_le: &[u8],
                fe_le: &[u8],
                _env: &SealedNoteEnvelope,
            ) -> Result<Vec<u8>, String> {
                let b32 = arr32(bid)?;
                let val = u128_from(val_le)?;
                let fe = u128_from(fe_le)?;
                crate::host_mock::CHAIN.with(|c| {
                    let mut st = c.borrow_mut();
                    let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                    if b.balance < val || b.encumbered < fe {
                        return Err("payout underflow".into());
                    }
                    b.balance -= val;
                    b.encumbered -= fe;
                    st.emitted_total += val;
                    Ok(vec![0xD0u8; 32])
                })
            }

            pub fn rebalance_buckets_batch(ops: &[RebalanceOp]) -> Result<(), String> {
                for op in ops {
                    let b32 = arr32(&op.bucket_id)?;
                    let delta = u128_from(&op.delta_le)?;
                    crate::host_mock::CHAIN.with(|c| -> Result<(), String> {
                        let mut st = c.borrow_mut();
                        if op.is_expand {
                            if st.custody_free < delta {
                                return Err("insufficient free custody".into());
                            }
                            st.custody_free -= delta;
                            let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                            b.balance += delta;
                            if let Some(e) = op.new_acceptance_expiry {
                                b.acceptance_expiry = e;
                            }
                        } else {
                            let b = st.buckets.get_mut(&b32).ok_or("no bucket")?;
                            if b.balance - b.encumbered < delta {
                                return Err("underflow".into());
                            }
                            b.balance -= delta;
                            if let Some(e) = op.new_acceptance_expiry {
                                b.acceptance_expiry = e;
                            }
                            st.custody_free += delta;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            }
        }
    }

    pub mod chain_state {
        pub mod slots {
            use super::super::super::sha3;

            pub fn mapping_slot(key: &[u8], base: &[u8; 32]) -> [u8; 32] {
                let mut buf = Vec::with_capacity(key.len() + 32);
                buf.extend_from_slice(key);
                buf.extend_from_slice(base);
                sha3(&buf)
            }

            pub fn load(slot: &[u8; 32]) -> Vec<u8> {
                crate::host_mock::CHAIN.with(|c| c.borrow().slots.get(slot).cloned().unwrap_or_default())
            }

            pub fn store(slot: &[u8; 32], val: &[u8]) {
                crate::host_mock::CHAIN.with(|c| {
                    c.borrow_mut().slots.insert(*slot, val.to_vec());
                });
            }

            pub fn load_bytes(slot: &[u8; 32]) -> Vec<u8> {
                load(slot)
            }

            pub fn store_bytes(slot: &[u8; 32], val: &[u8]) {
                store(slot, val);
            }

            pub fn emit_event(_ev: &[u8]) {}
        }
    }

    pub mod crypto_pq {
        pub mod primitives {
            use ml_dsa::{
                EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature as MlDsaSig,
                VerifyingKey as MlDsaVerifyingKey,
            };

            pub fn sha3256(data: &[u8]) -> Vec<u8> {
                crate::host_mock::sha3(data).to_vec()
            }

            pub fn mldsa65_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                let Ok(epk) = EncodedVerifyingKey::<MlDsa65>::try_from(pk) else {
                    return false;
                };
                let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&epk);
                let Ok(esig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
                    return false;
                };
                let Some(parsed_sig) = MlDsaSig::<MlDsa65>::decode(&esig) else {
                    return false;
                };
                vk.verify_with_context(msg, crate::host_mock::FORT_SIG_CONTEXT, &parsed_sig)
            }
        }
    }
}
