// Copyright (C) 2024-2026 PDG Global Limited (Hong Kong)
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This file is part of rChat.
//
// rChat is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// rChat is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with rChat.  If not, see <https://www.gnu.org/licenses/>.

//! On-device session store (spec §18.3): sealed, versioned, identity-bound
//! records written through a synchronous `StateSink`.

use crate::crypto::RatchetSnapshotV1;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const RECORD_MAGIC: &[u8; 4] = b"RCS1";
/// 9 since Task 14b fix round 0: the timer also carries whether the peer
/// acknowledged our change and the latest carrier's id (ruling R32). 8,
/// Task 14b: peer records carry the contact's disappearing timer
/// (protocol v3 §I.2). 7, Task 10 fix round 2: the steady unheard
/// count (R26). 6, Task 9 fix round 2: the last acted-on knock hour (N-2). 5, fix round 1: session snapshots carry the blind-asking
/// clock and the last identity fallback (R20) in place of 4's blind-ask
/// timeout count (4 added the blinded mark and a pending session-init's
/// origin; 3, Task 7, the pair secret and epoch; 2, Task 4, the
/// session-init state). An older record is refused
/// (`RestoreError::Version`), never migrated: there were no users before v3.
pub const RECORD_VERSION: u8 = 9;
pub const KIND_META: u8 = 1;
pub const KIND_PEER: u8 = 2;
pub const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;
pub const META_KEY: &str = "meta";

pub trait StateSink: Send + Sync {
    /// Durably replace (or, when `sealed` is empty, delete) one record.
    fn write(&self, record_key: &str, sealed: &[u8]) -> Result<(), String>;
}

/// Why a stored record was discarded (the `reason` of
/// `StatusEvent::StateRestoreFailed`, spec §18.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreError {
    Tag = 1,
    Version = 2,
    Parse = 3,
    TooLarge = 4,
}

#[derive(Serialize, Deserialize)]
pub struct CircuitV1 {
    pub circuit_id: [u8; 16],
    pub target_circuit_id: [u8; 16],
    pub token: [u8; 32],
}

/// The token authenticates the circuit: wiped when the record goes.
impl Drop for CircuitV1 {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// A 32-byte secret in a record, wiped when the record goes.
#[derive(Serialize, Deserialize)]
pub struct Secret32(pub [u8; 32]);

impl Drop for Secret32 {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// `ChatSession::init_out` (§A.4): the initiator's session-init until the
/// peer's first reply. No secret: `ct` and `sent_payload` went on the wire,
/// `confirm` is a MAC over `ct`.
#[derive(Serialize, Deserialize)]
pub struct InitOutV1 {
    pub ct: Vec<u8>,
    pub confirm: [u8; 32],
    /// The sealed init, once built (`sent_id` is its message id).
    pub sent_id: Option<[u8; 16]>,
    pub sent_payload: Vec<u8>,
}

/// A responder's wait for session-init (§A.3), so a restart can still open
/// the init. The KEM ephemeral is kept as its 64-byte seed (R4).
#[derive(Serialize, Deserialize)]
pub struct PendingInitV1 {
    pub kem_seed: Vec<u8>,
    pub ek_r: [u8; 32],
    pub i_ek: [u8; 32],
    pub peer_ak: [u8; 32],
    pub circuit: CircuitV1,
    pub expires_at_unix: u64,
    /// When the circuit was set up: the wait never outlives the relay's
    /// offline queue (72 h) from then (ruling R8).
    pub created_at_unix: u64,
    /// The pair came from a blind match: its PS is kept at install (R14).
    pub blind: bool,
}

/// The ephemeral secrets are wiped when the record goes.
impl Drop for PendingInitV1 {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.kem_seed);
        zeroize::Zeroize::zeroize(&mut self.ek_r);
    }
}

#[derive(Serialize, Deserialize)]
pub struct SessionSnapshotV2 {
    pub ratchet: RatchetSnapshotV1,
    pub is_established: bool,
    pub is_initiator: bool,
    pub needs_hello_sync: bool,
    pub circuit: Option<CircuitV1>,
    pub replaced_established: bool,
    /// `ChatSession::peer_notice_heard`.
    pub peer_notice_heard: bool,
    /// `ChatSession::reset_since_unix`.
    pub reset_since_unix: Option<u64>,
    pub peer_ak: [u8; 32],
    pub created_at_unix: u64,
    /// `ChatSession::reported_lost`: (id, last reason, made eligible).
    pub reported_lost: Vec<([u8; 16], u8, bool)>,
    /// `ChatSession::session_binding` (D45, v3 domain): a hash of SK, not SK.
    pub session_binding: [u8; 32],
    /// `ChatSession::init_out` (§A.4).
    pub init_out: Option<InitOutV1>,
    /// The pair secret PS (§C.1); `None` for a session without a ratchet.
    pub pair_secret: Option<Secret32>,
    /// The pair epoch (§C.1).
    pub pair_epoch: crate::pairing::PairEpoch,
    /// `ChatSession::blinded` (§C.2): never resumed by id.
    pub blinded: bool,
    /// `ChatSession::blind_since_unix` (R20).
    pub blind_since_unix: Option<u64>,
    /// `ChatSession::last_identity_fallback_unix` (R20): when the last identity
    /// re-pair completed.
    pub last_identity_fallback_unix: Option<u64>,
}

#[derive(Serialize, Deserialize)]
pub struct RetiredSnapshotV1 {
    pub ratchet: RatchetSnapshotV1,
    pub retired_at_unix: u64,
    pub decrypts: u32,
    /// Agreement key of the bundle the retired session was made from.
    pub peer_ak: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SentIdV1 {
    pub id: [u8; 16],
    pub sent_at_unix: u64,
    pub delivered: bool,
    pub pin_ak: [u8; 32],
    pub pin_version: u32,
    pub resent: bool,
}

/// One contact's record. No `Drop`: its nested snapshots wipe themselves,
/// and callers move fields out of it (F3). `lost_unstored_ids` holds the
/// reason-2 ids (F4).
#[derive(Serialize, Deserialize, Default)]
pub struct PeerRecordV2 {
    pub peer_ik: [u8; 32],
    pub session: Option<SessionSnapshotV2>,
    pub retired: Option<RetiredSnapshotV1>,
    pub sent_ids: Vec<SentIdV1>,
    pub received_ids: Vec<[u8; 16]>,
    pub seen_ids: Vec<[u8; 16]>,
    pub owed_receipts: Vec<(u8, [u8; 16])>,
    pub delivered_unstored: Vec<[u8; 16]>,
    pub pending_send_ids: Vec<[u8; 16]>,
    pub undecryptable_ids: Vec<[u8; 16]>,
    pub lost_unstored_ids: Vec<[u8; 16]>,
    /// Lost ids already reported (reason 2) with the report's unix time,
    /// awaiting a same-id resend (72 h at most).
    pub lost_reported: Vec<([u8; 16], u64)>,
    pub notice_due: bool,
    /// Flags of the notice still owed (`FLAG_NO_PRIOR_SESSION` or 0).
    pub notice_flags: u8,
    pub auto_resends_unix: Vec<u64>,
    /// A session-init still awaited from the peer (§A.3).
    pub pending_init: Option<PendingInitV1>,
    /// Issue hour and digest of the last knock from this contact that was
    /// acted on (fix round 2 N-2): an older knock, or that same knock, is
    /// ignored, also after a restart, so a replay cannot force another
    /// identity ask.
    pub last_knock: Option<(u64, [u8; 32])>,
    /// Steady slots sent to this contact since anything from it last
    /// decrypted (R23/R26), so a relaunch cannot reset the liveness gate
    /// and widen the gap past the receiver's skip limit.
    pub steady_unheard: u32,
    /// The contact's disappearing timer (§I.2), when one was ever set.
    pub timer: Option<TimerV1>,
}

/// A contact's disappearing timer: the value, when it was changed and
/// whether this device changed it (the tie-break needs who, §I.2).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerV1 {
    pub secs: u32,
    pub changed_at_ms: u64,
    pub by_me: bool,
    /// The peer's delivered receipt for our change came back (R32).
    pub acked: bool,
    /// The latest `0x09` carrying this state.
    pub out_id: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct HeldV1 {
    pub sender_ik: [u8; 32],
    pub message_id: [u8; 16],
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct MetaRecordV1 {
    pub pending_closes: Vec<[u8; 16]>,
    pub unanswered_asks: Vec<[u8; 32]>,
    pub held: Vec<HeldV1>,
}

/// Serialise a record body straight into a wiped buffer. The buffer is
/// sized up front, so serialising never reallocates and leaves no unwiped
/// copy of the secrets behind.
pub fn encode_body<T: Serialize>(value: &T) -> bincode::Result<Zeroizing<Vec<u8>>> {
    let len = usize::try_from(bincode::serialized_size(value)?)
        .map_err(|e| Box::new(bincode::ErrorKind::Custom(e.to_string())))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(len));
    bincode::serialize_into(&mut *buf, value)?;
    Ok(buf)
}

const HEADER_LEN: usize = 4 + 1 + 1 + 8 + 24;
/// Bytes a sealed record adds to its body: the header and the AEAD tag.
pub const SEAL_OVERHEAD: usize = HEADER_LEN + 16;

pub struct StateKeys {
    state_key: Zeroizing<[u8; 32]>,
}

impl StateKeys {
    pub fn new(state_key: [u8; 32]) -> Self {
        Self {
            state_key: Zeroizing::new(state_key),
        }
    }

    pub fn record_key_for(&self, peer_ik: &[u8; 32]) -> String {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&*self.state_key)
            .expect("any key length");
        mac.update(b"rchat/state-record/v1\0");
        mac.update(peer_ik);
        hex::encode(&mac.finalize().into_bytes()[..16])
    }

    fn aead(&self, our_ik: &[u8; 32]) -> XChaCha20Poly1305 {
        let hk = hkdf::Hkdf::<Sha256>::new(Some(b"rchat/state-seal/v1"), &*self.state_key);
        let mut k = Zeroizing::new([0u8; 32]);
        hk.expand(our_ik, &mut *k).expect("32 bytes");
        XChaCha20Poly1305::new((&*k).into())
    }

    fn aad(our_ik: &[u8; 32], record_key: &str, version: u8, kind: u8, counter: u64) -> Vec<u8> {
        let mut aad = Vec::with_capacity(4 + 2 + 8 + 32 + record_key.len());
        aad.extend_from_slice(RECORD_MAGIC);
        aad.push(version);
        aad.push(kind);
        aad.extend_from_slice(&counter.to_be_bytes());
        aad.extend_from_slice(our_ik);
        aad.extend_from_slice(record_key.as_bytes());
        aad
    }

    /// Seal `body` (the caller owns and wipes it; see `encode_body`).
    pub fn seal(
        &self,
        our_ik: &[u8; 32],
        record_key: &str,
        kind: u8,
        counter: u64,
        body: &[u8],
    ) -> Vec<u8> {
        self.seal_versioned(our_ik, record_key, RECORD_VERSION, kind, counter, body)
    }

    /// Tests: a record sealed under another format version (a version-1
    /// record from before protocol v3).
    #[cfg(test)]
    pub(crate) fn seal_as_version(
        &self,
        our_ik: &[u8; 32],
        record_key: &str,
        version: u8,
        kind: u8,
        counter: u64,
        body: &[u8],
    ) -> Vec<u8> {
        self.seal_versioned(our_ik, record_key, version, kind, counter, body)
    }

    fn seal_versioned(
        &self,
        our_ik: &[u8; 32],
        record_key: &str,
        version: u8,
        kind: u8,
        counter: u64,
        body: &[u8],
    ) -> Vec<u8> {
        debug_assert!(kind == KIND_META || kind == KIND_PEER);
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let aad = Self::aad(our_ik, record_key, version, kind, counter);
        let ct = self
            .aead(our_ik)
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            )
            .expect("XChaCha20-Poly1305 encrypt cannot fail");
        let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
        out.extend_from_slice(RECORD_MAGIC);
        out.push(version);
        out.push(kind);
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Open a sealed record; the plaintext comes back in a wiped buffer.
    pub fn open(
        &self,
        our_ik: &[u8; 32],
        record_key: &str,
        sealed: &[u8],
    ) -> Result<(u8, u64, Zeroizing<Vec<u8>>), RestoreError> {
        if sealed.len() > MAX_RECORD_BYTES {
            return Err(RestoreError::TooLarge);
        }
        if sealed.len() < HEADER_LEN + 16 || &sealed[..4] != RECORD_MAGIC {
            return Err(RestoreError::Parse);
        }
        let (version, kind) = (sealed[4], sealed[5]);
        if version != RECORD_VERSION {
            return Err(RestoreError::Version);
        }
        if kind != KIND_META && kind != KIND_PEER {
            return Err(RestoreError::Parse);
        }
        let counter = u64::from_be_bytes(sealed[6..14].try_into().expect("8 bytes"));
        let aad = Self::aad(our_ik, record_key, version, kind, counter);
        let plain = self
            .aead(our_ik)
            .decrypt(
                XNonce::from_slice(&sealed[14..38]),
                Payload {
                    msg: &sealed[HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| RestoreError::Tag)?;
        Ok((kind, counter, Zeroizing::new(plain)))
    }
}

pub fn is_valid_record_key(k: &str) -> bool {
    k == META_KEY || (k.len() == 32 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// What [`reseal_record`] did with one stored record (fix #3, the Android
/// state-key rotation): the outcome tells the caller whether it holds new
/// sealed bytes or a stale-named duplicate of an already-migrated record.
#[derive(Debug)]
pub enum ResealOutcome {
    /// Opened under the old key and re-sealed under the new one: the record's
    /// name under the new key (the meta record keeps `meta`) and the RCS1
    /// sealed bytes, same kind, version and counter.
    Resealed { record_key: String, sealed: Vec<u8> },
    /// Already opened under the new key (an interrupted earlier rotation):
    /// `record_key` is the name the record is valid under, which equals
    /// `record_key_in` (the AAD binds the name). The caller drops the
    /// stale-named duplicate file.
    AlreadyNewKey { record_key: String },
}

/// Re-seal one stored record under a new state key: open `record_key_in`'s
/// record with `old_key`, seal the same kind and counter under `new_key` and
/// derive the record's new name, which is HMAC(state_key, peer_ik) and so
/// changes with the key (the core owns the record format; the app cannot
/// re-derive the name). A record that already opens under `new_key` is
/// reported as [`ResealOutcome::AlreadyNewKey`], so a rotation interrupted
/// between writing the new file and deleting the old one resumes cleanly.
/// Any other failure is the record's [`RestoreError`] and the caller leaves
/// the file alone (it then fails closed at import, as today). With
/// `old_key == new_key` the call is an authentication check: it succeeds
/// exactly when the record opens under that key.
pub fn reseal_record(
    our_ik: &[u8; 32],
    old_key: &[u8; 32],
    new_key: &[u8; 32],
    record_key_in: &str,
    sealed: &[u8],
) -> Result<ResealOutcome, RestoreError> {
    let old = StateKeys::new(*old_key);
    match old.open(our_ik, record_key_in, sealed) {
        Ok((kind, counter, body)) => {
            let new = StateKeys::new(*new_key);
            let record_key = record_key_under(&new, kind, &body)?;
            let sealed = new.seal(our_ik, &record_key, kind, counter, &body);
            Ok(ResealOutcome::Resealed { record_key, sealed })
        }
        // Only an old-generation record that simply doesn't open (a wrong
        // name, a tampered blob) may already be sealed under the new key.
        Err(RestoreError::Tag) if old_key != new_key => {
            let new = StateKeys::new(*new_key);
            match new.open(our_ik, record_key_in, sealed) {
                Ok(_) => Ok(ResealOutcome::AlreadyNewKey {
                    record_key: record_key_in.to_string(),
                }),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// The record's file name under `keys`: `meta` for the meta record, else
/// HMAC-derived from the peer identity carried in the (opened) body.
fn record_key_under(keys: &StateKeys, kind: u8, body: &[u8]) -> Result<String, RestoreError> {
    if kind == KIND_META {
        return Ok(META_KEY.to_string());
    }
    let rec: PeerRecordV2 = bincode::deserialize(body).map_err(|_| RestoreError::Parse)?;
    Ok(keys.record_key_for(&rec.peer_ik))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Vec<u8> {
        bincode::serialize(&MetaRecordV1 {
            pending_closes: vec![[9; 16]],
            ..Default::default()
        })
        .unwrap()
    }

    /// SP3: round-trip; any flipped byte, another identity or key, an unknown
    /// version and an oversize record all fail.
    #[test]
    fn sp3_record_tamper_identity_version() {
        let keys = StateKeys::new([1; 32]);
        let me = [0xA1; 32];
        let sealed = keys.seal(&me, META_KEY, KIND_META, 7, &body());
        let (kind, counter, plain) = keys.open(&me, META_KEY, &sealed).unwrap();
        assert_eq!(
            (kind, counter, plain.as_slice()),
            (KIND_META, 7, body().as_slice())
        );
        for i in 0..sealed.len() {
            let mut t = sealed.clone();
            t[i] ^= 1;
            let e = keys.open(&me, META_KEY, &t).unwrap_err();
            assert!(
                matches!(
                    e,
                    RestoreError::Tag | RestoreError::Version | RestoreError::Parse
                ),
                "byte {i}"
            );
        }
        assert_eq!(
            keys.open(&[0xB2; 32], META_KEY, &sealed).unwrap_err(),
            RestoreError::Tag
        );
        assert_eq!(
            StateKeys::new([2; 32])
                .open(&me, META_KEY, &sealed)
                .unwrap_err(),
            RestoreError::Tag
        );
        assert_eq!(
            keys.open(&me, &"a".repeat(32), &sealed).unwrap_err(),
            RestoreError::Tag,
            "record key is bound"
        );
        let mut v_next = sealed.clone();
        v_next[4] = RECORD_VERSION + 1;
        assert_eq!(
            keys.open(&me, META_KEY, &v_next).unwrap_err(),
            RestoreError::Version
        );
        let huge = vec![0u8; MAX_RECORD_BYTES + 1];
        assert_eq!(
            keys.open(&me, META_KEY, &huge).unwrap_err(),
            RestoreError::TooLarge
        );
    }

    /// SP4: record keys are opaque, derived, distinct and valid.
    /// Task 4 (snapshot V2): a version-1 record, validly sealed under its
    /// own version, is refused with the typed `Version` error, never parsed
    /// or migrated (no users before protocol v3).
    #[test]
    fn v1_record_is_refused_with_a_version_error() {
        assert_eq!(RECORD_VERSION, 9);
        let keys = StateKeys::new([1; 32]);
        let me = [0xA1; 32];
        let v1 = keys.seal_as_version(&me, META_KEY, 1, KIND_META, 1, &body());
        assert_eq!(v1[4], 1);
        assert_eq!(
            keys.open(&me, META_KEY, &v1).unwrap_err(),
            RestoreError::Version
        );
        let v2 = keys.seal_as_version(&me, META_KEY, 2, KIND_META, 1, &body());
        assert_eq!(v2[4], 2);
        assert_eq!(
            keys.open(&me, META_KEY, &v2).unwrap_err(),
            RestoreError::Version
        );
        let v3 = keys.seal(&me, META_KEY, KIND_META, 1, &body());
        assert!(keys.open(&me, META_KEY, &v3).is_ok());
    }

    #[test]
    fn sp4_record_keys_are_opaque_hmac_names() {
        let k1 = StateKeys::new([1; 32]);
        let (a, b) = ([0xAA; 32], [0xBB; 32]);
        let ka = k1.record_key_for(&a);
        assert_eq!(ka.len(), 32);
        assert!(is_valid_record_key(&ka) && is_valid_record_key(META_KEY));
        assert!(!is_valid_record_key("../x") && !is_valid_record_key(&"A".repeat(32)));
        assert_ne!(ka, k1.record_key_for(&b));
        assert_ne!(ka, StateKeys::new([2; 32]).record_key_for(&a));
        assert!(!hex::encode(a).contains(&ka));
        // A peer record naming `a`: sealed, neither its raw bytes nor its hex appear (F28).
        let rec = PeerRecordV2 {
            peer_ik: a,
            received_ids: vec![[4; 16]],
            ..Default::default()
        };
        let sealed = k1.seal(
            &[3; 32],
            &ka,
            KIND_PEER,
            1,
            &bincode::serialize(&rec).unwrap(),
        );
        assert!(
            !sealed.windows(32).any(|w| w == a),
            "no raw identity in the record"
        );
        assert!(
            !String::from_utf8_lossy(&sealed).contains(&hex::encode(a)),
            "no hex identity"
        );
        let (kind, _, plain) = k1.open(&[3; 32], &ka, &sealed).unwrap();
        assert_eq!(kind, KIND_PEER);
        let back: PeerRecordV2 = bincode::deserialize(&plain).unwrap();
        assert_eq!(
            (back.peer_ik, back.received_ids),
            (a, vec![[4; 16]]),
            "SP3: a peer record round-trips"
        );
    }

    /// Fix #3: reseal preserves kind, counter and body, renames the record to
    /// the name the new key derives, and refuses a wrong key, tampering and
    /// an oversize record; the meta record keeps `meta`.
    #[test]
    fn reseal_round_trips_and_renames() {
        let old = StateKeys::new([1; 32]);
        let new = StateKeys::new([2; 32]);
        let me = [0xA1; 32];
        let peer = [0xBB; 32];
        let peer_body = bincode::serialize(&PeerRecordV2 {
            peer_ik: peer,
            seen_ids: vec![[5; 16]],
            ..Default::default()
        })
        .unwrap();
        let old_name = old.record_key_for(&peer);
        let sealed = old.seal(&me, &old_name, KIND_PEER, 11, &peer_body);
        let new_name = new.record_key_for(&peer);
        match reseal_record(&me, &[1; 32], &[2; 32], &old_name, &sealed).unwrap() {
            ResealOutcome::Resealed {
                record_key,
                sealed: resealed,
            } => {
                assert_eq!(record_key, new_name, "the new name matches record_key_for");
                assert_ne!(record_key, old_name);
                let (kind, counter, plain) = new.open(&me, &record_key, &resealed).unwrap();
                assert_eq!(
                    (kind, counter, plain.as_slice()),
                    (KIND_PEER, 11, peer_body.as_slice())
                );
                // The same kind and counter byte-for-byte in the header.
                assert_eq!(&resealed[..14], &sealed[..14]);
            }
            other => panic!("expected Resealed, got {:?}", outcome_kind(&other)),
        }
        // Wrong old key: neither key opens the old generation's record.
        assert_eq!(
            reseal_record(&me, &[9; 32], &[2; 32], &old_name, &sealed).unwrap_err(),
            RestoreError::Tag
        );
        // Tampered bytes fail the tag under both keys.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            reseal_record(&me, &[1; 32], &[2; 32], &old_name, &tampered).unwrap_err(),
            RestoreError::Tag
        );
        // Oversize is refused before anything is parsed.
        let huge = vec![0u8; MAX_RECORD_BYTES + 1];
        assert_eq!(
            reseal_record(&me, &[1; 32], &[2; 32], &old_name, &huge).unwrap_err(),
            RestoreError::TooLarge
        );
        // The meta record keeps its name across a reseal.
        let meta_body = body();
        let meta = old.seal(&me, META_KEY, KIND_META, 3, &meta_body);
        match reseal_record(&me, &[1; 32], &[2; 32], META_KEY, &meta).unwrap() {
            ResealOutcome::Resealed { record_key, sealed } => {
                assert_eq!(record_key, META_KEY);
                let (kind, counter, plain) = new.open(&me, META_KEY, &sealed).unwrap();
                assert_eq!(
                    (kind, counter, plain.as_slice()),
                    (KIND_META, 3, meta_body.as_slice())
                );
            }
            other => panic!("expected Resealed, got {:?}", outcome_kind(&other)),
        }
    }

    /// Fix #3: a record that already opens under the new key (an interrupted
    /// rotation) is reported, not re-sealed; old_key == new_key is an open
    /// check that succeeds only when the record opens under that key.
    #[test]
    fn reseal_reports_already_migrated_and_checks_with_one_key() {
        let new = StateKeys::new([2; 32]);
        let me = [0xA1; 32];
        let peer = [0xBB; 32];
        let peer_body = bincode::serialize(&PeerRecordV2 {
            peer_ik: peer,
            ..Default::default()
        })
        .unwrap();
        let new_name = new.record_key_for(&peer);
        let under_new = new.seal(&me, &new_name, KIND_PEER, 4, &peer_body);
        // Already migrated: the name it carries is the new key's name for it.
        match reseal_record(&me, &[1; 32], &[2; 32], &new_name, &under_new).unwrap() {
            ResealOutcome::AlreadyNewKey { record_key } => assert_eq!(record_key, new_name),
            other => panic!("expected AlreadyNewKey, got {:?}", outcome_kind(&other)),
        }
        // The same call with equal keys is the verify pass: opens under the key.
        match reseal_record(&me, &[2; 32], &[2; 32], &new_name, &under_new).unwrap() {
            ResealOutcome::Resealed { record_key, .. } => assert_eq!(record_key, new_name),
            other => panic!("expected Resealed, got {:?}", outcome_kind(&other)),
        }
        // A damaged record fails the check under one key without a retry path.
        let mut damaged = under_new.clone();
        let last = damaged.len() - 2;
        damaged[last] ^= 1;
        assert_eq!(
            reseal_record(&me, &[2; 32], &[2; 32], &new_name, &damaged).unwrap_err(),
            RestoreError::Tag
        );
        // A peer record with an unparseable body opens but cannot be renamed.
        let junk_body = vec![0xDE; 64];
        let bad_body = new.seal(&me, &new_name, KIND_PEER, 1, &junk_body);
        assert_eq!(
            reseal_record(&me, &[2; 32], &[2; 32], &new_name, &bad_body).unwrap_err(),
            RestoreError::Parse
        );
    }

    fn outcome_kind(o: &ResealOutcome) -> &'static str {
        match o {
            ResealOutcome::Resealed { .. } => "Resealed",
            ResealOutcome::AlreadyNewKey { .. } => "AlreadyNewKey",
        }
    }

    /// Carry-over from the Task 1 review: a body is serialised into a wiped
    /// buffer that never reallocates, and matches plain bincode.
    #[test]
    fn encode_body_fills_an_exactly_sized_wiped_buffer() {
        let rec = PeerRecordV2 {
            peer_ik: [7; 32],
            seen_ids: vec![[5; 16]; 3],
            ..Default::default()
        };
        let buf = encode_body(&rec).unwrap();
        assert_eq!(
            buf.len(),
            buf.capacity(),
            "no reallocation, no spare unwiped copy"
        );
        assert_eq!(buf.as_slice(), bincode::serialize(&rec).unwrap().as_slice());
    }
}
