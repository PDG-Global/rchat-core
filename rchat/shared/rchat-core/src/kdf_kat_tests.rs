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

//! Known-answer vectors for the sha2 / hmac / hkdf stack (Thomas follow-up
//! to #39): 27 derivations over the repo's actual call sites, recorded once
//! and asserted here so a sha2/hmac/hkdf bump that changes a derived key,
//! MAC or digest fails loudly instead of silently re-keying every user.
//!
//! The vectors were computed with a standalone harness replicating these
//! call sites and verified byte-identical under sha2 0.10.9 / hmac 0.12.1 /
//! hkdf 0.12.4 and under sha2 0.11.1 / hmac 0.13.0 / hkdf 0.13.0, so they
//! hold on either side of the bump. Sites are the file the derivation comes
//! from; where the repo's public function accepts the recorded inputs the
//! test calls it, and where the derivation is private (ratchet chain KDF,
//! X3DH transcript, auth-tag input shape, acks digest, the SHA-512 safety
//! loop) it is rebuilt from the primitives exactly as the site does — the
//! same idiom as `session_init::tests::init_confirm_is_hmac_under_the_hkdf_key`.

use crate::call::keys;
use crate::call::CallId;
use crate::crypto::identity_kem_seed;
use crate::device_key::session_binding;
use crate::keyauth::with_hkdf;
use crate::pairing::{pair_secret, pair_token, PairEpoch};
use crate::relay_pin::encode_pin;
use crate::safety_number::party_fingerprint;
use crate::session_init::{init_confirm, INIT_CONFIRM_INFO};
use crate::state_store::StateKeys;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};

const KEM_CT_LEN: usize = 1088;

fn arr<const N: usize>(v: u8) -> [u8; N] {
    [v; N]
}

fn hex(b: &[u8]) -> String {
    hex::encode(b)
}

/// HKDF-SHA256, the way `sealed.rs`, `keyauth.rs` and `state_store.rs` use
/// it. Goes through `with_hkdf` when the site does.
fn hkdf_expand<const N: usize>(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> [u8; N] {
    with_hkdf(salt, ikm, |hk| {
        let mut out = [0u8; N];
        hk.expand(info, &mut out).expect("valid HKDF output length");
        out
    })
}

/// HMAC-SHA256 as `crypto.rs`, `protocol.rs` and `keyauth.rs` build it.
/// `KeyInit::new_from_slice` is spelled through `hmac::digest` so it
/// resolves under both hmac 0.12 and hmac 0.13 (where `new_from_slice`
/// moved from `Mac` to `KeyInit`).
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// crypto.rs `identity_kem_seed` (crypto.rs:43): HKDF(None, seed,
/// "rchat/kem-seed/v3") -> 64B.
#[test]
fn kat_identity_kem_seed() {
    let out = identity_kem_seed(&arr::<64>(0xA5));
    assert_eq!(
        hex(&*out),
        "2c42cac4218c71e765cb38cec90313c5163e835669d62fff3233b02c477ee78a\
         7b3ff5c2fc9ef2dc2852788d7192bb28b19c87297c830ca5c555654e3fdba79f"
            .replace(' ', "")
    );
}

/// crypto.rs X3DH v3 (crypto.rs:286-304): transcript SHA256(kem_ek_pub ‖ ct),
/// then HKDF(salt = [0;32], ikm = 4·DH ‖ kem_ss, info = "rchat/x3dh/v3" ‖
/// ik_i ‖ ik_r ‖ transcript) -> 32B, via `with_hkdf` as the site does.
#[test]
fn kat_x3dh_v3() {
    let mut t = Sha256::new();
    t.update(arr::<1184>(0x03));
    t.update(arr::<1088>(0x04));
    let transcript = t.finalize();
    assert_eq!(
        hex(&transcript),
        "98d55395e97923ec02da204f9f491e34351b5f5cce9ecaaa2be4ecb9ae50a929"
    );
    let mut ikm160 = [0u8; 160];
    ikm160[..128].fill(0x11);
    ikm160[128..].fill(0x22);
    let mut info = Vec::new();
    info.extend_from_slice(b"rchat/x3dh/v3");
    info.extend_from_slice(&arr::<32>(0x01));
    info.extend_from_slice(&arr::<32>(0x02));
    info.extend_from_slice(&transcript);
    let root = hkdf_expand::<32>(Some(&[0u8; 32]), &ikm160, &info);
    assert_eq!(
        hex(&root),
        "c0516031baf62c4a963282210e7c8fdc6a678a94661636d090ecf8b2ca087a00"
    );
}

/// session_init.rs `init_confirm` (session_init.rs:54): the HKDF key
/// HKDF(None, sk, "rchat/init-confirm/v3") -> 32B and the tag
/// HMAC(key, ct), the tag through the public function.
#[test]
fn kat_init_confirm() {
    let sk = arr::<32>(3);
    let ct = arr::<KEM_CT_LEN>(4);
    let key = hkdf_expand::<32>(None, &sk, INIT_CONFIRM_INFO);
    assert_eq!(
        hex(&key),
        "89930ba8b2c8ad20209845251a4f8b5351ea3e7b1051db290f81bad2b51ae94c"
    );
    assert_eq!(
        hex(&init_confirm(&sk, &ct)),
        "32d812065c4e775d7d8416f7fd3e018cce6b40096e4cbbdbb6cddf35149fecc5"
    );
}

/// sealed.rs seal key (sealed.rs:108-114): HKDF(salt = env_eph ‖ rak,
/// ikm = shared, info = "rchat/seal/v1") -> 32B via `with_hkdf`; and the
/// knock envelope key (sealed.rs:128-137): same salt, ikm = dh ‖ kem_ss,
/// info = "rchat/knock-env/v3" -> 32B.
#[test]
fn kat_seal_and_knock_env_keys() {
    let mut salt64 = [0u8; 64];
    salt64[..32].fill(0xEE);
    salt64[32..].fill(0xAA);
    let seal = hkdf_expand::<32>(Some(&salt64), &arr::<32>(0x55), b"rchat/seal/v1");
    assert_eq!(
        hex(&seal),
        "3d1dd14eff553e12a0721292e2f092be57d28a1586828aeb9b3de560884c5a1d"
    );
    let mut ikm64 = [0u8; 64];
    ikm64[..32].fill(0x66);
    ikm64[32..].fill(0x77);
    let env = hkdf_expand::<32>(Some(&salt64), &ikm64, b"rchat/knock-env/v3");
    assert_eq!(
        hex(&env),
        "a3285876e2bb002d5d649171b2e396e4ba13a1bd4db80c51f4833ae5c028f6a4"
    );
}

/// keyauth.rs `knock_keys_v3` (keyauth.rs:428): HKDF(salt 64B, ikm 64B,
/// info = "rchat/knock/v3" ‖ sender_ik ‖ recipient_ik) -> 64B, through
/// `with_hkdf` as the site does.
#[test]
fn kat_knock_keys_v3() {
    let mut salt64 = [0u8; 64];
    salt64[..32].fill(0xEE);
    salt64[32..].fill(0xAA);
    let mut ikm64 = [0u8; 64];
    ikm64[..32].fill(0x66);
    ikm64[32..].fill(0x77);
    let mut info = Vec::new();
    info.extend_from_slice(b"rchat/knock/v3");
    info.extend_from_slice(&arr::<32>(0x88));
    info.extend_from_slice(&arr::<32>(0x99));
    let okm = hkdf_expand::<64>(Some(&salt64), &ikm64, &info);
    assert_eq!(
        hex(&okm),
        "4183ee2126e622a1a671591da8f48c988162b1ea8ff037338bbcd0803012542c\
         3825a2b2fac86fc98e65543b3f29d522193da67fb3425cb4dea4db452b49176f"
            .replace(' ', "")
    );
}

/// call/keys.rs `derive` (call/keys.rs:34): the seven expands under
/// HKDF(salt = call_id, ikm = caller_rand ‖ callee_rand), asserted two ways:
/// the recorded harness vectors (32-byte salt, primitive replication, as in
/// the #39 evidence) and the public `derive` with a 16-byte `CallId`.
#[test]
fn kat_call_keys() {
    let hk = Hkdf::<Sha256>::new(Some(&arr::<32>(0xC0)), &{
        let mut i = [0u8; 64];
        i[..32].fill(0xC1);
        i[32..].fill(0xC2);
        i
    });
    let recorded: [(&[u8], &str); 7] = [
        (
            keys::INFO_CALLER_TO_CALLEE,
            "38b7d738c7bf1c1853c67d46a2b52edadcf5e5be2cb2dcc5ba6efdbc490d99df",
        ),
        (
            keys::INFO_CALLEE_TO_CALLER,
            "fe607fafd3f9a97bbc695c6b3e78aacdee9eaf4ecbcaf96bbea296416dc170ea",
        ),
        (
            keys::INFO_RELAY_TOKEN,
            "0ceeff00111cf8aa656ee7d725cf20ed39a441a0da3abf17c70a4217344d6d2f",
        ),
        (
            keys::INFO_VIDEO_CALLER_TO_CALLEE,
            "1202935013bbd632a7a7adb29bdc1773a894a732e9be4df7e387dda71be5e02f",
        ),
        (
            keys::INFO_VIDEO_CALLEE_TO_CALLER,
            "71d5162fcbd32aed2a4d313fe8a0e9454564ec902993dba637f7d4678a0326c1",
        ),
        (
            keys::INFO_VIDEO_CTL_CALLER_TO_CALLEE,
            "12e241ab5a5dc5e5769825b36a215a41d4163f7db492bf3339b3e1ade7094a25",
        ),
        (
            keys::INFO_VIDEO_CTL_CALLEE_TO_CALLER,
            "c78d91caab9509858694dabdcb708e571f0f1919b3de83761bbbabeb03e40a8f",
        ),
    ];
    for (info, want) in recorded {
        let mut out = [0u8; 32];
        hk.expand(info, &mut out).unwrap();
        assert_eq!(hex(&out), want);
    }
    let (chat, video) = keys::derive(
        &CallId(arr::<16>(0xC0)),
        &arr::<32>(0xC1),
        &arr::<32>(0xC2),
        true,
    );
    let via_derive: [([u8; 32], &str); 7] = [
        (
            *chat.send,
            "1cfd3a6ee5846856a015e0cc0011829f39a616b7ec9792463aacab176bd4b412",
        ),
        (
            *chat.recv,
            "880c09605e188953fa411ec25eeb10c22ef892869e67f89cce8482e34a59e243",
        ),
        (
            *chat.relay_token,
            "a68fe1ca61ec4dc050099e4bd51343385add2a84e7eb6175a3c0169e7a2ed146",
        ),
        (
            *video.send,
            "d8d93a0083f1189c7bbbb6c7a4dee8f727f33d22d754afc6a2c16edceaec6650",
        ),
        (
            *video.recv,
            "25d0606bf6354865b839801ff2e865a31857673825e46320c098b661458418ca",
        ),
        (
            *video.ctl_send,
            "55db0420fc56a1ae44464a25c374b1c64c6fbc7abac7f228dfc417be3f063299",
        ),
        (
            *video.ctl_recv,
            "db8325812e3f383e9087d0e1d2ee7fb8dff4972728aa5cb26f531ca85ed48fd1",
        ),
    ];
    for (got, want) in via_derive {
        assert_eq!(hex(&got), want);
    }
}

/// state_store.rs: the aead key (state_store.rs:258) HKDF(salt =
/// "rchat/state-seal/v1", ikm = state_key, info = our_ik) -> 32B, and
/// `record_key_for` (state_store.rs:251): HMAC(state_key,
/// "rchat/state-record/v1\0" ‖ peer_ik), the public function returns the
/// first 16 bytes as hex.
#[test]
fn kat_state_store() {
    let key = hkdf_expand::<32>(
        Some(b"rchat/state-seal/v1"),
        &arr::<32>(0x51),
        &arr::<32>(0x52),
    );
    assert_eq!(
        hex(&key),
        "10cb7f7f4ff0ce586ec99b3630513f42be0a981264b92df568572ab22a1b8959"
    );
    let full = hmac_sha256(
        &arr::<32>(0x51),
        &[b"rchat/state-record/v1\0".as_slice(), &arr::<32>(0x52)],
    );
    assert_eq!(
        hex(&full),
        "a0e482c8c4055cbbd4873b62fd030888abb6e4aac2d15619ef7aa0915cce1b52"
    );
    let keys = StateKeys::new(arr::<32>(0x51));
    assert_eq!(keys.record_key_for(&arr::<32>(0x52)), hex(&full[..16]));
}

/// pairing.rs: `pair_secret` (HKDF(None, sk, "rchat/pair-secret/v3")) and
/// `pair_token` (HMAC(ps, "rchat/pair-token/v3" ‖ day ‖ counter ‖ slot)).
#[test]
fn kat_pairing() {
    let ps = pair_secret(&arr::<32>(0x5A));
    assert_eq!(
        hex(&*ps),
        "7f7ce097ff0f112af4a75d01b473d793977f1daa7056ba612157af8aad895cbb"
    );
    let tok = pair_token(
        &ps,
        PairEpoch {
            day: 20000,
            counter: 7,
        },
        2889123,
    );
    assert_eq!(
        hex(&tok),
        "de32f6c23dca50f6a1a9b860580c46c7b5717963359b7cad0d3884fda5097313"
    );
}

/// crypto.rs ratchet chain KDF (crypto.rs:1115-1131, private): HMAC(chain_key,
/// 0x01) is the message key, HMAC(chain_key, 0x02) the next chain key —
/// rebuilt from the primitives as the site does.
#[test]
fn kat_ratchet_chain_kdf() {
    let mk = hmac_sha256(&arr::<32>(0xC5), &[&[0x01u8]]);
    assert_eq!(
        hex(&mk),
        "e7bc4f8be288c129423435a37d1e14b5b941d9df57586b039586a53a9e5e786f"
    );
    let ck = hmac_sha256(&arr::<32>(0xC5), &[&[0x02u8]]);
    assert_eq!(
        hex(&ck),
        "3c79802212d6f262d1ff971bca0e7ce5f15b79599059539994e7eda6fc2ac5d9"
    );
}

/// protocol.rs auth tag (protocol.rs:281-294): HMAC(token_key, circuit_id ‖
/// payload), of which the first 16 bytes are the tag. Rebuilt from the
/// primitives: the recorded inputs use a 32-byte circuit id, which the
/// public function's 16-byte signature does not take.
#[test]
fn kat_auth_tag() {
    let payload: Vec<u8> = (0..64u8).collect();
    let full = hmac_sha256(&arr::<32>(0x7E), &[&arr::<32>(0xC7), &payload]);
    assert_eq!(
        hex(&full),
        "b720b293de67889b564aff427213113cab81b5dc8e57db04ca52d7a51940c797"
    );
    assert_eq!(hex(&full[..16]), "b720b293de67889b564aff427213113c");
}

/// relay_pin.rs: SHA-256(relay_key) is what a pin carries, and the public
/// `encode_pin` renders it as "rk:1:" + base32-lowercase-no-pad of that hash.
#[test]
fn kat_relay_pin() {
    let d = Sha256::digest(arr::<32>(0x5A));
    assert_eq!(
        hex(&d),
        "60bf07c488aad18fda339df07e4fbc47b4f00be71711936f18d04d352ad01890"
    );
    assert_eq!(
        encode_pin(&arr::<32>(0x5A)),
        "rk:1:mc7qpreivliy7wrttxyh4t54i62pac7hc4izg3yy2bgtkkwqdcia"
    );
}

/// device_key.rs `session_binding` (device_key.rs:38): SHA-256(
/// "rchat/session-binding/v3\0" ‖ sk).
#[test]
fn kat_session_binding() {
    assert_eq!(
        hex(&session_binding(&arr::<32>(0x5B))),
        "3a4de9552d649fd09c0253ad1b26335be5d9e92747c2d410a3360a11f6997acc"
    );
}

/// acks.rs digest (acks.rs:65-66 shape): incremental SHA-256 over a domain,
/// id and counter — rebuilt from the primitives as the site does.
#[test]
fn kat_acks_digest() {
    let mut h = Sha256::new();
    h.update(b"rchat/acks/v1\0");
    h.update(arr::<32>(0xA1));
    h.update(123456789u64.to_be_bytes());
    assert_eq!(
        hex(&h.finalize()),
        "c9d4392b840953f75c9a87c3c8c2a86f0538409aa67d3816cf3196c1fd419bdb"
    );
}

/// safety_number.rs `party_fingerprint` (safety_number.rs:15): SHA-512
/// iterated 5200 times over the keys; the digest and the 30-digit rendering
/// are both pinned.
#[test]
fn kat_safety_number() {
    let ik = arr::<32>(0x11);
    let ak = arr::<32>(0x22);
    let mut h = Sha512::new();
    h.update(b"rchat/safety-number/v1\0");
    h.update(1u16.to_be_bytes());
    h.update(ik);
    h.update(ak);
    let mut digest = h.finalize();
    for _ in 1..5200u32 {
        let mut h = Sha512::new();
        h.update(digest);
        h.update(ik);
        h.update(ak);
        digest = h.finalize();
    }
    assert_eq!(
        hex(&digest),
        "23553d39a00d1a56bac35318f4c95b7f4e5b1aa7bc730c87282aaed2a0ac3565\
         c0f1ada7047901a3d32ad284d04c541ccbed38ee6bb02ae8352ecd8abee275a4"
            .replace(' ', "")
    );
    assert_eq!(
        party_fingerprint(&ik, &ak),
        "311686637181083400395252065708"
    );
}
