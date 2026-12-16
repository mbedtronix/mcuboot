// Copyright (c) 2026 mbedtronix
//
// SPDX-License-Identifier: Apache-2.0

//! ML-DSA (FIPS 204) image signing for the `sig-ml-dsa-*` features.
//!
//! Images are signed with the development key `root-ml-dsa-<level>.pem`, as
//! pure ML-DSA over the image digest with an empty context string, which is
//! what imgtool does.  The bootloader gets the matching public key at run
//! time: the first use of the key stores its SubjectPublicKeyInfo in
//! `csupport/keys.c` through `mcuboot_sim_set_ml_dsa_pubkey()`.

use ml_dsa::{Keypair, Seed, Signer, SigningKey};
use std::sync::OnceLock;

#[cfg(feature = "sig-ml-dsa-44")]
mod params {
    pub type Level = ml_dsa::MlDsa44;
    pub const OID_LAST: u8 = 0x11;
    pub const KEY_PEM: &[u8] = include_bytes!("../../root-ml-dsa-44.pem");
}

#[cfg(feature = "sig-ml-dsa-65")]
mod params {
    pub type Level = ml_dsa::MlDsa65;
    pub const OID_LAST: u8 = 0x12;
    pub const KEY_PEM: &[u8] = include_bytes!("../../root-ml-dsa-65.pem");
}

#[cfg(feature = "sig-ml-dsa-87")]
mod params {
    pub type Level = ml_dsa::MlDsa87;
    pub const OID_LAST: u8 = 0x13;
    pub const KEY_PEM: &[u8] = include_bytes!("../../root-ml-dsa-87.pem");
}

/// DER of `id-ml-dsa-*` (2.16.840.1.101.3.4.3.17 to .19) without its last byte.
const OID_PREFIX: [u8; 10] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

extern "C" {
    fn mcuboot_sim_set_ml_dsa_pubkey(spki: *const u8, len: u32);
}

pub struct MlDsaKey {
    signing_key: SigningKey<params::Level>,
    spki: Vec<u8>,
}

impl MlDsaKey {
    /// The public key as a DER SubjectPublicKeyInfo, as embedded in the bootloader.
    pub fn public_key_der(&self) -> &[u8] {
        &self.spki
    }

    /// Sign `msg` (the image digest).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing_key.sign(msg).encode().to_vec()
    }
}

/// The signing key, loaded on first use.
pub fn key() -> &'static MlDsaKey {
    static KEY: OnceLock<MlDsaKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let signing_key = SigningKey::<params::Level>::from_seed(&read_seed());
        let spki = encode_spki(&signing_key.verifying_key().encode());
        unsafe { mcuboot_sim_set_ml_dsa_pubkey(spki.as_ptr(), spki.len() as u32) };
        MlDsaKey { signing_key, spki }
    })
}

/// Read the 32-byte seed from the PKCS#8 private key, which must use the
/// seed-only form of RFC 9881:
///
/// ```text
/// SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { [0] seed } }
/// ```
fn read_seed() -> Seed {
    let pem = pem::parse(params::KEY_PEM).unwrap();
    assert_eq!(pem.tag, "PRIVATE KEY");

    let der = pem.contents;
    let mut prefix = vec![0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b];
    prefix.extend_from_slice(&OID_PREFIX);
    prefix.extend_from_slice(&[params::OID_LAST, 0x04, 0x22, 0x80, 0x20]);
    assert_eq!(der.len(), prefix.len() + 32, "not a seed-only ML-DSA private key");
    assert_eq!(&der[..prefix.len()], &prefix[..], "not a seed-only ML-DSA private key");

    Seed::try_from(&der[prefix.len()..]).unwrap()
}

/// Encode a raw public key as a DER SubjectPublicKeyInfo (RFC 9881).
fn encode_spki(pk: &[u8]) -> Vec<u8> {
    let bit_string_len = pk.len() + 1;
    let seq_len = 2 + 11 + 4 + bit_string_len;

    let mut spki = vec![0x30, 0x82, (seq_len >> 8) as u8, seq_len as u8, 0x30, 0x0b];
    spki.extend_from_slice(&OID_PREFIX);
    spki.push(params::OID_LAST);
    spki.extend_from_slice(&[0x03, 0x82, (bit_string_len >> 8) as u8, bit_string_len as u8, 0x00]);
    spki.extend_from_slice(pk);
    spki
}
