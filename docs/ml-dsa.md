# ML-DSA image signatures

MCUboot can verify image signatures made with ML-DSA, the post-quantum
signature scheme standardized in
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). The three parameter
sets are supported, one per build:

| Parameter set | Public key | Signature | Image hash (default) |
|---------------|-----------:|----------:|----------------------|
| ML-DSA-44     | 1312 bytes | 2420 bytes | SHA-256 |
| ML-DSA-65     | 1952 bytes | 3309 bytes | SHA-512 |
| ML-DSA-87     | 2592 bytes | 4627 bytes | SHA-512 |

## Signature format

An ML-DSA image carries the image hash TLV (`SHA256` or `SHA512`), a
`KEYHASH` TLV and the signature in the `ML_DSA` TLV (0x27).

The signature is a pure ML-DSA signature (FIPS 204, Algorithm 2) with an
empty context string, and the signed message is the image digest: the value
of the hash TLV. As with the other signature types, the bootloader hashes
the image once and verifies the signature over the digest, so the image
never has to be in RAM. `MCUBOOT_SIGN_PURE` is not supported with ML-DSA.

The `KEYHASH` TLV is the hash of the DER encoded public key, computed with
the image hash algorithm.

## Keys

The public key built into the bootloader is a DER `SubjectPublicKeyInfo`
(RFC 9881), 1334, 1974 or 2614 bytes long. The bootloader checks its 22
bytes of encoding and its length against the configured parameter set, or,
with `MCUBOOT_KEY_IMPORT_BYPASS_ASN`, uses its last 1312, 1952 or 2592 bytes
as the raw key.

See [imgtool](imgtool.md) for generating keys, exporting the public key and
signing images. `root-ml-dsa-44.pem`, `root-ml-dsa-65.pem` and
`root-ml-dsa-87.pem` are development keys, used by the simulator. Do not use
them in a product.

## Configuration

| Macro | Meaning |
|-------|---------|
| `MCUBOOT_SIGN_ML_DSA` | Verify ML-DSA image signatures. |
| `MCUBOOT_SIGN_ML_DSA_LEVEL` | Parameter set: `44`, `65` or `87`. |
| `MCUBOOT_ML_DSA_NATIVE` | Verify with mldsa-native (`ext/mldsa-native`). |
| `MCUBOOT_SHA512` | Hash images with SHA-512, the default for ML-DSA-65 and ML-DSA-87. |

The image hash must match the one imgtool used: SHA-256 is the default for
ML-DSA-44 and SHA-512 for ML-DSA-65 and ML-DSA-87, and `imgtool sign --sha`
selects the other one.

`MCUBOOT_BUILTIN_KEY` and `MCUBOOT_HW_KEY` are not supported with ML-DSA yet.

A port that enables `MCUBOOT_ML_DSA_NATIVE` compiles
`boot/bootutil/src/image_ml_dsa.c` and `boot/bootutil/src/ml_dsa_native.c`,
and adds `ext/mldsa-native` to its include path.

## Zephyr

Select `CONFIG_BOOT_SIGNATURE_TYPE_ML_DSA` and one of
`CONFIG_BOOT_SIGNATURE_TYPE_ML_DSA_44`, `_65` (the default) or `_87`.
`CONFIG_BOOT_ML_DSA_NATIVE` is the only implementation for now. The image
hash, computed with TinyCrypt, follows the imgtool default for the parameter
set; `CONFIG_BOOT_IMG_HASH_ALG_SHA256` or `CONFIG_BOOT_IMG_HASH_ALG_SHA512`
selects the other one. `CONFIG_BOOT_SIGNATURE_KEY_FILE` defaults to the
matching `root-ml-dsa-*.pem` development key.

For orientation, MCUboot for the nRF52840 DK (Cortex-M4) with the default
configuration and Zephyr v4.5.0 takes:

| | Ed25519 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|--|--:|--:|--:|--:|
| Flash | 41804 bytes | 36268 bytes | 37916 bytes | 38540 bytes |
| RAM | 16192 bytes | 27776 bytes | 29760 bytes | 33408 bytes |

## Implementation

`ext/mldsa-native` holds the portable C code of
[mldsa-native](https://github.com/pq-code-package/mldsa-native), a FIPS 204
implementation from the PQ Code Package (Apache-2.0 OR ISC OR MIT). MCUboot
builds it for verification only, with its reduced-RAM option and without
assembly; see `ext/mldsa-native/README.md`.

mldsa-native allocates its working structures from a buffer in
`ml_dsa_native.c` instead of the stack:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|--|--:|--:|--:|
| Working buffer | 9120 bytes | 10208 bytes | 12512 bytes |
| Signature buffer | 2420 bytes | 3309 bytes | 4627 bytes |

Both buffers are static, so they show up in the RAM usage at link time.
`bootutil_img_validate()` is not re-entered, which makes the static
signature buffer safe. The simulator, which runs boots in parallel threads,
keeps both buffers on the stack.
