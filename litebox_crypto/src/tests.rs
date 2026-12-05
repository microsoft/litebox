// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

extern crate std;

use super::*;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::thread_local;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// FIPS 180-2 "abc" vectors.
#[test]
fn sha2_known_answers() {
    assert_eq!(
        sha256(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha384(b"abc").to_vec(),
        hex(
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        )
    );
    assert_eq!(
        sha512(b"abc").to_vec(),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
    let mut hasher = Sha256::new();
    hasher.update(b"a");
    hasher.update(b"bc");
    assert_eq!(hasher.finalize(), sha256(b"abc"));
    let mut hasher = Sha512::new();
    hasher.update(b"ab");
    hasher.update(b"c");
    assert_eq!(hasher.finalize(), sha512(b"abc"));
}

// RFC 4231 test case 2.
#[test]
fn hmac_sha256_known_answer() {
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?")
            .unwrap()
            .to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
}

// RFC 5869 test case 1.
#[test]
fn hkdf_sha256_known_answer() {
    let mut okm = [0u8; 42];
    hkdf(
        HkdfHash::Sha256,
        &[0x0b; 22],
        &hex("000102030405060708090a0b0c"),
        &hex("f0f1f2f3f4f5f6f7f8f9"),
        &mut okm,
    )
    .unwrap();
    assert_eq!(
        okm.to_vec(),
        hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
             34007208d5b887185865"
        )
    );
}

// NIST SP 800-38A F.5.1 (CTR-AES128.Encrypt).
#[test]
fn aes_ctr_known_answer_and_restrictions() {
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv: [u8; 16] = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
    let mut data = hex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    let expected = hex(
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff\
         5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
    );
    let mut cipher = AesCtr::new(&key, &iv).unwrap();
    // Two calls continue the counter.
    let (first, second) = data.split_at_mut(32);
    cipher.apply(first).unwrap();
    let mut clone = cipher.clone();
    let mut second_copy = second.to_vec();
    cipher.apply(second).unwrap();
    clone.apply(&mut second_copy).unwrap();
    assert_eq!(data, expected);
    assert_eq!(second_copy, expected[32..]);

    assert_eq!(cipher.apply(&mut [0u8; 15]), Err(Error::INVALID_ARGUMENT));
    let mut wrapping = AesCtr::new(&key, &[0xff; 16]).unwrap();
    assert_eq!(wrapping.apply(&mut [0u8; 16]), Err(Error::INVALID_ARGUMENT));
    let mut near_wrap = [0xff; 16];
    near_wrap[15] = 0xfe;
    let mut near_wrap = AesCtr::new(&key, &near_wrap).unwrap();
    near_wrap.apply(&mut [0u8; 16]).unwrap();
    assert_eq!(
        near_wrap.apply(&mut [0u8; 16]),
        Err(Error::INVALID_ARGUMENT)
    );
    assert!(AesCtr::new(&[0u8; 20], &iv).is_err());
}

/// RustCrypto RNG over the OS entropy source, for test key generation.
struct TestRng;

impl ::rsa::rand_core::RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        ::rsa::rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        ::rsa::rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        entropy(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ::rsa::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl ::rsa::rand_core::CryptoRng for TestRng {}

/// One 2048-bit RustCrypto key per test run (generation is slow in debug builds).
fn test_rsa_key() -> &'static ::rsa::RsaPrivateKey {
    static KEY: std::sync::OnceLock<::rsa::RsaPrivateKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| ::rsa::RsaPrivateKey::new(&mut TestRng, 2048).unwrap())
}

/// Big-endian modulus and public exponent of the test key.
fn test_rsa_components() -> (Vec<u8>, Vec<u8>) {
    use ::rsa::traits::PublicKeyParts;
    let key = test_rsa_key();
    (key.n().to_bytes_be(), key.e().to_bytes_be())
}

#[test]
fn rsa_verifies_rustcrypto_signatures() {
    use ::rsa::{Pkcs1v15Sign, Pss};
    use sha2::{Sha256 as RcSha256, Sha512 as RcSha512};

    let private_key = test_rsa_key();
    let (modulus, exponent) = test_rsa_components();
    // A leading zero byte (as in DER INTEGERs) is accepted.
    let mut padded = alloc::vec![0];
    padded.extend_from_slice(&modulus);
    let key = RsaPublicKey::from_components(&padded, &exponent).unwrap();
    assert_eq!(key.modulus_bits(), 2048);

    let message = b"litebox symcrypt rsa test";
    let digest256 = sha256(message);
    let digest512 = sha512(message);
    let mut pss = private_key
        .sign_with_rng(&mut TestRng, Pss::new::<RcSha256>(), &digest256)
        .unwrap();
    key.verify_pss_sha256(&digest256, &pss).unwrap();
    pss[10] ^= 1;
    assert!(key.verify_pss_sha256(&digest256, &pss).is_err());

    let mut pkcs1 = private_key
        .sign(Pkcs1v15Sign::new::<RcSha256>(), &digest256)
        .unwrap();
    key.verify_pkcs1(RsaHash::Sha256, &digest256, &pkcs1)
        .unwrap();
    assert!(
        key.verify_pkcs1(RsaHash::Sha512, &digest512, &pkcs1)
            .is_err()
    );
    assert!(
        key.verify_pkcs1(RsaHash::Sha256, &digest256[..31], &pkcs1)
            .is_err()
    );
    pkcs1[0] ^= 1;
    assert!(
        key.verify_pkcs1(RsaHash::Sha256, &digest256, &pkcs1)
            .is_err()
    );
    let pkcs1_512 = private_key
        .sign(Pkcs1v15Sign::new::<RcSha512>(), &digest512)
        .unwrap();
    key.verify_pkcs1(RsaHash::Sha512, &digest512, &pkcs1_512)
        .unwrap();
}

#[test]
fn rsa_rejects_weak_or_malformed_keys() {
    let invalid = |modulus: &[u8], exponent: &[u8]| {
        assert_eq!(
            RsaPublicKey::from_components(modulus, exponent).err(),
            Some(Error::INVALID_ARGUMENT)
        );
    };
    let (modulus, _) = test_rsa_components();
    // An odd 1024-bit modulus: rejected on size alone.
    let mut weak = alloc::vec![0xc5; 128];
    *weak.last_mut().unwrap() |= 1;
    invalid(&weak, &[1, 0, 1]);
    invalid(&[], &[1, 0, 1]);
    invalid(&modulus, &[]);
    invalid(&modulus, &[1; 9]);
    // RFC 8017: odd modulus, odd exponent >= 3.
    let mut even = modulus.clone();
    *even.last_mut().unwrap() &= !1;
    invalid(&even, &[1, 0, 1]);
    for exponent in [&[1u8][..], &[2], &[0, 1], &[1, 0, 0]] {
        invalid(&modulus, exponent);
    }
    RsaPublicKey::from_components(&modulus, &[3]).unwrap();
    // Bounded before SymCrypt allocates a key object.
    let mut huge = alloc::vec![0xff; (MAX_MODULUS_BITS as usize) / 8 + 1];
    *huge.last_mut().unwrap() |= 1;
    invalid(&huge, &[1, 0, 1]);
}

#[test]
fn p384_derive_sign_verify_cross_checked() {
    use ::p384::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};

    let mut private = [0u8; p384::SCALAR_LEN];
    p384::derive_private_key(&[0x42; 64], &mut private).unwrap();
    let mut again = [0u8; p384::SCALAR_LEN];
    p384::derive_private_key(&[0x42; 64], &mut again).unwrap();
    assert_eq!(private, again, "derivation is deterministic");
    p384::derive_private_key(&[0x43; 64], &mut again).unwrap();
    assert_ne!(private, again);
    assert!(p384::derive_private_key(&[0x42; 47], &mut again).is_err());

    let mut public = [0u8; p384::PUBLIC_KEY_LEN];
    p384::public_key(&private, &mut public).unwrap();
    let digest = sha384(b"endorsement");
    let mut signature = [0u8; p384::SIGNATURE_LEN];
    p384::sign(&private, &digest, &mut signature).unwrap();
    let mut second = [0u8; p384::SIGNATURE_LEN];
    p384::sign(&private, &digest, &mut second).unwrap();
    assert_ne!(signature, second, "signatures are randomized");

    p384::verify(&public, &digest, &signature).unwrap();
    p384::verify(&public, &digest, &second).unwrap();
    let mut sec1 = alloc::vec![0x04];
    sec1.extend_from_slice(&public);
    let verifying_key = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
    verifying_key
        .verify_prehash(&digest, &Signature::from_slice(&signature).unwrap())
        .unwrap();
    signature[0] ^= 1;
    assert!(p384::verify(&public, &digest, &signature).is_err());
    assert!(p384::sign(&[0u8; p384::SCALAR_LEN], &digest, &mut second).is_err());
    assert!(p384::public_key(&[0xff; p384::SCALAR_LEN], &mut public).is_err());
}

#[test]
fn random_fills_buffers() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    random(&mut a);
    random(&mut b);
    assert_ne!(a, b);
    random(&mut []);
    provide_entropy(b"test binding");
    random(&mut a);
    assert_ne!(a, b);
}

// Records the scratch-allocation pattern of the current thread, the way the
// LVBS vault arena serves it: every free must release the most recent
// allocation, and the peak must fit the arena.
thread_local! {
    static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct Recording {
    live: Vec<(usize, usize)>,
    current: usize,
    peak: usize,
    lifo_violation: bool,
}

thread_local! {
    static PLATFORM_RANDOM: RefCell<Option<usize>> = const { RefCell::new(None) };
}

/// Claims SymCrypt's internal randomness while counting it, like the LVBS
/// vault's private DRBG.
unsafe fn record_random(buf: &mut [u8]) -> bool {
    PLATFORM_RANDOM.with(|calls| {
        let mut calls = calls.borrow_mut();
        let Some(calls) = calls.as_mut() else {
            return false;
        };
        *calls += 1;
        entropy(buf);
        true
    })
}

unsafe fn record_alloc(size: usize) -> Option<*mut u8> {
    RECORDING.with(|recording| {
        let mut recording = recording.borrow_mut();
        let recording = recording.as_mut()?;
        let layout = core::alloc::Layout::from_size_align(size.max(1), SCRATCH_ALIGN).unwrap();
        // Safety: nonzero size.
        let ptr = unsafe { std::alloc::alloc(layout) };
        recording.live.push((ptr as usize, size));
        recording.current += size;
        recording.peak = recording.peak.max(recording.current);
        Some(ptr)
    })
}

unsafe fn record_free(ptr: *mut u8) -> bool {
    RECORDING.with(|recording| {
        let mut recording = recording.borrow_mut();
        let Some(recording) = recording.as_mut() else {
            return false;
        };
        let Some(index) = recording.live.iter().position(|(p, _)| *p == ptr as usize) else {
            return false;
        };
        recording.lifo_violation |= index + 1 != recording.live.len();
        let (_, size) = recording.live.remove(index);
        recording.current -= size;
        let layout = core::alloc::Layout::from_size_align(size.max(1), SCRATCH_ALIGN).unwrap();
        // Safety: allocated by `record_alloc` with this layout.
        unsafe { std::alloc::dealloc(ptr, layout) };
        true
    })
}

fn install_test_hooks() {
    // Safety: the recording hooks hand out fresh, aligned, exclusively owned
    // heap blocks, recognize exactly their own pointers, and keep per-thread
    // state; `record_random` fills the buffer with OS entropy when it claims it.
    unsafe {
        set_platform_hooks(PlatformHooks {
            scratch_alloc: record_alloc,
            scratch_free: record_free,
            random: record_random,
        });
    }
}

fn recorded(f: impl FnOnce()) -> Recording {
    install_test_hooks();
    init();
    RECORDING.with(|r| *r.borrow_mut() = Some(Recording::default()));
    f();
    RECORDING.with(|r| r.borrow_mut().take().unwrap())
}

/// The P-384 operations that run inside the LVBS vault must fit its 16 KiB
/// per-slot scratch arena and free in LIFO order.
#[test]
fn in_vault_operations_fit_the_scratch_arena() {
    const ARENA_BYTES: usize = 16 * 1024;
    let mut private = [0u8; p384::SCALAR_LEN];
    let mut public = [0u8; p384::PUBLIC_KEY_LEN];
    let mut signature = [0u8; p384::SIGNATURE_LEN];
    let digest = sha384(b"endorsement");
    let mut seed = [0u8; 64];
    let recordings = [
        recorded(|| {
            hkdf(HkdfHash::Sha384, &[0x42; 32], &[], b"idks", &mut seed).unwrap();
            p384::derive_private_key(&seed, &mut private).unwrap();
        }),
        recorded(|| p384::public_key(&private, &mut public).unwrap()),
        recorded(|| p384::sign(&private, &digest, &mut signature).unwrap()),
        recorded(|| provide_entropy(b"prk")),
    ];
    for (index, recording) in recordings.into_iter().enumerate() {
        // The three P-384 operations use SymCrypt scratch; entropy mixing does not.
        assert_eq!(recording.peak > 0, index < 3);
        assert!(!recording.lifo_violation);
        assert_eq!(recording.live.len(), 0);
        // Account for per-allocation alignment padding.
        assert!(
            recording.peak + 4 * SCRATCH_ALIGN <= ARENA_BYTES,
            "peak {}",
            recording.peak
        );
    }
    p384::verify(&public, &digest, &signature).unwrap();
}

#[test]
fn platform_random_hook_supplies_ecdsa_randomness() {
    install_test_hooks();
    let mut private = [0u8; p384::SCALAR_LEN];
    p384::derive_private_key(&[7; 64], &mut private).unwrap();
    let digest = sha384(b"nonce source");
    let mut signature = [0u8; p384::SIGNATURE_LEN];
    PLATFORM_RANDOM.with(|calls| *calls.borrow_mut() = Some(0));
    p384::sign(&private, &digest, &mut signature).unwrap();
    let calls = PLATFORM_RANDOM.with(|calls| calls.borrow_mut().take().unwrap());
    assert!(
        calls > 0,
        "the ECDSA nonce must come from the platform hook"
    );
    let mut public = [0u8; p384::PUBLIC_KEY_LEN];
    p384::public_key(&private, &mut public).unwrap();
    p384::verify(&public, &digest, &signature).unwrap();
}

#[test]
fn ctr_drbg_is_deterministic_per_seed() {
    init();
    let generate = |seed: &[u8]| {
        let mut state = core::mem::MaybeUninit::<CtrDrbgState>::uninit();
        let mut out = [0u8; 80];
        // Safety: `state` stays in place on this stack frame until uninstantiated.
        unsafe {
            CtrDrbgState::instantiate(state.as_mut_ptr(), seed).unwrap();
            CtrDrbgState::generate(state.as_mut_ptr(), &mut out[..48]);
            CtrDrbgState::generate(state.as_mut_ptr(), &mut out[48..]);
            CtrDrbgState::uninstantiate(state.as_mut_ptr());
        }
        out
    };
    assert_eq!(generate(&[1; 48]), generate(&[1; 48]));
    assert_ne!(generate(&[1; 48]), generate(&[2; 48]));
    let mut state = core::mem::MaybeUninit::<CtrDrbgState>::uninit();
    // Safety: as above; rejected before SymCrypt touches `state`.
    unsafe {
        assert!(CtrDrbgState::instantiate(state.as_mut_ptr(), &[1; 47]).is_err());
    }
}

#[test]
fn small_random_requests_are_independent() {
    let mut seen = std::collections::HashSet::new();
    for len in [1usize, 7, 16, 127, 128, 300] {
        let mut buf = alloc::vec![0u8; len];
        random(&mut buf);
        if len >= 16 {
            assert!(seen.insert(buf));
        }
    }
}
