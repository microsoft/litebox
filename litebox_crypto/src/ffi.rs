// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Raw bindings to the SymCrypt symbols in `symcrypt/exports.txt`.
//!
//! Layouts and constants were taken from the pinned release's headers
//! (`inc/symcrypt.h`, `inc/symcrypt_internal.h`) for AMD64. SymCrypt objects
//! must not be moved once initialized (some hold pointers into themselves).

#![allow(non_snake_case, non_upper_case_globals, dead_code)]

use core::ffi::c_void;

pub(crate) type SymCryptError = u32;
pub(crate) const SYMCRYPT_NO_ERROR: SymCryptError = 0;

pub(crate) const SYMCRYPT_NUMBER_FORMAT_MSB_FIRST: u32 = 2;
pub(crate) const SYMCRYPT_ECPOINT_FORMAT_XY: u32 = 2;

pub(crate) const SYMCRYPT_FLAG_ECKEY_ECDSA: u32 = 0x1000;
pub(crate) const SYMCRYPT_FLAG_RSAKEY_SIGN: u32 = 0x1000;
pub(crate) const SYMCRYPT_FLAG_RSA_PSS_VERIFY_WITH_MINIMUM_SALT: u32 = 0x4;

pub(crate) const SYMCRYPT_CPU_FEATURE_AVX2: u32 = 0x0010;
pub(crate) const SYMCRYPT_CPU_FEATURE_VAES: u32 = 0x0800;
pub(crate) const SYMCRYPT_CPU_FEATURE_AVX512: u32 = 0x1000;
pub(crate) const SYMCRYPT_CPU_FEATURE_SAVEYMM_NOFAIL: u32 = 0x4000;
pub(crate) const SYMCRYPT_CPU_FEATURE_SAVEZMM_NOFAIL: u32 = 0x8000;

/// `SYMCRYPT_ASYM_ALIGN_VALUE` on AMD64.
pub(crate) const SYMCRYPT_ASYM_ALIGN_VALUE: usize = 32;

pub(crate) const SYMCRYPT_SHA256_OID_COUNT: usize = 2;
pub(crate) const SYMCRYPT_SHA512_OID_COUNT: usize = 2;

#[repr(C, align(16))]
pub(crate) struct Sha256State(pub(crate) [u8; 128]);
/// `SYMCRYPT_SHA384_STATE` and `SYMCRYPT_SHA512_STATE` share this layout.
#[repr(C, align(16))]
pub(crate) struct Sha512State(pub(crate) [u8; 224]);
#[repr(C, align(16))]
pub(crate) struct HmacSha256ExpandedKey(pub(crate) [u8; 80]);
/// Self-referential: must stay at a fixed address after expansion.
#[repr(C, align(16))]
pub(crate) struct AesExpandedKey(pub(crate) [u8; 496]);

/// `SYMCRYPT_RNG_AES_STATE` (AES-256 CTR_DRBG).
#[repr(C, align(16))]
pub(crate) struct RngAesState(pub(crate) [u8; 96]);

#[repr(C)]
pub(crate) struct RsaParams {
    pub(crate) version: u32,
    pub(crate) n_bits_of_modulus: u32,
    pub(crate) n_primes: u32,
    pub(crate) n_pub_exp: u32,
}

#[repr(C)]
pub(crate) struct Oid {
    cb_oid: u32,
    pb_oid: *const u8,
}

const _: () = assert!(size_of::<RsaParams>() == 16 && align_of::<RsaParams>() == 4);
const _: () = assert!(size_of::<Oid>() == 16 && align_of::<Oid>() == 8);

unsafe extern "C" {
    pub(crate) fn SymCryptModuleMain();
    pub(crate) static mut g_SymCryptCpuFeaturesNotPresent: u32;

    pub(crate) fn SymCryptRandom(pbRandom: *mut u8, cbRandom: usize);
    pub(crate) fn SymCryptRngAesInstantiate(
        pRngState: *mut RngAesState,
        pcbSeedMaterial: *const u8,
        cbSeedMaterial: usize,
    ) -> SymCryptError;
    pub(crate) fn SymCryptRngAesGenerate(
        pRngState: *mut RngAesState,
        pbRandom: *mut u8,
        cbRandom: usize,
    );
    pub(crate) fn SymCryptRngAesUninstantiate(pRngState: *mut RngAesState);
    pub(crate) fn SymCryptProvideEntropy(pbEntropy: *const u8, cbEntropy: usize);

    pub(crate) fn SymCryptSha256Init(pState: *mut Sha256State);
    pub(crate) fn SymCryptSha256Append(pState: *mut Sha256State, pbData: *const u8, cbData: usize);
    pub(crate) fn SymCryptSha256Result(pState: *mut Sha256State, pbResult: *mut u8);
    pub(crate) fn SymCryptSha384Init(pState: *mut Sha512State);
    pub(crate) fn SymCryptSha384Append(pState: *mut Sha512State, pbData: *const u8, cbData: usize);
    pub(crate) fn SymCryptSha384Result(pState: *mut Sha512State, pbResult: *mut u8);
    pub(crate) fn SymCryptSha512Init(pState: *mut Sha512State);
    pub(crate) fn SymCryptSha512Append(pState: *mut Sha512State, pbData: *const u8, cbData: usize);
    pub(crate) fn SymCryptSha512Result(pState: *mut Sha512State, pbResult: *mut u8);
    pub(crate) static SymCryptSha256Algorithm: *const c_void;

    pub(crate) fn SymCryptHmacSha256ExpandKey(
        pExpandedKey: *mut HmacSha256ExpandedKey,
        pbKey: *const u8,
        cbKey: usize,
    ) -> SymCryptError;
    pub(crate) fn SymCryptHmacSha256(
        pExpandedKey: *const HmacSha256ExpandedKey,
        pbData: *const u8,
        cbData: usize,
        pbResult: *mut u8,
    );
    pub(crate) static SymCryptHmacSha256Algorithm: *const c_void;
    pub(crate) static SymCryptHmacSha384Algorithm: *const c_void;
    pub(crate) fn SymCryptHkdf(
        macAlgorithm: *const c_void,
        pbIkm: *const u8,
        cbIkm: usize,
        pbSalt: *const u8,
        cbSalt: usize,
        pbInfo: *const u8,
        cbInfo: usize,
        pbResult: *mut u8,
        cbResult: usize,
    ) -> SymCryptError;

    pub(crate) fn SymCryptRsakeyAllocate(pParams: *const RsaParams, flags: u32) -> *mut c_void;
    pub(crate) fn SymCryptRsakeySetValue(
        pbModulus: *const u8,
        cbModulus: usize,
        pu64PubExp: *const u64,
        nPubExp: u32,
        ppPrimes: *const *const u8,
        pcbPrimes: *const usize,
        nPrimes: u32,
        numFormat: u32,
        flags: u32,
        pkRsakey: *mut c_void,
    ) -> SymCryptError;
    pub(crate) fn SymCryptRsakeyFree(pkObj: *mut c_void);
    pub(crate) fn SymCryptRsaPssVerify(
        pkRsakey: *const c_void,
        pbHashValue: *const u8,
        cbHashValue: usize,
        pbSignature: *const u8,
        cbSignature: usize,
        nfSignature: u32,
        hashAlgorithm: *const c_void,
        cbSalt: usize,
        flags: u32,
    ) -> SymCryptError;
    pub(crate) fn SymCryptRsaPkcs1Verify(
        pkRsakey: *const c_void,
        pbHashValue: *const u8,
        cbHashValue: usize,
        pbSignature: *const u8,
        cbSignature: usize,
        nfSignature: u32,
        pHashOID: *const Oid,
        nOIDCount: usize,
        flags: u32,
    ) -> SymCryptError;
    pub(crate) static SymCryptSha256OidList: [Oid; SYMCRYPT_SHA256_OID_COUNT];
    pub(crate) static SymCryptSha512OidList: [Oid; SYMCRYPT_SHA512_OID_COUNT];

    pub(crate) fn SymCryptEcurveAllocate(pParams: *const c_void, flags: u32) -> *mut c_void;
    pub(crate) static SymCryptEcurveParamsNistP384: *const c_void;
    pub(crate) fn SymCryptEckeyAllocate(pCurve: *const c_void) -> *mut c_void;
    pub(crate) fn SymCryptEckeyFree(pkObj: *mut c_void);
    pub(crate) fn SymCryptEckeyDerive(
        pEckey: *mut c_void,
        pbSeed: *const u8,
        cbSeed: usize,
        flags: u32,
    ) -> SymCryptError;
    pub(crate) fn SymCryptEckeySetValue(
        pbPrivateKey: *const u8,
        cbPrivateKey: usize,
        pbPublicKey: *const u8,
        cbPublicKey: usize,
        numFormat: u32,
        ecPointFormat: u32,
        flags: u32,
        pEckey: *mut c_void,
    ) -> SymCryptError;
    pub(crate) fn SymCryptEckeyGetValue(
        pEckey: *const c_void,
        pbPrivateKey: *mut u8,
        cbPrivateKey: usize,
        pbPublicKey: *mut u8,
        cbPublicKey: usize,
        numFormat: u32,
        ecPointFormat: u32,
        flags: u32,
    ) -> SymCryptError;
    pub(crate) fn SymCryptEcDsaSign(
        pKey: *const c_void,
        pbHashValue: *const u8,
        cbHashValue: usize,
        format: u32,
        flags: u32,
        pbSignature: *mut u8,
        cbSignature: usize,
    ) -> SymCryptError;
    pub(crate) fn SymCryptEcDsaVerify(
        pKey: *const c_void,
        pbHashValue: *const u8,
        cbHashValue: usize,
        pbSignature: *const u8,
        cbSignature: usize,
        format: u32,
        flags: u32,
    ) -> SymCryptError;

    pub(crate) fn SymCryptAesExpandKey(
        pExpandedKey: *mut AesExpandedKey,
        pbKey: *const u8,
        cbKey: usize,
    ) -> SymCryptError;
    pub(crate) fn SymCryptAesCtrMsb64(
        pExpandedKey: *const AesExpandedKey,
        pbChainingValue: *mut u8,
        pbSrc: *const u8,
        pbDst: *mut u8,
        cbData: usize,
    );
}
