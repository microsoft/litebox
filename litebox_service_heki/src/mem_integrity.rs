// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Functions for checking the memory integrity of VTL0 kernel image and modules

use crate::ModuleMemory;
use alloc::{vec, vec::Vec};
use authenticode::{AttributeCertificateIterator, AuthenticodeSignature, authenticode_digest};
use cms::{content_info::ContentInfo, signed_data::SignedData};
use const_oid::db::rfc5912::{ID_SHA_256, ID_SHA_512, RSA_ENCRYPTION};
use elf::{
    ElfBytes,
    abi::{
        R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, R_X86_64_PLT32, SHF_ALLOC, SHT_RELA,
    },
    endian::AnyEndian,
    parse::ParsingTable,
    section::SectionHeader,
    string_table::StringTable,
    symbol::Symbol,
};
pub(crate) use litebox_common_lvbs::VerificationError;
use litebox_common_lvbs::{HekiPatch, ModuleSignature, POKE_MAX_OPCODE_SIZE};
use litebox_crypto::{RsaHash, RsaPublicKey};
use object::read::pe::PeFile64;
use rangemap::set::RangeSet;
use thiserror::Error;
use x86_64::structures::paging::{PageSize, Size4KiB};
use x509_cert::{
    Certificate,
    der::{Decode, Encode, oid::ObjectIdentifier},
};
use zerocopy::FromBytes;

/// This function validates the memory content of a loaded kernel module against the original ELF file.
/// In particular, it checks whether the non-relocatable/patchable bytes of certain sections
/// (e.g., `.text`, `.init.text`) of the module are tampered with.
///
/// The goal of this function is to restrict certain capabilities of a compromised VTL0 kernel module loader.
/// Note that this is mainly for defense-in-depth. Even without this code and data tampering, the compromised
/// module loader could still leverage other attack mechanisms like return-oriented programming (ROP).
/// In the future, we can add more checks to harden the validation.
pub(crate) fn validate_kernel_module_against_elf(
    module_memory: &ModuleMemory,
    original_elf_data: &[u8],
) -> Result<bool, KernelElfError> {
    let mut result = true;

    let elf = ElfBytes::<AnyEndian>::minimal_parse(original_elf_data)
        .map_err(|_| KernelElfError::ElfParseFailed)?;
    let Ok((Some(shdrs), Some(shdr_strtab))) = elf.section_headers_with_strtab() else {
        return Err(KernelElfError::ElfParseFailed);
    };
    let Ok(Some((symtab, sym_strtab))) = elf.symbol_table() else {
        return Err(KernelElfError::ElfParseFailed);
    };

    for target_section_name in sections_to_validate() {
        // section loaded in memory (with VTL0's relocations and patches applied)
        let Some(section_memory_container) =
            module_memory.find_section_by_name(target_section_name)
        else {
            return Err(KernelElfError::SectionNotFound);
        };

        let header = shdrs.iter().find(|s| {
            s.sh_flags & u64::from(SHF_ALLOC) != 0
                && s.sh_size > 0
                && shdr_strtab
                    .get(s.sh_name as usize)
                    .is_ok_and(|n| n == target_section_name)
        });
        let target_shdr = match (header, section_memory_container.is_empty()) {
            // ELF has no matching section and memory section is also empty -> nothing to validate
            (None, true) => continue,
            // ELF has no matching section but memory section has bytes -> suspicious
            (None, false) => return Err(KernelElfError::SectionNotFound),
            // ELF has content but memory section is empty -> mismatch
            (Some(_), true) => {
                result = false;
                continue;
            }
            // ELF has content and memory section has bytes -> do validation
            (Some(shdr), false) => shdr,
        };

        let elf_params = ElfParams {
            elf: &elf,
            shdrs: &shdrs,
            shdr_strtab: &shdr_strtab,
            symtab: &symtab,
            sym_strtab: &sym_strtab,
        };

        // load original ELF section (no relocation and patch applied)
        let start =
            usize::try_from(target_shdr.sh_offset).map_err(|_| KernelElfError::ElfParseFailed)?;
        let end = start
            .checked_add(
                usize::try_from(target_shdr.sh_size).map_err(|_| KernelElfError::ElfParseFailed)?,
            )
            .ok_or(KernelElfError::ElfParseFailed)?;
        let mut section_from_elf = vec![0u8; end - start];
        section_from_elf.copy_from_slice(&original_elf_data[start..end]);

        let mut reloc_ranges = RangeSet::<usize>::new();
        identify_direct_relocations(
            elf_params,
            target_section_name,
            &section_from_elf,
            &mut reloc_ranges,
        )?;
        identify_indirect_relocations(
            elf_params,
            target_section_name,
            &section_from_elf,
            &mut reloc_ranges,
        )?;

        // load relocated/patched section
        let section_in_memory = &section_memory_container[..section_from_elf.len()];

        // check whether non-relocatable bytes are modified
        #[cfg(not(debug_assertions))]
        {
            for reloc in reloc_ranges {
                section_from_elf[reloc.clone()].copy_from_slice(&section_in_memory[reloc.clone()]);
            }
            if section_from_elf != section_in_memory {
                log::warn!("Found mismatches in {target_section_name}");
                result = false;
            }
        }
        #[cfg(debug_assertions)]
        {
            let mut diffs = Vec::new();
            for non_reloc in reloc_ranges.gaps(&(0..section_from_elf.len())) {
                for i in non_reloc {
                    if section_from_elf[i] != section_in_memory[i] {
                        diffs.push(i);
                    }
                }
            }
            if !diffs.is_empty() {
                log::debug!(
                    "Found {} mismatches in {target_section_name} at {:?}",
                    diffs.len(),
                    diffs
                );
                result = false;
            }
        }
    }
    Ok(result)
}

// a list of sections which we validate
fn sections_to_validate() -> [&'static str; 3] {
    [".text", ".init.text", ".init.rodata"]
}

// for passing ELF-related parameters around local functions
#[derive(Copy, Clone)]
struct ElfParams<'a> {
    elf: &'a ElfBytes<'a, AnyEndian>,
    shdrs: &'a ParsingTable<'a, AnyEndian, SectionHeader>,
    shdr_strtab: &'a StringTable<'a>,
    symtab: &'a ParsingTable<'a, AnyEndian, Symbol>,
    sym_strtab: &'a StringTable<'a>,
}

/// This function identifies direct relocations which are specified in the `.rela.<target_section_name>` section.
fn identify_direct_relocations(
    elf_params: ElfParams<'_>,
    target_section_name: &str,
    section_from_elf: &[u8],
    reloc_ranges: &mut RangeSet<usize>,
) -> Result<(), KernelElfError> {
    if !sections_to_validate().contains(&target_section_name) {
        return Err(KernelElfError::SectionNotFound);
    }
    if let Some(rela_shdr) = elf_params.shdrs.iter().find(|s| {
        s.sh_size > 0
            && s.sh_type == SHT_RELA
            && elf_params
                .shdr_strtab
                .get(s.sh_name as usize)
                .is_ok_and(|n| n == [".rela", target_section_name].join(""))
    }) {
        let relas = elf_params
            .elf
            .section_data_as_relas(&rela_shdr)
            .map_err(|_| KernelElfError::ElfParseFailed)?;
        for rela in relas {
            let r_sym = usize::try_from(rela.r_sym).map_err(|_| KernelElfError::ElfParseFailed)?;
            let r_offset =
                usize::try_from(rela.r_offset).map_err(|_| KernelElfError::ElfParseFailed)?;
            if elf_params.symtab.get(r_sym).is_ok() {
                let reloc_size: usize = match rela.r_type {
                    R_X86_64_64 => 8,
                    R_X86_64_32 | R_X86_64_32S | R_X86_64_PLT32 | R_X86_64_PC32 => 4,
                    _ => {
                        #[cfg(debug_assertions)]
                        todo!("Unsupported relocation type {:?}", rela.r_type);
                        #[cfg(not(debug_assertions))]
                        {
                            log::warn!("Unsupported relocation type {:?}", rela.r_type);
                            return Err(KernelElfError::UnsupportedRelocation);
                        }
                    }
                };
                let start = r_offset;
                if let Some(end) = start
                    .checked_add(reloc_size)
                    .filter(|&end| end <= section_from_elf.len())
                {
                    reloc_ranges.insert(start..end);
                }
            }
        }
    } else {
        return Err(KernelElfError::SectionNotFound);
    }
    Ok(())
}

/// Allowed list of relocation sections. We do not consider other relocation sections like `.rela.debug_*`
#[inline]
fn is_allowed_rela_section(name: &str) -> bool {
    matches!(
        name,
        ".rela.altinstructions"
            | ".rela.call_sites"
            | ".rela.ibt_endbr_seal"
            | ".rela.parainstructions"
            | ".rela.retpoline_sites"
            | ".rela.return_sites"
            | ".rela__patchable_function_entries"
    )
}

/// This function identifies all possible indirect relocations against the target section. For example,
/// a rela section like `.rela.altinstructions` can relocate `.text` if it has unnamed symbols belonging to `.text`.
fn identify_indirect_relocations(
    elf_params: ElfParams<'_>,
    target_section_name: &str,
    section_from_elf: &[u8],
    reloc_ranges: &mut RangeSet<usize>,
) -> Result<(), KernelElfError> {
    for shdr in elf_params.shdrs.iter().filter(|s| {
        s.sh_size > 0
            && s.sh_type == SHT_RELA
            && elf_params
                .shdr_strtab
                .get(s.sh_name as usize)
                .is_ok_and(is_allowed_rela_section)
    }) {
        let relas = elf_params
            .elf
            .section_data_as_relas(&shdr)
            .map_err(|_| KernelElfError::ElfParseFailed)?;
        for rela in relas {
            let r_sym = usize::try_from(rela.r_sym).map_err(|_| KernelElfError::ElfParseFailed)?;
            let r_addend =
                usize::try_from(rela.r_addend).map_err(|_| KernelElfError::ElfParseFailed)?;
            let Ok(sym) = elf_params.symtab.get(r_sym) else {
                continue;
            };
            if let Ok(sym_name) = elf_params
                .sym_strtab
                .get(usize::try_from(sym.st_name).map_err(|_| KernelElfError::ElfParseFailed)?)
                && !sym_name.is_empty()
            {
                continue;
            }

            // checks whether an unnamed symbol belongs to the target section
            if elf_params
                .shdrs
                .get(usize::from(sym.st_shndx))
                .and_then(|s| {
                    if let Ok(sh_name) = usize::try_from(s.sh_name) {
                        elf_params
                            .shdr_strtab
                            .get(sh_name)
                            .map(|n| n == target_section_name)
                    } else {
                        Err(elf::ParseError::IntegerOverflow)
                    }
                })
                .is_ok_and(|belongs_to_target| belongs_to_target)
            {
                let reloc_size: usize = match rela.r_type {
                    R_X86_64_64 => 8,
                    R_X86_64_32 | R_X86_64_32S | R_X86_64_PLT32 | R_X86_64_PC32 => 4,
                    _ => {
                        #[cfg(debug_assertions)]
                        todo!("Unsupported relocation type {:?}", rela.r_type);
                        #[cfg(not(debug_assertions))]
                        {
                            log::warn!("Unsupported relocation type {:?}", rela.r_type);
                            return Err(KernelElfError::UnsupportedRelocation);
                        }
                    }
                };

                // indirect relocations rely on `r_addend` to specify the offsets to patch
                let start = r_addend;
                if let Some(end) = start
                    .checked_add(reloc_size)
                    .filter(|&end| end <= section_from_elf.len())
                {
                    reloc_ranges.insert(start..end);

                    // handle some exceptions which depend on sections
                    let section_name = elf_params
                        .shdr_strtab
                        .get(
                            usize::try_from(shdr.sh_name)
                                .map_err(|_| KernelElfError::ElfParseFailed)?,
                        )
                        .map_err(|_| KernelElfError::ElfParseFailed)?;
                    // `.rela.altinstructions` could patch `nop` which is one byte prior to the specified relocation.
                    if section_name == ".rela.altinstructions"
                        && start > 0
                        && section_from_elf[start - 1] == 0x90
                    {
                        reloc_ranges.insert(start - 1..start);
                    }
                }
            }
        }
    }
    Ok(())
}

/// This function parses the `.modinfo` section of a kernel module ELF
#[cfg(debug_assertions)]
pub(crate) fn parse_modinfo(original_elf_data: &[u8]) -> Result<(), KernelElfError> {
    let elf = ElfBytes::<AnyEndian>::minimal_parse(original_elf_data)
        .map_err(|_| KernelElfError::ElfParseFailed)?;

    let (shdrs_opt, shdr_strtab_opt) = elf
        .section_headers_with_strtab()
        .map_err(|_| KernelElfError::ElfParseFailed)?;
    let shdrs = shdrs_opt.ok_or(KernelElfError::ElfParseFailed)?;
    let shdr_strtab = shdr_strtab_opt.ok_or(KernelElfError::ElfParseFailed)?;

    if let Some(shdr) = shdrs.iter().find(|s| {
        s.sh_flags & u64::from(SHF_ALLOC) != 0
            && s.sh_size > 0
            && shdr_strtab
                .get(s.sh_name as usize)
                .is_ok_and(|n| n == ".modinfo")
    }) {
        let start = usize::try_from(shdr.sh_offset).map_err(|_| KernelElfError::ElfParseFailed)?;
        let end = start
            .checked_add(usize::try_from(shdr.sh_size).map_err(|_| KernelElfError::ElfParseFailed)?)
            .ok_or(KernelElfError::ElfParseFailed)?;
        let modinfo_data = &original_elf_data[start..end];

        for entry in modinfo_data.split(|&b| b == 0) {
            if let Ok(s) = str::from_utf8(entry)
                && let Some((k, v)) = s.split_once('=')
                && k == "name"
            {
                log::debug!("Modinfo: {k} = {v}");
            }
        }
    }
    Ok(())
}

/// This function verifies the signature of a Linux kernel module.
/// When module signing is configured, the Linux kernel build pipeline signs each kernel module and appends
/// the signature to it. This function extracts the signature and verifies it using the system certificate which
/// contains the pubic portion of the build pipeline key. VTL0 does not have access to the private portion.
///
pub(crate) fn verify_kernel_module_signature(
    signed_module: &[u8],
    certs: &[Certificate],
) -> Result<(), VerificationError> {
    let (module_data, signature_der) = extract_module_data_and_signature(signed_module)?;
    let (signature, digest_alg, signature_alg) = decode_signature(signature_der)?;

    // We only support RSA with SHA-256 or SHA-512 for now as most Linux distributions use this combination.
    #[allow(clippy::manual_assert)]
    if (digest_alg != ID_SHA_256 && digest_alg != ID_SHA_512) || (signature_alg != RSA_ENCRYPTION) {
        #[cfg(debug_assertions)]
        todo!(
            "Unsupported digest or signature algorithm: {:?}, {:?}",
            digest_alg,
            signature_alg
        );
        #[cfg(not(debug_assertions))]
        {
            log::warn!(
                "Unsupported digest or signature algorithm: {:?}, {:?}",
                digest_alg,
                signature_alg
            );
            return Err(VerificationError::Unsupported);
        }
    }
    if verify_pkcs1_with_any_cert(certs, digest_alg, module_data, &signature)? {
        Ok(())
    } else {
        Err(VerificationError::AuthenticationFailed)
    }
}

/// The SymCrypt PKCS#1 v1.5 hash for a CMS digest algorithm, and `data`'s digest.
fn pkcs1_digest(
    digest_alg: ObjectIdentifier,
    data: &[u8],
) -> Result<(RsaHash, Vec<u8>), VerificationError> {
    match digest_alg {
        ID_SHA_256 => Ok((RsaHash::Sha256, litebox_crypto::sha256(data).to_vec())),
        ID_SHA_512 => Ok((RsaHash::Sha512, litebox_crypto::sha512(data).to_vec())),
        _ => Err(VerificationError::Unsupported),
    }
}

/// The certificate's RSA public key, if it holds one of at least 2048 bits.
fn rsa_public_key(cert: &Certificate) -> Option<RsaPublicKey> {
    let key_info = &cert.tbs_certificate.subject_public_key_info;
    let key = pkcs1::RsaPublicKey::from_der(key_info.subject_public_key.raw_bytes()).ok()?;
    RsaPublicKey::from_components(key.modulus.as_bytes(), key.public_exponent.as_bytes()).ok()
}

/// Whether any certificate's RSA key verifies the PKCS#1 v1.5 `signature` over `data`.
fn verify_pkcs1_with_any_cert(
    certs: &[Certificate],
    digest_alg: ObjectIdentifier,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, VerificationError> {
    let (hash, digest) = pkcs1_digest(digest_alg, data)?;
    Ok(certs
        .iter()
        .filter_map(rsa_public_key)
        .any(|key| key.verify_pkcs1(hash, &digest, signature).is_ok()))
}

/// This function extracts the module data and signature from a signed kernel module.
/// A signed kernel module has the following layout:
/// <`module_data` (ELF)|`signature_der` (PKCS#7/DER)|`ModuleSignature`|`MODULE_SIGNATURE_MAGIC`>
fn extract_module_data_and_signature(
    signed_module: &[u8],
) -> Result<(&[u8], &[u8]), VerificationError> {
    const MODULE_SIGNATURE_MAGIC: &[u8] = b"~Module signature appended~\n";

    let module_signature_offset = signed_module
        .len()
        .checked_sub(core::mem::size_of::<ModuleSignature>() + MODULE_SIGNATURE_MAGIC.len())
        .filter(|offset| {
            &signed_module[offset + core::mem::size_of::<ModuleSignature>()..]
                == MODULE_SIGNATURE_MAGIC
        })
        .ok_or(VerificationError::SignatureNotFound)?;

    let module_signature = ModuleSignature::read_from_bytes(
        &signed_module[module_signature_offset
            ..module_signature_offset + core::mem::size_of::<ModuleSignature>()],
    )
    .map_err(|_| VerificationError::InvalidSignature)?;
    if !module_signature.is_valid() {
        return Err(VerificationError::InvalidSignature);
    }
    let sig_len = usize::try_from(module_signature.sig_len())
        .map_err(|_| VerificationError::InvalidSignature)?;
    let signature_offset = module_signature_offset
        .checked_sub(sig_len)
        .ok_or(VerificationError::InvalidSignature)?;

    let (module_data, rest) = signed_module.split_at(signature_offset);
    let (signature_der, _) = rest.split_at(sig_len);
    Ok((module_data, signature_der))
}

/// This function decodes the DER-encoded signature from a kernel module and returns the decoded signature
/// along with the digest algorithm and signature algorithm OIDs.
fn decode_signature(
    signature_der: &[u8],
) -> Result<(Vec<u8>, ObjectIdentifier, ObjectIdentifier), VerificationError> {
    let content_info =
        ContentInfo::from_der(signature_der).map_err(|_| VerificationError::InvalidSignature)?;
    let signed_data = SignedData::from_der(
        &content_info
            .content
            .to_der()
            .map_err(|_| VerificationError::InvalidSignature)?,
    )
    .map_err(|_| VerificationError::InvalidSignature)?;

    // `SignedData` can have multiple `SignerInfo`s. A Linux kernel module typically has one `SignerInfo`.
    let signer_info = signed_data
        .signer_infos
        .0
        .get(0)
        .ok_or(VerificationError::InvalidSignature)?;

    let signature = signer_info.signature.as_bytes().to_vec();
    Ok((
        signature,
        signer_info.digest_alg.oid,
        signer_info.signature_algorithm.oid,
    ))
}

/// This function verifies the signature of a Linux kernel blob (`bzImage`) for kexec. In addition to
/// the ELF header, a Linux kernel blob has the PE header to be loaded by the UEFI firmware, known as
/// [EFI boot stub](https://docs.kernel.org/admin-guide/efi-stub.html). This PE header embeds
/// [Authenticode signature](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) for UEFI
/// Secure Boot. The Authenticode signature is computed over the PE image digest and other attributes.
pub(crate) fn verify_kernel_pe_signature(
    kernel_blob: &[u8],
    certs: &[Certificate],
) -> Result<(), VerificationError> {
    // extract the Authenticode signature and its signed attributes from the kernel blob PE
    let authenticode_signature =
        extract_authenticode_signature(kernel_blob).map_err(|_| VerificationError::ParseFailed)?;
    let signature = authenticode_signature.signature();
    let signed_attrs_der = authenticode_signature
        .signer_info()
        .signed_attrs
        .to_der()
        .map_err(|_| VerificationError::InvalidSignature)?;
    let digest_algorithm_oid = authenticode_signature.signer_info().digest_alg.oid;
    #[allow(clippy::manual_assert)]
    if digest_algorithm_oid != ID_SHA_256 && digest_algorithm_oid != ID_SHA_512 {
        #[cfg(debug_assertions)]
        todo!("Unsupported digest algorithm: {:?}", digest_algorithm_oid);
        #[cfg(not(debug_assertions))]
        {
            log::warn!("Unsupported digest algorithm: {:?}", digest_algorithm_oid);
            return Err(VerificationError::Unsupported);
        }
    }
    // verify the authenticity of the signed attributes using the system certificate
    let signature_verified =
        verify_pkcs1_with_any_cert(certs, digest_algorithm_oid, &signed_attrs_der, signature)?;
    // check whether the computed digest matches the one in the Authenticode signature
    let computed_digest = compute_authenticode_digest(kernel_blob, digest_algorithm_oid)?;
    if signature_verified && authenticode_signature.digest() == computed_digest {
        return Ok(());
    }
    Err(VerificationError::AuthenticationFailed)
}

/// This function extracts the Authenticode signature from a kernel blob PE.
fn extract_authenticode_signature(
    kernel_blob: &[u8],
) -> Result<AuthenticodeSignature, VerificationError> {
    let pe = PeFile64::parse(kernel_blob).map_err(|_| VerificationError::ParseFailed)?;
    let mut authenticode_signature: Option<AuthenticodeSignature> = None;
    // focus on the primary Authenticode signature for now

    let Ok(Some(attr_cert_iter)) = AttributeCertificateIterator::new(&pe) else {
        return Err(VerificationError::ParseFailed);
    };
    for attr_cert in attr_cert_iter {
        if let Ok(acert) = attr_cert
            && let Ok(auth_sig) = acert.get_authenticode_signature()
        {
            authenticode_signature = Some(auth_sig);
            break;
        }
    }
    authenticode_signature.ok_or(VerificationError::InvalidSignature)
}

/// This function computes an Authenticode digest over a kernel blob PE.
fn compute_authenticode_digest(
    kernel_blob: &[u8],
    digest_alg: ObjectIdentifier,
) -> Result<Vec<u8>, VerificationError> {
    let pe = PeFile64::parse(kernel_blob).map_err(|_| VerificationError::ParseFailed)?;

    let mut hasher = if digest_alg == ID_SHA_256 {
        AuthenticodeHasher::Sha256(litebox_crypto::Sha256::new())
    } else if digest_alg == ID_SHA_512 {
        AuthenticodeHasher::Sha512(litebox_crypto::Sha512::new())
    } else {
        return Err(VerificationError::Unsupported);
    };
    authenticode_digest(&pe, &mut hasher).map_err(|_| VerificationError::ParseFailed)?;
    Ok(match hasher {
        AuthenticodeHasher::Sha256(hasher) => hasher.finalize().to_vec(),
        AuthenticodeHasher::Sha512(hasher) => hasher.finalize().to_vec(),
    })
}

/// SymCrypt hashing behind the `digest::Update` interface `authenticode` expects.
enum AuthenticodeHasher {
    Sha256(litebox_crypto::Sha256),
    Sha512(litebox_crypto::Sha512),
}

impl digest::Update for AuthenticodeHasher {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(hasher) => hasher.update(data),
            Self::Sha512(hasher) => hasher.update(data),
        }
    }
}

// Linux kernel uses the below 1-5 bytes x86 NOPs
const X86_NOPS: [[u8; POKE_MAX_OPCODE_SIZE]; POKE_MAX_OPCODE_SIZE] = [
    [0x90, 0x00, 0x00, 0x00, 0x00],
    [0x66, 0x90, 0x00, 0x00, 0x00],
    [0x0f, 0x1f, 0x00, 0x00, 0x00],
    [0x0f, 0x1f, 0x40, 0x00, 0x00],
    [0x0f, 0x1f, 0x44, 0x00, 0x00],
];

const INT3_INSN_OPCODE: u8 = 0xcc;
const JMP8_INSN_SIZE: u8 = 2;
const JMP32_INSN_SIZE: u8 = 5;

/// This function validates an invocation of `text_poke_bp_batch` for jump label patching.
/// `text_poke_bp_batch` patches target address (1-5 bytes) with the following steps:
/// - patch the first byte of the target address with breakpoint (INT3) to prevent other cores from
///   executing the address (Linux kernel assumes that one-byte write is atomic)
/// - patch all but the first byte of the target address with actual code or right-sized NOP
/// - patch the first byte with the actual code (and resume stalled execution)
///
/// Each invocation of `text_poke_bp_batch` does one of the steps with a portion of the code (1 or n-1 bytes),
/// so there are up to three invocations for each target target address.
/// Refer [Linux](https://elixir.bootlin.com/linux/v6.6.85/source/arch/x86/kernel/alternative.c#L2164)
pub(crate) fn validate_text_poke_bp_batch(
    patch_data: &HekiPatch,
    precomputed_patch: &HekiPatch,
) -> bool {
    // step 1
    if patch_data.size == 1
        && patch_data.code[0] == INT3_INSN_OPCODE
        && patch_data.pa[0] == precomputed_patch.pa[0]
    {
        return true;
    }

    let offset: usize = if patch_data.size == 1 && patch_data.pa[0] == precomputed_patch.pa[0] {
        0 // step 3
    } else if patch_data.size == precomputed_patch.size - 1 {
        let Some(precomputed_patch_second_byte_pa) = precomputed_patch.pa[0].checked_add(1) else {
            return false;
        };
        let precomputed_patch_second_byte_pa_aligned =
            precomputed_patch_second_byte_pa.is_multiple_of(Size4KiB::SIZE);

        if patch_data.pa[0] != precomputed_patch_second_byte_pa
            && !(patch_data.pa[0] == precomputed_patch.pa[1]
                && precomputed_patch_second_byte_pa_aligned)
        {
            return false;
        }

        // step 2. `ValidatedTextPatch` uses `patch_data.pa[1]` only when
        // `patch_data.pa[0]` leaves the remainder of the patch on the next page.
        // For a legitimate step 2, that next page is the precomputed patch's pa[1].
        if !precomputed_patch_second_byte_pa_aligned && patch_data.pa[1] != precomputed_patch.pa[1]
        {
            return false;
        }
        1
    } else {
        return false;
    };

    // step 2 or 3 (with precomputed patch)
    if patch_data.code[..usize::from(patch_data.size)]
        == precomputed_patch.code[offset..offset + usize::from(patch_data.size)]
    {
        return true;
    }
    // step 2 or 3 (with right-sized NOP)
    if (precomputed_patch.size == JMP8_INSN_SIZE || precomputed_patch.size == JMP32_INSN_SIZE)
        && patch_data.code[..usize::from(patch_data.size)]
            == X86_NOPS[usize::from(precomputed_patch.size) - 1]
                [offset..offset + usize::from(patch_data.size)]
    {
        return true;
    }

    false
}

/// This function checks whether the patch data is valid for a given target
pub(crate) fn validate_text_patch(patch_data: &HekiPatch, precomputed_patch: &HekiPatch) -> bool {
    validate_text_poke_bp_batch(patch_data, precomputed_patch)
    // TODO: support other patching methods
}

/// Errors for kernel ELF validation and relocation.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub(crate) enum KernelElfError {
    #[error("failed to parse ELF file")]
    ElfParseFailed,
    #[error("required section not found")]
    SectionNotFound,
    #[cfg_attr(debug_assertions, allow(dead_code))]
    #[error("unsupported relocation type")]
    UnsupportedRelocation,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RustCrypto RNG over `litebox_crypto::entropy`, for test key generation.
    struct TestRng;

    impl rsa::rand_core::RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            rsa::rand_core::impls::next_u32_via_fill(self)
        }

        fn next_u64(&mut self) -> u64 {
            rsa::rand_core::impls::next_u64_via_fill(self)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            litebox_crypto::entropy(dest);
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl rsa::rand_core::CryptoRng for TestRng {}

    /// A fresh 2048-bit key and its self-signed certificate.
    fn signing_key_and_cert() -> (rsa::RsaPrivateKey, Certificate) {
        use core::str::FromStr;
        use x509_cert::{
            builder::{Builder, CertificateBuilder, Profile},
            name::Name,
            serial_number::SerialNumber,
            spki::SubjectPublicKeyInfoOwned,
            time::Validity,
        };

        let key = rsa::RsaPrivateKey::new(&mut TestRng, 2048).unwrap();
        let spki = SubjectPublicKeyInfoOwned::from_key(key.to_public_key()).unwrap();
        let cert = CertificateBuilder::new(
            Profile::Root,
            SerialNumber::from(1u32),
            Validity::from_now(core::time::Duration::from_secs(3600)).unwrap(),
            Name::from_str("CN=LiteBox heki test").unwrap(),
            spki,
            &rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone()),
        )
        .unwrap()
        .build::<rsa::pkcs1v15::Signature>()
        .unwrap();
        (key, cert)
    }

    /// A detached CMS `SignedData` over `data` without signed attributes, as
    /// Linux `sign-file` produces for modules.
    fn module_signature(
        key: &rsa::RsaPrivateKey,
        cert: &Certificate,
        digest_alg: ObjectIdentifier,
        data: &[u8],
    ) -> Vec<u8> {
        use cms::{
            cert::IssuerAndSerialNumber,
            content_info::CmsVersion,
            signed_data::{EncapsulatedContentInfo, SignerIdentifier, SignerInfo, SignerInfos},
        };
        use rsa::signature::{SignatureEncoding, Signer};
        use x509_cert::{
            der::{Any, asn1::OctetString, asn1::SetOfVec, oid::db::rfc5911::ID_SIGNED_DATA},
            spki::AlgorithmIdentifierOwned,
        };

        let signature = if digest_alg == ID_SHA_256 {
            rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key.clone())
                .sign(data)
                .to_vec()
        } else {
            rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(key.clone())
                .sign(data)
                .to_vec()
        };
        let digest = AlgorithmIdentifierOwned {
            oid: digest_alg,
            parameters: None,
        };
        let signer = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: cert.tbs_certificate.issuer.clone(),
                serial_number: cert.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: digest.clone(),
            signed_attrs: None,
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
            signature: OctetString::new(signature).unwrap(),
            unsigned_attrs: None,
        };
        let signed_data = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::try_from(alloc::vec![digest]).unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: const_oid::db::rfc5911::ID_DATA,
                econtent: None,
            },
            certificates: None,
            crls: None,
            signer_infos: SignerInfos(SetOfVec::try_from(alloc::vec![signer]).unwrap()),
        };
        ContentInfo {
            content_type: ID_SIGNED_DATA,
            content: Any::encode_from(&signed_data).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// `module_data || signature || struct module_signature || magic`.
    fn signed_module(data: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut module = data.to_vec();
        module.extend_from_slice(signature);
        // algo, hash, id_type (PKCS#7), signer_len, key_id_len, pad[3], sig_len (BE)
        module.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 0]);
        module.extend_from_slice(&u32::try_from(signature.len()).unwrap().to_be_bytes());
        module.extend_from_slice(b"~Module signature appended~\n");
        module
    }

    #[test]
    fn kernel_module_signature_is_verified_with_symcrypt() {
        let (key, cert) = signing_key_and_cert();
        let mut data = alloc::vec![0u8; 300];
        litebox_crypto::entropy(&mut data);
        for digest_alg in [ID_SHA_256, ID_SHA_512] {
            let signature = module_signature(&key, &cert, digest_alg, &data);
            let module = signed_module(&data, &signature);
            verify_kernel_module_signature(&module, core::slice::from_ref(&cert)).unwrap();

            let mut tampered = module.clone();
            tampered[0] ^= 1;
            assert!(matches!(
                verify_kernel_module_signature(&tampered, core::slice::from_ref(&cert)),
                Err(VerificationError::AuthenticationFailed)
            ));
            assert!(matches!(
                verify_kernel_module_signature(&module, &[]),
                Err(VerificationError::AuthenticationFailed)
            ));
        }
    }

    fn patch(pa: [u64; 2], code: &[u8]) -> HekiPatch {
        let mut patch = HekiPatch::default();
        patch.pa = pa;
        patch.size = u8::try_from(code.len()).expect("test patch code is too length");
        patch.code[..code.len()].copy_from_slice(code);
        patch
    }

    #[test]
    fn validate_text_poke_bp_batch_accepts_step_2_starting_on_second_page() {
        let precomputed = patch([0x1fff, 0x2000], &[0xe9, 0x01, 0x02, 0x03, 0x04]);
        let patch_data = patch([precomputed.pa[1], 0], &[0x01, 0x02, 0x03, 0x04]);

        assert!(validate_text_poke_bp_batch(&patch_data, &precomputed));
    }

    #[test]
    fn validate_text_poke_bp_batch_rejects_straddling_step_2_wrong_pa_1() {
        let precomputed = patch([0x1ffe, 0x2000], &[0xe9, 0x01, 0x02]);
        let patch_data = patch([precomputed.pa[0] + 1, 0x3000], &[0x01, 0x02]);

        assert!(!validate_text_poke_bp_batch(&patch_data, &precomputed));
    }
}
