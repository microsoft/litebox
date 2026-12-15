// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! IDKS PTA. The shim supplies TA identity; the broker supplies deployment claims and signs.

use crate::syscalls::pta::PTA_DEFAULT_FLAGS;
use crate::{Task, UserConstPtr, UserMutPtr, syscalls::Cleanup};
use alloc::vec::Vec;
use litebox::key::KeyError;
use litebox::platform::{RawConstPointer as _, RawMutPointer as _};
use litebox_broker_protocol::key::{
    ATTESTATION_KEY_NAME, EndorsementFraming, KeyOperation, KeyType, MAX_KEY_TRANSFER_SIZE,
    TA_ATTRIBUTES_SIZE, TaAttributes,
};
use litebox_common_optee::{TaFlags, TeeParamType, TeeResult, TeeUuid, UteeParams};
use num_enum::TryFromPrimitive;

const IDKS_ENDORSEMENT_DATA_MAX_SIZE: usize = 64 * 1024;
// Reserve half the transfer for claims, certificate and signature.
const _: () = assert!(IDKS_ENDORSEMENT_DATA_MAX_SIZE <= MAX_KEY_TRANSFER_SIZE as usize / 2);

pub(crate) struct IdksPta;

#[derive(Clone, Copy, TryFromPrimitive)]
#[repr(u32)]
pub(crate) enum IdksCommandId {
    EndorseData = 0,
    EndorsePreframedData = 1,
}

impl IdksPta {
    pub(crate) const FLAGS: TaFlags = PTA_DEFAULT_FLAGS.union(TaFlags::CONCURRENT);
    pub(crate) const UUID: TeeUuid = TeeUuid {
        time_low: 0xfd79_8211,
        time_mid: 0x38a3,
        time_hi_and_version: 0x474a,
        clock_seq_and_node: [0xab, 0x6c, 0x75, 0x61, 0x0d, 0x45, 0x35, 0x93],
    };

    pub(crate) fn open_session(params: &UteeParams) -> Result<u32, TeeResult> {
        crate::syscalls::pta::open_default_pta_session(params)
    }

    pub(crate) fn close_session<Platform: crate::OpteeShimPlatform>(
        _task: &Task<Platform>,
        _session_id: u32,
    ) {
    }

    pub(crate) fn invoke_command<Platform: crate::OpteeShimPlatform>(
        task: &Task<Platform>,
        cmd_id: u32,
        params: &mut UteeParams,
    ) -> Result<Cleanup, TeeResult> {
        use TeeParamType::{MemrefInput, MemrefOutput, None};

        let framing = match IdksCommandId::try_from(cmd_id).map_err(|_| TeeResult::BadParameters)? {
            IdksCommandId::EndorsePreframedData => EndorsementFraming::Prefix,
            IdksCommandId::EndorseData => EndorsementFraming::Embedded,
        };
        if !params.has_types([MemrefInput, MemrefOutput, None, None]) {
            return Err(TeeResult::BadParameters);
        }
        let (data_addr, data_size) = params
            .get_values(0)
            .map_err(|_| TeeResult::BadParameters)?
            .ok_or(TeeResult::BadParameters)?;
        let data_size = usize::try_from(data_size).map_err(|_| TeeResult::BadParameters)?;
        if data_size > IDKS_ENDORSEMENT_DATA_MAX_SIZE || (data_size != 0 && data_addr == 0) {
            return Err(TeeResult::BadParameters);
        }
        let (out_addr, capacity) = params
            .get_values(1)
            .map_err(|_| TeeResult::BadParameters)?
            .ok_or(TeeResult::BadParameters)?;

        // A size query must not read the TA's data or sign anything.
        let litebox = &task.global.litebox;
        let scope = task.key_scope();
        let key = litebox
            .search_key(scope, KeyType::Asymmetric, ATTESTATION_KEY_NAME)
            .map_err(endorsement_error)?;
        let info = litebox.key_info(scope, key).map_err(endorsement_error)?;
        let required = data_size
            .checked_add(info.endorsement_overhead as usize)
            .filter(|size| *size <= MAX_KEY_TRANSFER_SIZE as usize)
            .ok_or(TeeResult::BadParameters)?;
        if capacity < required as u64 {
            params
                .set_values(1, out_addr, required as u64)
                .map_err(|_| TeeResult::BadParameters)?;
            return Err(TeeResult::ShortBuffer);
        }
        if out_addr == 0 {
            return Err(TeeResult::BadParameters);
        }

        let attributes = TaAttributes {
            version: task.ta_svn,
            digest: task.ta_digest,
            loaded_at_runtime: task.ta_dynamic,
        };
        let mut input = Vec::with_capacity(TA_ATTRIBUTES_SIZE + data_size);
        input.extend_from_slice(&attributes.to_bytes());
        if data_size != 0 {
            let data = UserConstPtr::<Platform, u8>::from_usize(
                usize::try_from(data_addr).map_err(|_| TeeResult::BadParameters)?,
            )
            .to_owned_slice(data_size)
            .ok_or(TeeResult::BadParameters)?;
            input.extend_from_slice(&data);
        }
        let mut output = alloc::vec![0; required];
        let length = litebox
            .compute_with_key(
                scope,
                key,
                KeyOperation::Endorse(framing),
                &input,
                &mut output,
            )
            .map_err(endorsement_error)?;
        UserMutPtr::<Platform, u8>::from_usize(
            usize::try_from(out_addr).map_err(|_| TeeResult::BadParameters)?,
        )
        .copy_from_slice(0, &output[..length])
        .ok_or(TeeResult::AccessDenied)?;
        params
            .set_values(1, out_addr, length as u64)
            .map_err(|_| TeeResult::BadParameters)?;
        Ok(Cleanup::None)
    }
}

fn endorsement_error(error: KeyError) -> TeeResult {
    match error {
        KeyError::NoBroker | KeyError::Broker(_) => TeeResult::CommunicationError,
        KeyError::InvalidArgument => TeeResult::BadParameters,
        KeyError::ShortBuffer(_) => TeeResult::ShortBuffer,
        _ => TeeResult::GenericError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pta_endorsements_state_the_task_and_report_their_size() {
        const DATA: &[u8] = b"TA data\0nonceIDKS";
        let mut task = crate::syscalls::tests::key_task();
        task.ta_svn = 7;
        for (command, data, offset) in [
            (IdksCommandId::EndorseData, DATA, 12),
            (IdksCommandId::EndorsePreframedData, DATA, 0),
            (IdksCommandId::EndorseData, &[], 12),
        ] {
            let invoke = |params: &mut UteeParams| {
                IdksPta::invoke_command(&task, command as u32, params).map(|_| ())
            };
            let mut params = UteeParams::new();
            params.set_type(0, TeeParamType::MemrefInput).unwrap();
            params.set_type(1, TeeParamType::MemrefOutput).unwrap();
            if !data.is_empty() {
                params
                    .set_values(0, data.as_ptr() as u64, data.len() as u64)
                    .unwrap();
            }
            assert_eq!(invoke(&mut params), Err(TeeResult::ShortBuffer));
            let (_, size) = params.get_values(1).unwrap().unwrap();
            let mut output = alloc::vec![0xcc; usize::try_from(size).unwrap() + 1];
            let addr = output.as_mut_ptr() as u64;
            params.set_values(1, addr, size - 1).unwrap();
            assert_eq!(invoke(&mut params), Err(TeeResult::ShortBuffer));
            assert!(output.iter().all(|&byte| byte == 0xcc));

            params.set_values(1, addr, size + 1).unwrap();
            invoke(&mut params).unwrap();
            assert_eq!(params.get_values(1).unwrap(), Some((addr, size)));
            assert_eq!(output.last(), Some(&0xcc));
            assert_eq!(&output[offset..][..data.len()], data);
            let identity = &output[12 + data.len()..];
            assert_eq!(identity[..16], task.ta_app_id.to_le_bytes());
            assert_eq!(identity[16..20], task.ta_svn.to_le_bytes());
        }
    }
}
