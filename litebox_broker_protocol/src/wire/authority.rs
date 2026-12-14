// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::authority::{DomainId, PrincipalId, Privileges};

use super::primitive::{Decoder, Encoder};
use super::{Wire, WireError};

wire_newtype!(DomainId: u32);
wire_newtype!(PrincipalId: u32);

impl Wire for Privileges {
    const MAX_SIZE: usize = u32::MAX_SIZE;

    fn encode(&self, encoder: &mut Encoder) {
        self.bits().encode(encoder);
    }

    /// Keeps unknown bits, for the broker to reject them as invalid
    /// privileges.
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self::from_bits_retain(u32::decode(decoder)?))
    }
}
