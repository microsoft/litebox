// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::alloc_crate::sync::Weak;
use crate::alloc_crate::vec::Vec;
use core::alloc::{Allocator, Layout};
use vstd::prelude::*;
use vstd::std_specs::iter::IteratorSpec;

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExLayout(Layout);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(T)]
#[verifier::reject_recursive_types(A)]
pub struct ExWeak<T: ?Sized, A: Allocator>(Weak<T, A>);

pub assume_specification<'a, T, A: Allocator>[ <&'a mut Vec<T, A> as core::iter::IntoIterator>::into_iter ](
    vec: &'a mut Vec<T, A>,
) -> (iter: <&'a mut Vec<T, A> as core::iter::IntoIterator>::IntoIter)
    ensures
        IteratorSpec::remaining(&iter).len() == old(vec)@.len() == final(vec)@.len(),
        IteratorSpec::remaining(&iter).len() == old(vec).len(),
        // Each yielded reference initially points at the corresponding element...
        forall|i: int|
            #![trigger IteratorSpec::remaining(&iter)[i]]
            0 <= i < old(vec)@.len() ==> *IteratorSpec::remaining(&iter)[i] == old(vec)@[i],
        // ...and its eventual value flows back to the corresponding element.
        forall|i: int|
            #![trigger IteratorSpec::remaining(&iter)[i]]
            #![trigger final(vec)@[i]]
            0 <= i < old(vec)@.len() ==> *final(IteratorSpec::remaining(&iter)[i])
                == final(vec)@[i],
        IteratorSpec::obeys_prophetic_iter_laws(&iter),
        IteratorSpec::produces(&iter).all(|p: bool| p),
        IteratorSpec::decrease(&iter) is Some,
;

} // verus!
