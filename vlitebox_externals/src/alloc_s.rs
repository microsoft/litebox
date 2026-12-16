// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::alloc_crate::boxed::Box;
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
        IteratorSpec::remaining(&iter).map_values(|r: &mut T| *r) == old(vec)@,
        IteratorSpec::remaining(&iter).map_values(|r: &mut T| *final(r)) == final(vec)@,
        IteratorSpec::remaining(&iter).len() == old(vec).len(),
        IteratorSpec::produces(&iter).all(|p: bool| p),
        IteratorSpec::decrease(&iter) is Some,
;

pub assume_specification<T, A: Allocator>[ Vec::<T, A>::into_boxed_slice ](vec: Vec<T, A>) -> (slice: Box<[T], A>)
    ensures
        slice@ == vec@,
;

} // verus!
