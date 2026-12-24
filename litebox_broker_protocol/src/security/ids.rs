// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linear merges over strictly ascending `u32` slices, the canonical form of one domain's ids.

use alloc::vec::Vec;
use core::cmp::Ordering;

/// Whether `ids` is strictly ascending, so sorted and without duplicates.
pub(crate) fn is_canonical(ids: &[u32]) -> bool {
    ids.windows(2).all(|pair| pair[0] < pair[1])
}

pub(super) fn contains(ids: &[u32], id: u32) -> bool {
    ids.binary_search(&id).is_ok()
}

/// Sorts `ids` and removes duplicates.
pub(super) fn canonicalize(mut ids: Vec<u32>) -> Vec<u32> {
    ids.sort_unstable();
    ids.dedup();
    ids
}

pub(super) fn union(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut result = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while let (Some(&x), Some(&y)) = (a.get(i), b.get(j)) {
        match x.cmp(&y) {
            Ordering::Less => {
                result.push(x);
                i += 1;
            }
            Ordering::Greater => {
                result.push(y);
                j += 1;
            }
            Ordering::Equal => {
                result.push(x);
                i += 1;
                j += 1;
            }
        }
    }
    result.extend_from_slice(&a[i..]);
    result.extend_from_slice(&b[j..]);
    result
}

pub(super) fn intersection(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut result = Vec::new();
    let (mut i, mut j) = (0, 0);
    while let (Some(&x), Some(&y)) = (a.get(i), b.get(j)) {
        match x.cmp(&y) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                result.push(x);
                i += 1;
                j += 1;
            }
        }
    }
    result
}

/// `a \ b`.
pub(super) fn difference(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut result = Vec::with_capacity(a.len());
    let (mut i, mut j) = (0, 0);
    while let (Some(&x), Some(&y)) = (a.get(i), b.get(j)) {
        match x.cmp(&y) {
            Ordering::Less => {
                result.push(x);
                i += 1;
            }
            Ordering::Greater => j += 1,
            Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    result.extend_from_slice(&a[i..]);
    result
}

/// `a ⊆ b`.
pub(super) fn is_subset(a: &[u32], b: &[u32]) -> bool {
    if a.len() > b.len() {
        return false;
    }
    let mut j = 0;
    for &x in a {
        loop {
            match b.get(j).map(|y| y.cmp(&x)) {
                Some(Ordering::Less) => j += 1,
                Some(Ordering::Equal) => {
                    j += 1;
                    break;
                }
                Some(Ordering::Greater) | None => return false,
            }
        }
    }
    true
}

pub(super) fn is_disjoint(a: &[u32], b: &[u32]) -> bool {
    let (mut i, mut j) = (0, 0);
    while let (Some(&x), Some(&y)) = (a.get(i), b.get(j)) {
        match x.cmp(&y) {
            Ordering::Less => i += 1,
            Ordering::Greater => j += 1,
            Ordering::Equal => return false,
        }
    }
    true
}

/// Whether every id of `ids` is in `first`, in `second` or among `extra`.
pub(super) fn is_covered(
    ids: &[u32],
    first: &[u32],
    second: &[u32],
    extra: [Option<u32>; 2],
) -> bool {
    let (mut i, mut j) = (0, 0);
    ids.iter().all(|&id| {
        while first.get(i).is_some_and(|&x| x < id) {
            i += 1;
        }
        while second.get(j).is_some_and(|&y| y < id) {
            j += 1;
        }
        first.get(i) == Some(&id) || second.get(j) == Some(&id) || extra.contains(&Some(id))
    })
}
