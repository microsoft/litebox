// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Principal sets and patterns, and their algebra.
//!
//! Both keep domains ascending, so every binary operation is one merge over the two domain lists
//! and, within a shared domain, one merge over their ids.

use alloc::vec::Vec;
use core::cmp::Ordering;
use core::iter::Peekable;

use super::ids;
use super::{DomainId, DomainPattern, Pattern, Principal, PrincipalSet};

/// One domain's ids as seen by the merges: absent domains are `Listed` with no ids.
#[derive(Clone, Copy)]
enum View<'a> {
    Listed(&'a [u32]),
    AllBut(&'a [u32]),
}

impl Default for View<'_> {
    fn default() -> Self {
        Self::Listed(&[])
    }
}

impl View<'_> {
    fn contains(self, id: u32) -> bool {
        match self {
            Self::Listed(listed) => ids::contains(listed, id),
            Self::AllBut(excluded) => !ids::contains(excluded, id),
        }
    }

    fn union(self, other: View<'_>) -> DomainPattern {
        match (self, other) {
            (View::Listed(a), View::Listed(b)) => DomainPattern::Listed(ids::union(a, b)),
            (View::Listed(listed), View::AllBut(excluded))
            | (View::AllBut(excluded), View::Listed(listed)) => {
                DomainPattern::AllBut(ids::difference(excluded, listed))
            }
            (View::AllBut(a), View::AllBut(b)) => DomainPattern::AllBut(ids::intersection(a, b)),
        }
    }

    fn intersection(self, other: View<'_>) -> DomainPattern {
        match (self, other) {
            (View::Listed(a), View::Listed(b)) => DomainPattern::Listed(ids::intersection(a, b)),
            (View::Listed(listed), View::AllBut(excluded))
            | (View::AllBut(excluded), View::Listed(listed)) => {
                DomainPattern::Listed(ids::difference(listed, excluded))
            }
            (View::AllBut(a), View::AllBut(b)) => DomainPattern::AllBut(ids::union(a, b)),
        }
    }

    fn difference(self, other: View<'_>) -> DomainPattern {
        match (self, other) {
            (View::Listed(a), View::Listed(b)) => DomainPattern::Listed(ids::difference(a, b)),
            (View::Listed(listed), View::AllBut(excluded)) => {
                DomainPattern::Listed(ids::intersection(listed, excluded))
            }
            (View::AllBut(excluded), View::Listed(listed)) => {
                DomainPattern::AllBut(ids::union(excluded, listed))
            }
            (View::AllBut(a), View::AllBut(b)) => DomainPattern::Listed(ids::difference(b, a)),
        }
    }

    // A listed domain is never a superset of a cofinite one: no list holds 2^32 ids.
    fn is_subset(self, other: View<'_>) -> bool {
        match (self, other) {
            (View::Listed(a), View::Listed(b)) => ids::is_subset(a, b),
            (View::Listed(listed), View::AllBut(excluded)) => ids::is_disjoint(listed, excluded),
            (View::AllBut(_), View::Listed(_)) => false,
            (View::AllBut(a), View::AllBut(b)) => ids::is_subset(b, a),
        }
    }
}

impl DomainPattern {
    fn view(&self) -> View<'_> {
        match self {
            Self::Listed(listed) => View::Listed(listed),
            Self::AllBut(excluded) => View::AllBut(excluded),
        }
    }

    /// Whether the domain part is in canonical form: strictly ascending ids, and `Listed` ones
    /// non-empty.
    pub(crate) fn is_canonical(&self) -> bool {
        match self {
            Self::Listed(listed) => !listed.is_empty() && ids::is_canonical(listed),
            Self::AllBut(excluded) => ids::is_canonical(excluded),
        }
    }

    /// Whether the domain part holds `id`. The part must be canonical.
    pub(crate) fn contains(&self, id: u32) -> bool {
        self.view().contains(id)
    }
}

/// Merges two ascending domain lists, yielding each domain either names with both parts
/// (the part type's default where one does not name it).
struct Merge<A: Iterator, B: Iterator> {
    a: Peekable<A>,
    b: Peekable<B>,
}

fn merge<X, Y, A, B>(a: A, b: B) -> Merge<A::IntoIter, B::IntoIter>
where
    X: Default,
    Y: Default,
    A: IntoIterator<Item = (DomainId, X)>,
    B: IntoIterator<Item = (DomainId, Y)>,
{
    Merge {
        a: a.into_iter().peekable(),
        b: b.into_iter().peekable(),
    }
}

impl<X, Y, A, B> Iterator for Merge<A, B>
where
    X: Default,
    Y: Default,
    A: Iterator<Item = (DomainId, X)>,
    B: Iterator<Item = (DomainId, Y)>,
{
    type Item = (DomainId, X, Y);

    fn next(&mut self) -> Option<Self::Item> {
        let order = match (self.a.peek(), self.b.peek()) {
            (None, None) => return None,
            (Some((a, _)), Some((b, _))) => a.cmp(b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
        };
        match order {
            Ordering::Less => {
                let (domain, x) = self.a.next()?;
                Some((domain, x, Y::default()))
            }
            Ordering::Greater => {
                let (domain, y) = self.b.next()?;
                Some((domain, X::default(), y))
            }
            Ordering::Equal => {
                let (domain, x) = self.a.next()?;
                let (_, y) = self.b.next()?;
                Some((domain, x, y))
            }
        }
    }
}

/// Collects domain parts into a canonical pattern, dropping empty `Listed` parts.
fn collect_pattern(parts: impl Iterator<Item = (DomainId, DomainPattern)>) -> Pattern {
    Pattern {
        domains: parts
            .filter(|(_, part)| !matches!(part, DomainPattern::Listed(listed) if listed.is_empty()))
            .collect(),
    }
}

/// Collects domain ids into a canonical set, dropping empty domains.
fn collect_set(parts: impl Iterator<Item = (DomainId, Vec<u32>)>) -> PrincipalSet {
    PrincipalSet {
        domains: parts.filter(|(_, listed)| !listed.is_empty()).collect(),
    }
}

impl PrincipalSet {
    /// The empty set.
    pub const fn new() -> Self {
        Self {
            domains: Vec::new(),
        }
    }

    /// Builds a set from canonical domain parts.
    ///
    /// Returns `None` unless domains strictly ascend and each has a non-empty, strictly ascending
    /// id list.
    pub(crate) fn from_canonical(domains: Vec<(DomainId, Vec<u32>)>) -> Option<Self> {
        let canonical = domains.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && domains
                .iter()
                .all(|(_, listed)| !listed.is_empty() && ids::is_canonical(listed));
        canonical.then_some(Self { domains })
    }

    fn views(&self) -> impl Iterator<Item = (DomainId, &[u32])> {
        self.domains
            .iter()
            .map(|(domain, listed)| (*domain, listed.as_slice()))
    }

    /// Adds `principal`, returning whether it was absent.
    pub fn insert(&mut self, principal: Principal) -> bool {
        match self
            .domains
            .binary_search_by_key(&principal.domain, |(domain, _)| *domain)
        {
            Ok(index) => {
                let listed = &mut self.domains[index].1;
                match listed.binary_search(&principal.id) {
                    Ok(_) => false,
                    Err(position) => {
                        listed.insert(position, principal.id);
                        true
                    }
                }
            }
            Err(index) => {
                self.domains
                    .insert(index, (principal.domain, alloc::vec![principal.id]));
                true
            }
        }
    }

    /// Whether the set holds `principal`.
    pub fn contains(&self, principal: Principal) -> bool {
        ids::contains(self.ids(principal.domain), principal.id)
    }

    /// The ids the set holds in `domain`, ascending.
    pub fn ids(&self, domain: DomainId) -> &[u32] {
        match self
            .domains
            .binary_search_by_key(&domain, |(domain, _)| *domain)
        {
            Ok(index) => &self.domains[index].1,
            Err(_) => &[],
        }
    }

    /// The domains the set names, ascending, each with its non-empty ascending ids.
    pub fn domains(&self) -> impl Iterator<Item = (DomainId, &[u32])> {
        self.views()
    }

    /// Whether the set holds some principal of `domain`.
    pub fn names_domain(&self, domain: DomainId) -> bool {
        !self.ids(domain).is_empty()
    }

    /// The number of principals in the set.
    pub fn len(&self) -> usize {
        self.domains.iter().map(|(_, listed)| listed.len()).sum()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// The principals in the set, ascending.
    pub fn iter(&self) -> impl Iterator<Item = Principal> {
        self.domains
            .iter()
            .flat_map(|(domain, listed)| listed.iter().map(|&id| Principal::new(*domain, id)))
    }

    /// Whether every principal of `self` is in `other`.
    pub fn is_subset(&self, other: &Self) -> bool {
        merge(self.views(), other.views()).all(|(_, a, b)| ids::is_subset(a, b))
    }

    /// Whether `self` and `other` share no principal.
    pub fn is_disjoint(&self, other: &Self) -> bool {
        merge(self.views(), other.views()).all(|(_, a, b)| ids::is_disjoint(a, b))
    }

    /// `self ∪ other`.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        collect_set(merge(self.views(), other.views()).map(|(d, a, b)| (d, ids::union(a, b))))
    }

    /// `self ∩ other`.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        collect_set(
            merge(self.views(), other.views()).map(|(d, a, b)| (d, ids::intersection(a, b))),
        )
    }

    /// `self \ other`.
    #[must_use]
    pub fn difference(&self, other: &Self) -> Self {
        collect_set(merge(self.views(), other.views()).map(|(d, a, b)| (d, ids::difference(a, b))))
    }

    /// The principals of `self` outside `pattern`.
    #[must_use]
    pub fn difference_pattern(&self, pattern: &Pattern) -> Self {
        collect_set(
            merge(self.views(), pattern.views()).map(|(domain, listed, part)| {
                let kept = match part {
                    View::Listed(other) => ids::difference(listed, other),
                    View::AllBut(excluded) => ids::intersection(listed, excluded),
                };
                (domain, kept)
            }),
        )
    }
}

impl FromIterator<Principal> for PrincipalSet {
    fn from_iter<I: IntoIterator<Item = Principal>>(iter: I) -> Self {
        let mut principals: Vec<Principal> = iter.into_iter().collect();
        principals.sort_unstable();
        principals.dedup();
        let mut domains: Vec<(DomainId, Vec<u32>)> = Vec::new();
        for principal in principals {
            match domains.last_mut() {
                Some((domain, listed)) if *domain == principal.domain => listed.push(principal.id),
                _ => domains.push((principal.domain, alloc::vec![principal.id])),
            }
        }
        Self { domains }
    }
}

impl Pattern {
    /// The empty pattern.
    pub const fn new() -> Self {
        Self {
            domains: Vec::new(),
        }
    }

    /// Builds a pattern from canonical domain parts.
    ///
    /// Returns `None` unless domains strictly ascend and each part is canonical.
    pub(crate) fn from_canonical(domains: Vec<(DomainId, DomainPattern)>) -> Option<Self> {
        let canonical = domains.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && domains.iter().all(|(_, part)| part.is_canonical());
        canonical.then_some(Self { domains })
    }

    /// The pattern holding exactly the ids `listed` of `domain`.
    pub fn listed(domain: DomainId, listed: impl IntoIterator<Item = u32>) -> Self {
        let listed = ids::canonicalize(listed.into_iter().collect());
        collect_pattern(core::iter::once((domain, DomainPattern::Listed(listed))))
    }

    /// The pattern holding every id of `domain` except `excluded`.
    pub fn all_but(domain: DomainId, excluded: impl IntoIterator<Item = u32>) -> Self {
        let excluded = ids::canonicalize(excluded.into_iter().collect());
        Self {
            domains: alloc::vec![(domain, DomainPattern::AllBut(excluded))],
        }
    }

    /// The pattern holding every id of `domain`.
    pub fn all_of(domain: DomainId) -> Self {
        Self::all_but(domain, [])
    }

    /// The pattern holding only `principal`.
    pub fn principal(principal: Principal) -> Self {
        Self::listed(principal.domain, [principal.id])
    }

    fn views(&self) -> impl Iterator<Item = (DomainId, View<'_>)> {
        self.domains
            .iter()
            .map(|(domain, part)| (*domain, part.view()))
    }

    /// The domains the pattern names, ascending, each with its canonical part.
    pub fn domains(&self) -> impl Iterator<Item = (DomainId, &DomainPattern)> {
        self.domains.iter().map(|(domain, part)| (*domain, part))
    }

    /// The part of `domain`, if the pattern names it.
    pub fn domain(&self, domain: DomainId) -> Option<&DomainPattern> {
        self.domains
            .binary_search_by_key(&domain, |(domain, _)| *domain)
            .ok()
            .map(|index| &self.domains[index].1)
    }

    /// Whether the pattern has a part for `domain`.
    pub fn names_domain(&self, domain: DomainId) -> bool {
        self.domain(domain).is_some()
    }

    /// Whether the pattern holds no principal.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Whether the pattern holds `principal`.
    pub fn contains(&self, principal: Principal) -> bool {
        self.domain(principal.domain)
            .is_some_and(|part| part.contains(principal.id))
    }

    /// Whether the pattern holds every principal of `set`.
    pub fn contains_set(&self, set: &PrincipalSet) -> bool {
        merge(set.views(), self.views()).all(|(_, a, b)| View::Listed(a).is_subset(b))
    }

    /// The number of principals the pattern holds, or `None` if any domain part is
    /// [`DomainPattern::AllBut`].
    pub fn finite_len(&self) -> Option<usize> {
        self.domains
            .iter()
            .map(|(_, part)| match part {
                DomainPattern::Listed(listed) => Some(listed.len()),
                DomainPattern::AllBut(_) => None,
            })
            .sum()
    }

    /// The principals the pattern holds, or `None` if any domain part is
    /// [`DomainPattern::AllBut`].
    pub fn to_set(&self) -> Option<PrincipalSet> {
        let domains = self
            .domains
            .iter()
            .map(|(domain, part)| match part {
                DomainPattern::Listed(listed) => Some((*domain, listed.clone())),
                DomainPattern::AllBut(_) => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(PrincipalSet { domains })
    }

    /// Whether every principal of `self` is in `other`.
    pub fn is_subset(&self, other: &Self) -> bool {
        merge(self.views(), other.views()).all(|(_, a, b)| a.is_subset(b))
    }

    /// `self ∪ other`.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        collect_pattern(merge(self.views(), other.views()).map(|(d, a, b)| (d, a.union(b))))
    }

    /// `self ∩ other`.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        collect_pattern(merge(self.views(), other.views()).map(|(d, a, b)| (d, a.intersection(b))))
    }

    /// `self \ other`.
    #[must_use]
    pub fn difference(&self, other: &Self) -> Self {
        collect_pattern(merge(self.views(), other.views()).map(|(d, a, b)| (d, a.difference(b))))
    }

    /// The principals of `self` outside `set`.
    #[must_use]
    pub fn difference_set(&self, set: &PrincipalSet) -> Self {
        collect_pattern(
            merge(self.views(), set.views()).map(|(d, a, b)| (d, a.difference(View::Listed(b)))),
        )
    }
}

impl From<&PrincipalSet> for Pattern {
    fn from(set: &PrincipalSet) -> Self {
        Self {
            domains: set
                .domains
                .iter()
                .map(|(domain, listed)| (*domain, DomainPattern::Listed(listed.clone())))
                .collect(),
        }
    }
}

impl From<PrincipalSet> for Pattern {
    fn from(set: PrincipalSet) -> Self {
        Self {
            domains: set
                .domains
                .into_iter()
                .map(|(domain, listed)| (domain, DomainPattern::Listed(listed)))
                .collect(),
        }
    }
}
