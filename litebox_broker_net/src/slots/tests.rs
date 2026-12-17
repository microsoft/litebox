// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use alloc::collections::BTreeMap;

fn insert(slots: &mut Slots<usize>, value: usize) -> u64 {
    slots.reserve().unwrap();
    slots.insert_reserved(value)
}

#[test]
fn stale_ids_cannot_read_mutate_or_remove_replacements() {
    let mut table = Slots::new(3);
    let first = insert(&mut table, 1);
    let stale = insert(&mut table, 2);
    let moved = insert(&mut table, 3);
    assert_eq!(table.reserve(), Err(BrokerError::ResourceExhausted));
    assert_eq!(table.remove(first), Some(1));
    assert_eq!(table.get(moved), Some(&3));
    assert_eq!(table.remove(stale), Some(2));
    // The free link is now 0, a valid position occupied by `moved`.
    assert_eq!(table.get(stale), None);
    let replacement = insert(&mut table, 4);
    assert_eq!(table.slot(replacement), table.slot(stale));
    assert!(replacement > moved);
    assert_eq!(table.get_mut(stale), None);
    assert_eq!(table.remove(stale), None);
    assert_eq!(table.remove(moved), Some(3));
    assert_eq!(table.remove(replacement), Some(4));
    assert_eq!(table.entries.capacity(), 0);
    assert_eq!(table.positions.capacity(), 0);
    let fresh = insert(&mut table, 5);
    assert!(fresh > replacement);
    assert_eq!(table.get(first), None);
    assert_eq!(table.get(fresh), Some(&5));
}

#[test]
fn exhaustion_fails_before_consuming_an_id() {
    assert_eq!(
        Slots::<usize>::new(0).reserve(),
        Err(BrokerError::ResourceExhausted)
    );
    let mut table = Slots::<usize>::new(1024);
    table.generation = !(table.stride - 1);
    assert_eq!(table.reserve(), Err(BrokerError::ResourceExhausted));
    assert!(table.is_empty());
}

#[test]
fn repeated_churn_preserves_every_live_mapping() {
    let mut table = Slots::new(1024);
    let mut expected = BTreeMap::new();
    let mut ids = Vec::new();
    for i in 0..1024 {
        let id = insert(&mut table, i);
        ids.push(id);
        expected.insert(id, i);
    }
    for round in 0..8 {
        for i in 0..1024 {
            let index = (617 * i + round) % 1024;
            let old = ids[index];
            assert_eq!(table.remove(old), expected.remove(&old));
            let id = insert(&mut table, i);
            ids[index] = id;
            *table.get_mut(id).unwrap() += 1;
            expected.insert(id, i + 1);
            assert_eq!(table.remove(old), None);
        }
        assert_eq!(table.len(), expected.len());
        assert_eq!(
            table
                .iter()
                .map(|(&id, &v)| (id, v))
                .collect::<BTreeMap<_, _>>(),
            expected
        );
    }
}
