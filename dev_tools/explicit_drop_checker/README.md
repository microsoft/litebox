# explicit_drop_checker

## Why

A stopgap until Verus supports `Drop`. Dropping a spin lock guard releases the lock, but Verus can't
put a precondition on an implicit drop, so it never checks that the guarded value still satisfies the
lock invariant. Verified code must instead release each `ExplicitDrop` value (spin guards and `Vec`s
of them) with `#[cfg(verus_only)] value.explicit_drop();`, whose precondition proves the invariant.

## How it works

The tool reads Verus's VIR log and the crate's MIR, and flags implicit drops and `core::mem::drop`
calls of `ExplicitDrop` values in verified functions. A guard created by spin's `lock`/`write` in the
same function and never `&mut`/`&raw` borrowed there is exempt, since it can't have changed.

## How to run

From the repo root, with `cargo verus` on `PATH`, run
`cargo run -q --manifest-path dev_tools/explicit_drop_checker/Cargo.toml` to check every crate with
`[package.metadata.verus]` `verify = true`, or add `-- --vir FILE --mir FILE` to check an existing
build. Fix a report by adding the `explicit_drop()` call and proving its precondition; never
restructure exec code to hide it.
