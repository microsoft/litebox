# LiteBox's stacked runners in Hyper-V VTL1 kernel space (LVBS)

> [!WARNING]
> This crate is work in progress, replacing `litebox_runner_lvbs_legacy`.

The VM kernel (`litebox_platform_vm_kernel`) as Hyper-V's VTL1 kernel, which
VTL0 boots (`litebox_bootloader`'s `vtl1` front end) and enters with VTL
calls, on any of its CPUs, each returning to VTL0 with its result. VTL1 has no
interrupts and no timer: it runs only inside VTL calls. Hyper-V's hypercalls
are `litebox_hal::hyperv`'s.

So far, it boots, comes up on every CPU VTL0 brings up, hides its memory from
VTL0, serves the VTL calls VTL0's Linux makes as it boots, and OP-TEE:

| VTL call | |
|---|---|
| `EnableAPsVtl`, `BootAPs` | VTL1 on the other CPUs |
| `SetPlatformRootKey` | The platform root key, for derived keys |
| `GenerateIdentitySigningKey` | The identity signing key's public key (ECDSA P-384), new every boot |
| `SignalEndOfBoot` | VTL0 is no longer trusted |
| `AllocateRingbufferMemory` | VTL1's log also goes to VTL0's ring buffer |
| `PatchText` | Applied, but unvalidated (HEKI's validation is not ported yet) |
| HEKI's others | Succeed, without effect |
| `OpteeMessage` | OP-TEE's SMCs (see below) |

## OP-TEE

VTL0's OP-TEE driver's SMCs are served by
`litebox_shim_vm_kernel::optee::smc`, with a ring-3 runner process
(`litebox_runner_optee_on_vm_userland`) per TA instance. VTL0 loads each new
instance's TA through its RPCs (`LOAD_TA`), as for the legacy runner, and the
instance's runner verifies it, as a dynamic TA, against the TA signing
certificate.

A TA runs only in the VTL call that needs it, on its CPU, until it replies:
cooperatively, as OP-TEE OS runs TAs, with no preemption and no timer, its
broker requests served in its kernel calls. Calls to different TA instances
run at once, on their CPUs; one that finds its instance busy returns
`OPTEE_SMC_RETURN_ETHREAD_LIMIT`, for VTL0's driver to retry it, as with the
legacy runner. TA output goes to VTL1's log.

The VM-kernel runner (`litebox_runner_vm_kernel`) runs the same OP-TEE under
QEMU, for tests, with a stand-in for VTL0's driver.

## Building

As `litebox_runner_lvbs_legacy`, with its nightly toolchain and the custom
target, e.g., `cargo lvbs-test` in this directory (see `.cargo/config.toml`):
the result is `target/x86_64_vtl1/release/litebox_runner_lvbs`, which VTL0
loads. From the environment, as for the legacy runner (see `build.rs`):

- `LITEBOX_LDELF`: OP-TEE's ldelf, embedded; without it, no TA loads.
- `LITEBOX_TA_VERIFY_CERT`: the TA signing certificate (DER); without it,
  only unsigned TAs load, with `allow-unsigned-dynamic-ta` (`lvbs-test*`).

The ring-3 OP-TEE runner is built and embedded too, unless
`LITEBOX_OPTEE_RUNNER` names one, built with its `dynamic-tas` feature.
