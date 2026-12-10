# LiteBox's stacked runners in Hyper-V VTL1 kernel space (LVBS)

> [!WARNING]
> This crate is work in progress, replacing `litebox_runner_lvbs_legacy`.

The VM kernel (`litebox_platform_vm_kernel`) as Hyper-V's VTL1 kernel, which
VTL0 boots (`litebox_bootloader`'s `vtl1` front end) and enters with VTL
calls, on any of its CPUs, each returning to VTL0 with its result. VTL1 has no
interrupts and no timer: it runs only inside VTL calls. Hyper-V's hypercalls
are `litebox_hal::hyperv`'s.

So far, it boots, comes up on every CPU VTL0 brings up, hides its memory from
VTL0, and serves the VTL calls VTL0's Linux makes as it boots:

| VTL call | |
|---|---|
| `EnableAPsVtl`, `BootAPs` | VTL1 on the other CPUs |
| `SetPlatformRootKey` | The platform root key, for derived keys |
| `GenerateIdentitySigningKey` | The identity signing key's public key (ECDSA P-384), new every boot |
| `SignalEndOfBoot` | VTL0 is no longer trusted |
| `AllocateRingbufferMemory` | VTL1's log also goes to VTL0's ring buffer |
| `PatchText` | Applied, but unvalidated (HEKI's validation is not ported yet) |
| HEKI's others | Succeed, without effect |
| `OpteeMessage` | Unsupported |

## Building

As `litebox_runner_lvbs_legacy`, with its nightly toolchain and the custom
target, e.g., `cargo lvbs-test` in this directory (see `.cargo/config.toml`):
the result is `target/x86_64_vtl1/release/litebox_runner_lvbs`, which VTL0
loads.
