# LiteBox's stacked runners in Hyper-V VTL1 kernel space (LVBS)

> [!WARNING]
> This crate is work in progress, replacing `litebox_runner_lvbs_legacy`.

The VM kernel (`litebox_platform_vm_kernel`) as Hyper-V's VTL1 kernel, which
VTL0 enters with VTL calls, one CPU at a time, each returning to VTL0 with
its result. VTL1 has no interrupts and no timer: it runs only inside VTL calls.

So far, it boots, comes up on every CPU VTL0 brings up, hides its memory from
VTL0, and serves the VTL calls VTL0's Linux makes as it boots:

| VTL call | |
|---|---|
| `EnableAPsVtl`, `BootAPs` | VTL1 on the other CPUs |
| `SetPlatformRootKey` | The platform root key, for derived keys |
| `SignalEndOfBoot` | VTL0 is no longer trusted |
| `PatchText` | Applied, but unvalidated (HEKI's validation is not ported yet) |
| `AllocateRingbufferMemory` and HEKI's others | Succeed, without effect |
| `OpteeMessage`, `GenerateIdentitySigningKey` | Unsupported |

## Building

As `litebox_runner_lvbs_legacy`, with its nightly toolchain and the custom
target, e.g., `cargo lvbs-test` in this directory (see `.cargo/config.toml`):
the result is `target/x86_64_vtl1/release/litebox_runner_lvbs`, which VTL0
loads.
