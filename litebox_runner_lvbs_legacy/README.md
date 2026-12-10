# The legacy LiteBox runner for Hyper-V VTL1 kernel space

> [!WARNING]
> This is the pre-broker LVBS runner, kept until `litebox_runner_lvbs`, which
> runs LiteBox's stacked runners in VTL1, replaces it. Broker-backed services
> are unavailable here. This includes standard I/O and cryptographic
> randomness, so workloads that require either service cannot run on it.
