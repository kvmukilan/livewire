# Livewire v1.5.1 software-lab evidence

Five completed [hosted qualification jobs](https://github.com/kvmukilan/livewire/actions/runs/48694080273) cover **47 platform/suite/command/case combinations**, **4,034 CLI processes** and **12,102 repetitions**. Each case spans at least thirty minutes, with zero recorded failures and verified owned-resource cleanup.

| Platform | Suite / command | Cases | CLI processes | Repetitions | Minimum case span (s) | Report |
|---|---|---:|---:|---:|---:|---|
| windows-amd64 | application / `live` | 19 | 1,045 | 3,135 | 1813.422328800 | [windows-live/report.json](windows-live/report.json) |
| linux-amd64 | application / `live` | 19 | 1,064 | 3,192 | 1818.273668290 | [linux-live/report.json](linux-live/report.json) |
| linux-amd64 | packet / `live` | 7 | 1,358 | 4,074 | 1803.032866000 | [linux-packet/live.run.json](linux-packet/live.run.json) |
| linux-amd64 | stateless / `reproduce` | 1 | 283 | 849 | 1800.100314000 | [linux-stateless-reproduce/reproduce.run.json](linux-stateless-reproduce/reproduce.run.json) |
| linux-amd64 | stateless / `replay` | 1 | 284 | 852 | 1804.332035000 | [linux-stateless-replay/replay.run.json](linux-stateless-replay/replay.run.json) |

## Replay scope

`live` creates fresh stateful application sessions. `reproduce` sends the captured frames statelessly, and `replay` remains its compatibility alias. Each Windows/Linux application matrix contains 18 application comparison cases, including `iec104` and `iec104-tls`, and one separately checked TLS handshake case. The handshake case sends zero application bytes and must remain application-incomplete, unverified and unmatched. Stateless and explicit wire cases establish frame transmission, not an application response match or reproduction of a device fault.

From 1.5.0 on, each case must span thirty minutes instead of two hours. The matrices repeatedly start CLI processes, each with three repetitions; they do not claim one connection remained open for thirty minutes. Continuity checks limit an execution to 120 seconds, suite idle gaps to 60 seconds, and case idle gaps to 300 seconds. Failed, interrupted, suspended or superseded-source runs are excluded.

## Evidence identities

The [stable manifest](../stable.json) binds all five reports and both native check manifests. Each run includes `provenance.json`, `validation.json` and `SHA256SUMS`. Private fixtures and secrets are omitted. Evidence files are stored byte-for-byte; the repository disables line-ending conversion under `qualification/v*/`.

- Frozen candidate: `b2c498bdd9ed5128ee629f37032b6352d832641f`.
- Executable source digest: `d8606d23b24bdef2140b8c6db31b6b8c56b984aec8281cd3d60ad8aa12882f7d`.
- Release toolchain: Go 1.26.12.

- linux-amd64: `3254ec2d601dc88564ea14b4e822d38655e8577efd1ed41cc966be742f85aaf8`
- linux-arm64: `34222851c3b2ff7965676a53c03896d1fb6cd25ea3ba2b7cbc15c773edb8fa57`
- windows-amd64: `3f05209d3a9948aebe204d75b5ae14466e58894451886ba46175aad6062057f5`

- `windows-live/report.json`: `4795e73c144d5424301d983a1937e6dc57003d95a0d0d6e6ec5d7c1bf4c2adcc`; UTC 2026-12-11T01:57:32.9266962Z to 2026-12-11T02:28:14.999794Z.
- `linux-live/report.json`: `e38ecf0c42d4a10f4a30b1b628aae63d570cfa78202940bba1784f24faf99acc`; UTC 2026-12-11T01:56:28.402660546Z to 2026-12-11T02:27:15.037180244Z.
- `linux-packet/live.run.json`: `f5e53a3293969a2f3010fa62e666ad9aecfbd77bee28355f48d4f11f9260a5ea`; UTC 2026-12-11T01:56:21.796869Z to 2026-12-11T02:26:29.525369Z.
- `linux-stateless-reproduce/reproduce.run.json`: `8006cf4f1600af248af833a9a408a260fce8a3c03255361334c240ef736c937c`; UTC 2026-12-11T01:56:25.519674Z to 2026-12-11T02:26:25.995851Z.
- `linux-stateless-replay/replay.run.json`: `c004864dec4311e1bd616775650d08ae706849fba03cd598ebcdc86590efc00d`; UTC 2026-12-11T01:56:22.828304Z to 2026-12-11T02:26:27.462574Z.

## Native and CI checks

A [hosted native-checks run](https://github.com/kvmukilan/livewire/actions/runs/48694292254) on GitHub-hosted Windows and Linux runners passed build, vet, tests, dashboard, Python tests, lint/security, race, shuffle, fuzz, coverage, corpus, protocol-fault, recovery/cleanup and the loader benchmark cases for the frozen candidate with Go 1.26.12; Windows also passed the published-version comparison. Generated benchmark executables over 1 MiB are listed with their hashes in each bundle's `omitted.json` rather than committed. Bound records are in [Windows checks](windows-checks/checks.json) and [Linux checks](linux-checks/checks.json).

## Publication and history

Before publication, the final manifest must pass the Go validator against the final assets, a clean checkout must rebuild all assets byte-for-byte while preserving the three frozen binary hashes, and the tag-triggered Release workflow must independently rebuild, verify the committed checksums and SBOM, and publish the assets with provenance attestations. The previous stable manifest is archived as [v1.3.0.json](../v1.3.0.json).
