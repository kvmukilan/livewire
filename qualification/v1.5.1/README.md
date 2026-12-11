# Livewire v1.5.1 software-lab evidence

Five completed [hosted qualification jobs](https://github.com/kvmukilan/livewire/actions/runs/48810972965) cover **47 platform/suite/command/case combinations**, **4,027 CLI processes** and **12,081 repetitions**. Each case spans at least thirty minutes, with zero recorded failures and verified owned-resource cleanup.

| Platform | Suite / command | Cases | CLI processes | Repetitions | Minimum case span (s) | Report |
|---|---|---:|---:|---:|---:|---|
| windows-amd64 | application / `live` | 19 | 1,045 | 3,135 | 1832.913336100 | [windows-live/report.json](windows-live/report.json) |
| linux-amd64 | application / `live` | 19 | 1,064 | 3,192 | 1824.081102084 | [linux-live/report.json](linux-live/report.json) |
| linux-amd64 | packet / `live` | 7 | 1,351 | 4,053 | 1800.195459000 | [linux-packet/live.run.json](linux-packet/live.run.json) |
| linux-amd64 | stateless / `reproduce` | 1 | 284 | 852 | 1805.247247000 | [linux-stateless-reproduce/reproduce.run.json](linux-stateless-reproduce/reproduce.run.json) |
| linux-amd64 | stateless / `replay` | 1 | 283 | 849 | 1800.442198000 | [linux-stateless-replay/replay.run.json](linux-stateless-replay/replay.run.json) |

## Replay scope

`live` creates fresh stateful application sessions. `reproduce` sends the captured frames statelessly, and `replay` remains its compatibility alias. Each Windows/Linux application matrix contains 18 application comparison cases, including `iec104` and `iec104-tls`, and one separately checked TLS handshake case. The handshake case sends zero application bytes and must remain application-incomplete, unverified and unmatched. Stateless and explicit wire cases establish frame transmission, not an application response match or reproduction of a device fault.

From 1.5.0 on, each case must span thirty minutes instead of two hours. The matrices repeatedly start CLI processes, each with three repetitions; they do not claim one connection remained open for thirty minutes. Continuity checks limit an execution to 120 seconds, suite idle gaps to 60 seconds, and case idle gaps to 300 seconds. Failed, interrupted, suspended or superseded-source runs are excluded.

## Evidence identities

The [stable manifest](../stable.json) binds all five reports and both native check manifests. Each run includes `provenance.json`, `validation.json` and `SHA256SUMS`. Private fixtures and secrets are omitted. Evidence files are stored byte-for-byte; the repository disables line-ending conversion under `qualification/v*/`.

- Frozen candidate: `8860a27211a1325a821fb1f1ca60093754d82718`.
- Executable source digest: `2263267d4ec5b73a34e8d9ade893108ff500ccd4430a6c2433bde38e79ff2d63`.
- Release toolchain: Go 1.26.12.

- linux-amd64: `f6dab3360897c743643e467b805cf6dcd7f56413cf7e4a2a15f947dd67ed6dd2`
- linux-arm64: `06256d70a1fe4a19af2b14ad189f1f6a81e4b5407446e66761c74a28e423b8c9`
- windows-amd64: `ecb64a26735849401ffee1186bca2e3552053f69a8449f709ca6948ef33d325e`

- `windows-live/report.json`: `bd73457b632474a18977e9766a01c303d1afc99588e9d49e5b87e70d0fa673a0`; UTC 2026-12-11T15:15:43.284359Z to 2026-12-11T15:46:45.1843099Z.
- `linux-live/report.json`: `b2e5885981c1fef47ad873f94f858f4f4085cd8b9c3d0580435eac4ab21a1663`; UTC 2026-12-11T15:14:10.617053786Z to 2026-12-11T15:45:02.888936116Z.
- `linux-packet/live.run.json`: `4b0ee1180fe4762f5f76d828992491292b797a5b080933a194534d9771ab72b1`; UTC 2026-12-11T15:14:05.912262Z to 2026-12-11T15:44:11.465165Z.
- `linux-stateless-reproduce/reproduce.run.json`: `eb1a06eb4b07de5fd00752063172c88401a2efba21d7b14c7cb4286ca12a579d`; UTC 2026-12-11T15:13:52.295784Z to 2026-12-11T15:43:57.774979Z.
- `linux-stateless-replay/replay.run.json`: `3d2f419d79eb9fcfbc807fba8e6c5769934e7003d07cea17945cad36d8d0dd95`; UTC 2026-12-11T15:14:16.491837Z to 2026-12-11T15:44:17.246920Z.

## Native and CI checks

A [hosted native-checks run](https://github.com/kvmukilan/livewire/actions/runs/48810979756) on GitHub-hosted Windows and Linux runners passed build, vet, tests, dashboard, Python tests, lint/security, race, shuffle, fuzz, coverage, corpus, protocol-fault, recovery/cleanup and the loader benchmark cases for the frozen candidate with Go 1.26.12; Windows also passed the published-version comparison. Generated benchmark executables over 1 MiB are listed with their hashes in each bundle's `omitted.json` rather than committed. Bound records are in [Windows checks](windows-checks/checks.json) and [Linux checks](linux-checks/checks.json).

## Publication and history

Before publication, the final manifest must pass the Go validator against the final assets, a clean checkout must rebuild all assets byte-for-byte while preserving the three frozen binary hashes, and the tag-triggered Release workflow must independently rebuild, verify the committed checksums and SBOM, and publish the assets with provenance attestations. The previous stable manifest is archived as [v1.3.0.json](../v1.3.0.json).
