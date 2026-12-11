# Livewire v1.5.1 release audit

Qualification record prepared 2026-12-11 for candidate `b2c498bdd9ed5128ee629f37032b6352d832641f` and executable source digest `d8606d23b24bdef2140b8c6db31b6b8c56b984aec8281cd3d60ad8aa12882f7d`.

Five completed [hosted qualification jobs](https://github.com/kvmukilan/livewire/actions/runs/48694080273) cover **47 platform/suite/command/case combinations**, **4,034 CLI processes** and **12,102 repetitions**. Each case spans at least thirty minutes, the soak required from 1.5.0 on, with zero recorded failures and verified owned-resource cleanup.

The [complete evidence index](https://github.com/kvmukilan/livewire/blob/v1.5.1/qualification/v1.5.1/README.md) contains exact times, case spans, counters and binary/report hashes.

## What this release changes

Version 1.5.1 carries accuracy, trust, usability and live-replay fixes on top of the source-only 1.5.0 release; the [changelog](https://github.com/kvmukilan/livewire/blob/v1.5.1/CHANGELOG.md) lists them, including three default-behaviour changes. The application matrices now include the `iec104` and `iec104-tls` cases. 1.5.0 was published without qualification, so 1.5.1 is the first release qualified under the thirty-minute rule.

The release is tagged on a release branch cut from the qualified candidate plus this evidence commit, so the qualified source is exactly what ships. Changes merged to `main` after the candidate's base, starting with the support-bundle redaction fix in pull request 42, are not part of 1.5.1.

## Replay and verification boundary

`live` creates fresh stateful application sessions. `reproduce` sends the captured frames statelessly, and `replay` remains its compatibility alias. Each Windows/Linux application matrix contains 18 application comparison cases and one separately checked TLS handshake case. The handshake case sends zero application bytes and must remain application-incomplete, unverified and unmatched. Stateless and explicit wire cases establish frame transmission, not an application response match or reproduction of a device fault.

The matrices repeatedly start CLI processes, each with three repetitions; they do not claim one connection remained open for thirty minutes. Continuity checks limit an execution to 120 seconds, suite idle gaps to 60 seconds, and case idle gaps to 300 seconds. Failed, interrupted, suspended or superseded-source runs are excluded.

HTTP/2/3, TLS client-certificate authentication, arbitrary key-exporting applications, and full Modbus Security are outside this qualification; a server that demands a client certificate is reported as such, not satisfied. Physical NIC/DUT behavior, Windows Npcap fault injection, native Linux arm64 runtime and uncoached human pilots are not claimed. Independent device evidence is still needed to establish a field fault.

## Native and CI checks

A [hosted native-checks run](https://github.com/kvmukilan/livewire/actions/runs/48694292254) passed build, vet, tests, dashboard, Python tests, lint/security, race, shuffle, fuzz, coverage, corpus, protocol-fault, recovery/cleanup and the loader benchmark cases on GitHub-hosted Windows and Linux runners with Go 1.26.12; Windows also passed the published-version comparison. Unlike 1.3.0, whose Linux checks ran under WSL2 on operator hardware, both bundles were recorded on hosted runners. Bound public-safe records are in [Windows checks](https://github.com/kvmukilan/livewire/blob/v1.5.1/qualification/v1.5.1/windows-checks/checks.json) and [Linux checks](https://github.com/kvmukilan/livewire/blob/v1.5.1/qualification/v1.5.1/linux-checks/checks.json).

## Superseded candidates

Two earlier 1.5.1 candidates were withdrawn before publication, and their evidence is not used:

- A first native-checks run failed on Windows: a TLS 1.3 server rejecting a missing client certificate reset the connection before its alert arrived, so the client-certificate explanation was not shown. Pull request 39 fixed it.
- The next candidate passed every matrix and native check with Go 1.26.11, but the evidence commit then failed the vulnerability gate: GO-2026-7052 (excessive CPU in `net/http` when forwarding many trailers), published 2026-12-08, is reachable in the Go 1.26.11 standard library. The release toolchain was moved to Go 1.26.12, which fixes it, and the candidate, binaries, matrices and native checks above were all rebuilt and rerun on that source.

## Publication gates

Before publication, the final manifest must pass the official Go validator against the final assets. A fresh clean checkout must rebuild all assets byte-for-byte while preserving the three frozen binary hashes. The final evidence/docs commit must pass its own CI before tagging. The tag-triggered [Release workflow](https://github.com/kvmukilan/livewire/actions/workflows/release.yml) must independently rebuild with `release.ps1`, verify the committed checksums and SBOM, and publish the assets and provenance attestations.

These are required publication gates, not a claim in this prepublication record that later steps have already completed. See the [v1.5.1 release](https://github.com/kvmukilan/livewire/releases/tag/v1.5.1) and its workflow for publication status. Existing release tags, assets and evidence remain unchanged; the previous stable manifest is archived as [v1.3.0.json](https://github.com/kvmukilan/livewire/blob/v1.5.1/qualification/v1.3.0.json).
