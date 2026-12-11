# Changelog

All notable changes to Livewire are documented here.

## [1.5.1] - 2026-12-11

Accuracy, trust, usability and live-replay fixes on top of 1.5.0. Qualified
in the software-lab profile; see the [release audit](docs/RELEASE_AUDIT.md).

### Behaviour changes to know about

- Send the live target's address in `Host`, `Origin` and `Referer` when the
  capture addressed the device by IP literal. Named hosts and other addresses
  are untouched, `-set http.host=` still overrides, and HTTP inside TLS is not
  retargeted yet.
- Allow a device as long to answer as it took in the recording when no
  `-response-timeout` is given (capped at 10 minutes). An explicit
  `-response-timeout` remains a hard bound.
- Ignore the per-exchange EDNS server cookie when comparing DNS answers in
  lenient mode; strict comparison stays byte-exact.
- `livewire --version`, `-version` and `-V` print the version and exit 0;
  they previously exited 2 as an unknown command.
- A stalled live replay now aborts with `no progress in N steps` instead of
  `exceeded N steps`, and only when nothing advances.
- `rewrite` exits 1 on out-of-range edit values it used to accept silently,
  including VLAN ID 4095, and on VLAN edits to non-Ethernet captures.
- Traffic on ports 502 and 20000 is treated as Modbus or DNP3 only when it
  parses cleanly; other traffic there is compared byte for byte, which can
  abort a strict-mode replay.

### Accuracy

- `compare` pairs every identical session first, so one changed session no
  longer makes an unchanged session on the same port read as different.
- Read the payload of frames captured with segmentation offload (IP length 0)
  instead of treating them as empty, and compute correct checksums for
  segments larger than 128 KiB.
- Reassemble fragmented IPv6 datagrams whose fragmentable part starts with an
  extension header.
- IP fragments are no longer counted as bad transport checksums, and neither
  `-fixcsum` nor `rewrite` corrupts the checksum of a fragmented datagram.
- `rewrite` sequence shifting now moves SACK blocks and leaves the ack field
  of segments without ACK untouched.
- Drop and count fragment sets that exceed the 65535-byte datagram limit
  instead of emitting a truncated datagram with a fresh valid checksum.
- Open captures whose interface or file header declares snaplen 0, and reject
  a pcapng Simple Packet Block that precedes any interface description
  instead of loading it as an empty packet.
- pcapng files written by Livewire declare a 262144-byte snaplen so large
  offloaded frames load again.
- Correct the IEC 60870-5-104 object layouts for protection-equipment events
  (types 18, 19, 39, 40) and `P_AC_NA_1` (113), which previously fell back to
  opaque comparison.

### Trust

- Support bundles redact the whole value of `Authorization`,
  `Proxy-Authorization`, `Cookie` and `Set-Cookie` headers quoted in a report,
  not only the first word, and redact fields and variables whose names contain
  `cookie`, `api-key` or `passphrase`.
- Support bundle creation refuses reports containing any PEM private key or
  any NSS key-log line, including TLS 1.3 handshake, early and exporter
  secrets.
- A replay-state event that is refused is no longer written to the journal, so
  the run can still be resumed.
- Dashboard artifact downloads are served with a fixed content type instead of
  one guessed from the file's bytes.
- The dashboard sends `Cache-Control: no-store`, answers requests during
  shutdown with an error instead of crashing the handler, and refuses upload
  names containing invisible or text-reordering characters.
- On Windows, SSH keys and TLS key logs uploaded through the dashboard get an
  owner-only ACL.

### TLS live replay

- Decrypt captured TLS 1.2 sessions that use ChaCha20-Poly1305 or AES-CBC
  suites (including encrypt-then-MAC) and DHE/PSK AES-GCM suites, which were
  previously refused as unsupported.
- Follow TLS 1.3 key updates when decrypting long-lived captured sessions.
- Decrypt TLS 1.3 early data (0-RTT) and keep its secret when embedding
  secrets in a recording.
- Accept TLS key logs saved with a byte-order mark or as UTF-16, as written by
  Windows PowerShell redirection.
- Accept captured server names containing underscores.
- Say when a live TLS replay fails because the server requires a client
  certificate.
  This also covers a server that drops the connection instead of
  delivering its alert, as commonly seen on Windows.
- Explain why a captured TLS session cannot be decrypted: old protocol
  version, renegotiation, unsupported suite by name, or a resumed session the
  recorder logged no secret for.

### Live replay of other protocols

- HTTP: replay requests with an invalid percent-escape or a repeated `Host`
  field instead of stopping before the request is sent; compare responses
  that use `Transfer-Encoding: identity`; compare bodies in an unsupported
  content coding (br, zstd) by their encoded bytes instead of reporting
  identical responses as different; accept folded header lines.
- MQTT: report a refused connection as matching when the recording was
  refused the same way; replay packets a client sent before receiving
  CONNACK; accept a broker PUBLISH that arrives before the acknowledgement the
  recording shows ahead of it.
- FTP: replay sessions that use MLSD, MLST, SITE, ABOR, ALLO and the
  X-commands, with MLSD listings transferred and compared; keep each transfer
  paired with its own recorded data after an earlier transfer is refused;
  accept PASV replies without parentheses.

### Ease of use

- Failed commands add a hint: where a missing file was looked for and the
  likely intended file, what a non-capture, empty or truncated file is, and
  the closest option for a mistyped flag.
- A missing `-i` points to `livewire ifaces`; a malformed `-t` address is
  explained with an example; an unknown `-session` names the sessions the
  capture does contain.
- `doctor` next-step text no longer recommends `-mode`, and `livewire web`
  prints how to stop the dashboard.
- Dashboard: clearer connection-loss and validation errors with automatic
  status retry, Esc no longer cancels when nothing is running, and the file
  pickers have distinct accessible names.
- README quick start explains connection names and adds a no-device example;
  setup troubleshooting covers the new hints. The examples README no longer
  mentions a `fuzz` command that does not exist.

### Robustness

- Live replay now stops only when nothing advances for 10,000 steps, so long
  transfers (including coalesced TSO/GRO captures replayed to a device that
  sends MSS-sized segments) are no longer cut off, while a device that keeps
  streaming beyond about twice the captured data is still stopped.
- When the packet engine gives up on a silent device, the reason states how
  long it waited (about 12.6 s by default) and either points slow devices to
  application mode with `-response-timeout` or, if the device never answered
  the connection request, says to check that it is reachable.
- Reassemble IP datagrams whose first fragment ends inside the transport
  header, including Ethernet-padded ones, instead of dropping the set.
- IP fragment reassembly no longer slows down quadratically on repeated or
  growing fragments, caps a set at 8192 fragments, and recovers a datagram that
  reuses the IP ID of an unfinished set conflicting at the same offset.
- `convert -reassemble` works again: it failed on every capture, and now keeps
  the capture timestamps of reassembled frames.
- Keep the transport checksums of frames truncated by the capture snaplen, and
  no longer panic on frames truncated inside a VLAN tag.
- `rewrite` rejects out-of-range edit values, and VLAN edits on captures that
  are not Ethernet, instead of writing a corrupt capture.
- FTP control replies are limited to 64 KiB per line and 1 MiB per reply, so a
  device that never sends a line break cannot exhaust memory.
- FTP captures whose `AUTH TLS` was refused in clear text replay again; each
  `AUTH TLS` is judged by its own reply.
- Timing replay tolerates a server that closes before the client's FIN.
- The Modbus/DNP3 port hint is trusted only when the payload parses cleanly.
- A run that fails before replay starts removes the new `-state-dir` it
  created (only its own empty state files), so it can be retried.
- Captures, reports, support bundles and the dashboard certificate are saved
  on FAT/exFAT volumes, where a capture was previously lost, through a
  no-replace rename fallback that also handles long Windows paths.
- Support bundles no longer redact the `tlsSecretsSource` value
  (`none`, `embedded`, `external`).
- The dashboard's FTP replay accepts `.keys` key logs like the other forms.
- `qualify record` and `qualify soak` remove their empty output when the
  recorded command never starts.

### Qualification

- Add the `iec104` and `iec104-tls` lab cases to the application qualification
  matrix for versions from 1.5.0 on. 1.5.0 itself was published source-only
  without qualification, so 1.5.1 is the first release these rules apply to.
- Require each software-lab qualification case to span thirty minutes instead
  of two hours, for versions from 1.5.0 on. Evidence for earlier releases is
  validated under its original two-hour rule.

### Dependencies

- Build every release, CI and qualification job with Go 1.26.12, which fixes
  GO-2026-7052 (excessive CPU in `net/http` when forwarding many trailers) in
  the Go 1.26.11 standard library.
- Bump `golang.org/x/crypto` to 0.59.0, `golang.org/x/sys` to 0.50.0 and
  `golang.org/x/term` to 0.48.0; bump `actions/setup-go` to 7.1.0 and
  `actions/setup-node` to 7.2.0.

## [1.5.0] - 2026-11-27

A guided HTTPS dashboard and a round of live-replay correctness fixes. This
version is not yet qualified in the software-lab profile; the 1.3.0
[release audit](docs/RELEASE_AUDIT.md) does not cover it.

### Live replay

- Stop before sending when a TLS key log or embedded secrets cover only some of
  the selected TLS sessions. Previously the covered sessions were replayed, the
  rest skipped, and the run reported "same as the recording" with exit 0. Use
  `-session` to replay a subset deliberately. Sessions whose capture is not a
  complete TLS exchange are still skipped.
- Report a multi-session TLS run as verified only when every replayed session
  was verified, instead of "different" with no differences.
- Offer the captured SNI and ALPN when replaying decrypted TLS application
  data, as the handshake-only path already did. Connecting by IP without
  `-server-name` previously sent neither.
- Merge cookies set by the live HTTP server into the captured `Cookie` header
  by name. Previously the first live `Set-Cookie` replaced every captured
  cookie, and requests with no live cookie gained an empty `Cookie` header.
- Acknowledge IEC 60870-5-104 responses as they arrive. A captured burst longer
  than the station's send window, or one spontaneous frame inside it, stalled
  the station and timed the replay out.
- Measure recorded TLS pacing (`-under-load`) from each session's first message
  and add the recorded span to the connection budget, so long captures and
  sessions that begin late no longer idle and time out.
- Ignore TCP keep-alive probes during reassembly instead of rejecting the
  session with "conflicting overlap".
- Reject HTTP requests that use `Expect: 100-continue` with a clear message
  before sending; over TLS they previously timed out waiting for the server.
- Repair DNS compression pointers when `-set dns.name=` changes the question
  length, and refuse a rename outside the parent domain that captured records
  are compressed against.
- Exit nonzero when an exchange does not complete, on every route. The generic
  route previously exited 0. A difference from the recording still exits 0
  unless `-strict-exit` is given.
- Print the differing values under each result instead of only `matched=false`.
- Add `iec104` and `iec104-tls` cases to the replay lab.

- Build every release, CI and qualification job with Go 1.26.11, which fixes
  GO-2026-6859 (net/http server crash) in the Go 1.26.10 standard library.

### Dashboard

- Rework the dashboard into a guided flow: capture, target, run, result. A
  capture is inspected as soon as it is chosen, and the result states whether
  the device answered the same as the recording, differently, or did not
  complete, with the differing values listed. Expert controls are unchanged
  under **Advanced options**.
- Add captures, TLS key logs, CA certificates and SSH key files from the browser
  by drag-and-drop or file picker; they are copied into the working folder
  without overwriting existing files.
- Serve the dashboard over HTTPS only, with a persisted local self-signed
  certificate or `-tls-cert`/`-tls-key`. `http://` URLs for the dashboard no
  longer work.
- `livewire web` opens the default browser (`-no-open` disables this) and falls
  back to a free port when the default one is taken. Double-clicking
  `livewire.exe` on Windows starts the dashboard instead of printing help.
- List captures with upper-case `.PCAP`/`.PCAPNG` extensions in the dashboard.

## [1.3.0] - 2026-10-21

Add IEC 60870-5-104 application replay and replay every TLS session of a
capture in one run. Qualified in the software-lab profile; see the
[release audit](docs/RELEASE_AUDIT.md).

- Add an `iec104` adapter for IEC 60870-5-104 controlling-station sessions on
  TCP port 2404 and inside TLS (IEC 62351-3, port 19998), with content
  detection on other ports. Captured secure 104 exchanges with matching secrets
  previously fell back to opaque plaintext replay and stopped with
  `reading server message N: unexpected EOF` or `context deadline exceeded`.
- Send every I and S frame with the live connection's send and receive
  sequence numbers instead of the captured ones, which a controlled station
  rejects by closing the connection.
- Service station-scheduled traffic live instead of expecting it byte-for-byte:
  periodic, background-scan and spontaneous data, station acknowledgements,
  TESTFR link tests, and data a station still sends for an earlier
  connection's command. Received data is acknowledged at the standard window of
  eight frames, except after STOPDT.
- Compare only the responses to captured client frames: U-frame function,
  type identification, cause of transmission, common address, object count and
  addresses are structural; lenient mode tolerates time tags and the originator
  address, strict mode compares every ASDU byte. Sequence numbers are never
  compared. The adapter reports as `iec104` version 1; existing adapter
  versions are unchanged.
- `live` no longer stops at "capture contains more than one TLS session".
  Selected TLS sessions to one server run in capture order on one fresh
  connection each, sharing the embedded or `-keylog` secrets; each session's
  secrets are matched by its own client random. The report lists every
  session under `outcome.sessions`, and the console prints one line per
  session before the overall result.
- Sessions whose capture holds a client offer but no server handshake run as
  a fresh TLS handshake only; sessions that cannot be prepared at all, for
  example a lone server alert, are reported as skipped with the reason
  instead of blocking the job. A job with no replayable session still fails
  before any network use. TLS sessions to different servers remain blocked.
- Add `-session port:<port>`, which selects every session on that port that
  carries application data, so a mixed capture can be replayed for one
  service without listing session IDs.
- Build every release, CI and qualification job with Go 1.26.10, which fixes
  the standard-library certificate verification vulnerability GO-2026-6809
  reported by `govulncheck` against Go 1.26.9.
- Published as release candidates 1.3.0-rc.1 and 1.3.0-rc.2 before
  qualification; the stable build carries the same Livewire source on the
  updated toolchain.

## [1.2.1] - 2026-10-15

Maintenance release. Replay, capture and the command contract are unchanged
from 1.2.0; no Livewire Go source changed apart from the version string.

- Build every release, CI and qualification job with Go 1.26.9, which fixes the
  standard-library vulnerability GO-2026-6617 reported by `govulncheck`.
- Update `golang.org/x/crypto` to 0.58.0, `golang.org/x/sys` to 0.49.0 and
  `golang.org/x/term` to 0.47.0, and the pinned `actions/upload-artifact`
  (7.0.2) and `actions/setup-node` (7.1.0) actions.
- Add `CITATION.cff` so the repository can be cited.
- Show a replay demo in the README and ship a small Modbus/TCP example capture
  with a matching lab server under `examples/`.
- Add winget and Scoop manifests under `packaging/`.
- Check website deployment paths and publish GitHub Pages only from `main`.
- Requalify the rebuilt binaries in the software-lab profile.

## [1.2.0] - 2026-10-01

Record a supported application's TLS exchange and replay it from **one PCAPNG**:

```sh
livewire capture -i <interface> -o issue.pcapng -tls -- <application> [args...]
livewire live issue.pcapng -t device.example:1502
```

- Launch the explicitly supplied application with a private `SSLKEYLOGFILE`,
  validate exported keys, and embed only entries matching captured TLS sessions.
  No manual key-log management or HTTP request file is needed for supported
  TLS application replay, including Modbus, DNS/TCP, MQTT and DNP3.
- Protect secret files with owner-only Unix permissions or Windows DACLs; own
  child process groups/jobs, clean up temporary key logs, bound collection, and
  preserve interrupted/failed recordings under explicit partial paths.
- Scope Linux promiscuous capture to its socket so closing a recording restores
  interface state without removing another capture's membership.
- Keep `live` stateful, `reproduce` stateless, and ordinary packet-only capture
  compatible. Existing encrypted-only PCAPs still require their original secrets
  for application replay; unsupported clients cannot export keys automatically.
- Add real Linux CLI/AF_PACKET recording and replay tests with an independent
  Python TLS client across TLS 1.2/1.3 and six application variants, plus Windows
  lifecycle, key isolation, failure, and record-to-replay regressions.
- Verify the frozen Windows executable through actual Npcap loopback recording
  and fresh application replay for the same twelve TLS/protocol combinations.
- Collect active FTPS data-channel secrets when the TLS client accepts TCP.
  Verify active/passive uploads and downloads through native Windows and Linux
  recording under TLS 1.2/1.3, bringing the short recording checks to 40 cases.

## [1.1.0] - 2026-10-01

Correct the primary command contract: **`live` is stateful application replay;
`reproduce` is stateless captured-packet replay.** `replay` remains a
compatibility alias for `reproduce`. Neither primary command requires a mode.

**Migration from 1.0.x:** use `live` for former application commands such as
`reproduce capture.pcap -t device`. Application-only options on `reproduce`
are rejected before capture loading or network access, with migration guidance.
Existing versioned releases and evidence remain unchanged.

- Route `reproduce` through the checked stateless sender, preserving recorded
  bytes, both directions, capture order and selected pacing. Require an explicit
  interface to send; keep dry runs free of network activity.
- Accept positional capture paths and historical `-in` for stateless commands.
  Reports name the invoked command and always retain `verified: false`.
- Keep fresh TCP/TLS, live protocol state, response comparison and durable
  application recovery under `live`. Preserve historical `live -in` dry runs
  for non-TLS captures; recognized TLS takes the fresh-session route with
  either capture spelling.
- Align command help, operator guides and dashboard labels with the two purposes.
- Establish a fresh, verified TLS connection directly from a complete captured
  ClientHello, without an HTTP request file or external key log. Preserve public
  SNI/ALPN and supported version selection, generate fresh connection keys, and
  report application replay incomplete when captured plaintext is unavailable.
- Read matching TLS secrets embedded in PCAPNG for captured application replay
  without a separate key-log file. Bound and validate secret blocks, retain
  immutable input snapshots, exclude secrets from reports, and reject malformed
  or conflicting embedded keys before sending.
- Cancel guarded replay safely when command output closes, remove temporary RST
  rules before final output, and prevent dashboard rule creation during shutdown.
  Retain failed cleanup ownership so retries cannot falsely report success;
  serialize concurrent guard releases on Windows and Linux.
- Require fresh stateful `live` and stateless `reproduce`/`replay` qualification,
  including independent mixed-protocol frame captures. Earlier application
  `reproduce` results cannot qualify the corrected command.
- Reject qualification runs containing suspend or idle gaps. Add five GitHub
  hosted two-hour jobs pinned to the candidate commit, source and executable
  hashes, with independent transcript validation and bounded evidence export.
- Add the static product/documentation website, with local fonts, accessible
  navigation, version-pinned downloads and explicit TLS/qualification boundaries.

The [qualification record](https://github.com/kvmukilan/livewire/blob/v1.1.0/qualification/v1.1.0/README.md)
gives the software-lab scope, measured results and publication gates. Stateless
TLS bytes can be sent without decryption keys, but they cannot establish a new
TLS application session. Fresh TLS application replay requires matching capture
key material, embedded in PCAPNG or explicitly supplied. Connection-only TLS
observations never count as captured application matches. Client-certificate
authentication, full Modbus Security and physical-device qualification are not
claimed.

## [1.0.1] - 2026-09-30

Fresh application sessions are now the default for `live`, `reproduce` and
`check`; operators no longer need a mode-selection step. The separate `replay`
command remains stateless packet injection. Advanced mode/profile overrides and
historical `live -in` controls remain available. Scripts relying on v1.0.0's
automatic packet-TCP selection can pass `-mode auto` explicitly.

- Offer `http/1.1` ALPN during fresh HTTP/1 TLS handshakes, including peers that
  require ALPN. Keep certificate verification enabled and never negotiate h2/h3.
- Verify both primary commands without mode flags across captured TLS 1.2/1.3
  and fresh sessions using different keys, with invalid-key and identity tests.
- Route `live -in` with explicit secure inputs such as `-keylog` through fresh
  sessions too. Preserve legacy dry runs and reject conflicting controls before
  loading captures or credentials.
- Reject invalid/conflicting/overflowing stateless pacing and incompatible
  capture/interface link types before sending. Preserve frame bytes and record
  order; report successful sends accurately when a later send fails.
- Handle rejected stateless schedules in the local dashboard before opening
  packet access.
- Preserve original packet order across interleaved sessions in advanced wire
  replay, using one sender and withholding completion until sender cleanup.
- Mark dashboard outcomes incomplete when packet evidence cannot be published,
  retaining observed counts and private partial evidence without success claims.
- Qualify public application/datagram defaults and add a required separate
  two-hour stateless mixed-frame replay run with independent byte/order checks.
- Keep v1.0.0 artifacts and evidence immutable. The follow-up requires fresh
  source-bound qualification before publication; see [release disposition](https://github.com/kvmukilan/livewire/blob/v1.0.1/docs/V1_FOLLOWUP.md).

All seven required software-lab soaks completed: 79 case combinations, 17,015
CLI processes and 51,045 replay iterations, with every case exceeding two hours,
zero failures and verified cleanup. See the [evidence index](https://github.com/kvmukilan/livewire/blob/v1.0.1/qualification/v1.0.1/README.md)
for exact scope and hashes. Physical NIC/DUT, Windows physical Npcap faults,
native arm64 runtime, human-pilot and visual-browser qualification are not claimed.

## [1.0.0] - 2026-09-29

Version 1 qualifies the supported replay routes with controlled software peers
and virtual networks. Physical NIC/device and uncoached human-pilot qualification
are not claimed. The release gate requires evidence tied to the exact packaged
executables; see [the qualification scope](https://github.com/kvmukilan/livewire/blob/v1.0.0/docs/V1_QUALIFICATION.md).

- Track live TCP cumulative acknowledgments, outstanding bytes, negotiated MSS,
  scaled receive windows, bounded retries/probes and FIN completion. Service
  replies during captured timing gaps; separate connections reusing a four-tuple.
- Preserve application message pacing across adjacent requests, including TLS;
  maintain MQTT keepalive and live QoS/identifier state during idle/response waits.
- Keep pacing deadlines absolute so an expired pause cannot become a new
  response timeout; propagate maintenance and generated-control failures.
- Reassemble DNP3 transport/application fragments, confirm live fragments and
  unsolicited messages, and block authentication or uninspectable object layouts.
- Decrypt FTPS data captures before comparing downloads or preparing uploads;
  honor per-transfer protection and active-mode roles, use fresh verified TLS,
  and stop before sending credentials/data if the target refuses protection.
- Add `-response-timeout` and `-expect-fault reset|timeout`. Record observed faults
  separately from completed response matches, excluding setup/cancellation errors.
- Add durable checkpoints, explicit recovery contracts, scenario dependencies,
  offline comparison, bounded concurrency and opt-in strict exit status.
- Fix protocol detection on generic TCP/UDP traffic, wire replay without a target,
  and Linux ARP/NDP retry and interface-scoping behavior under packet loss.
- Retain positional `live <capture>`, legacy `live -in`, and compatibility aliases.
  Deprecated aliases remain available throughout the 1.x release line.

Production hardening included from the development line:

- Add `doctor` with actionable text/JSON diagnostics and an output-directory probe.
- Stop blocked FTP control/data I/O on cancellation; bound SSH channel/command
  waits by the configured timeout and release raced active FTP accepts.
- Add explicit report statuses, preserve completed attempts on cancellation,
  and prevent compatibility secure commands from claiming unverified matches.
- Hash the exact loaded CLI capture bytes, including secure, wire, and lab paths.
- Add maintained regression corpus, size/memory benchmark, command recorder,
  soak harness, and an evidence-bound stable-release gate.
- Preserve existing release directories and include PRODUCTION.md in packages.
- Preserve the full physical qualification profile and add a separately named
  software-lab profile; incomplete or changed evidence blocks publication.

## [0.9.0-rc.2] - 2026-09-08

Prerelease for network/QA validation. Browser visual/keyboard QA and physical
Windows/Linux NIC and DUT checks remain open; this is not the stable release.

Source builds now require Go 1.26 because the patched SSH dependency requires
it. Release artifacts use Go 1.26.7; CI also tests Go 1.27.x.

### Packaging and release gates

- The rc.1 tag did not publish: clean-checkout verification detected CRLF in
  embedded dashboard source. The release builder now normalizes embedded HTML
  and packaged text to LF, matching Git. rc.2 supersedes the failed candidate.
- Fuzz smoke uses 200,000 iterations per target with a two-minute watchdog to
  avoid Go's timed-fuzz shutdown race while keeping failures blocking.

### Fixed

- Recognized HTTP with binary/gzip responses and valid custom rule packs no
  longer lose to the opaque-payload heuristic.
- `-profile wire` and `--wire` use the same explicit wire path. Invalid profiles
  and unsupported route options fail before network activity.
- Inspection and execution share readiness decisions. Human output describes
  capture quality without claiming a replay-confidence percentage.
- Everyday help restores capture, inspection, interface discovery, and dashboard
  entry points. Historical command spellings remain callable.
- Dashboard preview invalidation, duplicate-start prevention, zero attempt gaps,
  current build version, and stale-capture detection were corrected.

### Added

- `--mode application|transport|wire|auto`, repeatable `--session`, and offline
  `--dry-run` on the primary replay workflow.
- Explicit exclusions preserve whole-capture packet accounting while results
  describe only the selected exchange. FTP control/data groups stay together;
  encrypted negotiation can be inspected with an explicitly supplied key log.
- CLI and dashboard share secure preparation/execution and readiness. The
  dashboard exposes conditional TLS/FTP/SSH inputs and expected/actual differences.
- Dashboard DUT previews now describe actual two-sided actor fidelity instead
  of advertising one-sided application adapters.
- Release candidate version is `0.9.0-rc.2`; NIC/DUT and browser acceptance
  checks remain requirements for stable promotion.

### Security and evidence

- Updated `golang.org/x/crypto` to v0.56.0 for GO-2026-6354 and GO-2026-6355
  (SSH connection deadlocks); the current scan has no reachable findings.
- Capture plans and reports hash the same byte stream that was loaded, so a
  replaced dashboard capture cannot be mislabeled in completed evidence.
- Partially specified SSH expectations and TLS runs with no compared responses
  cannot claim overall verified equivalence.
- Secure timing and truncated FTP data lanes fail in preview before execution.
- Added repeatable published-binary regression comparison and direct planner tests.

## [0.8.0] - 2026-08-31

### Highlights

- Makes `reproduce <capture>` and `live <capture>` the protocol-aware front
  door for plaintext, TLS, FTP/FTPS, SSH, ordinary transports, and explicit raw
  wire replay, with honest blockers instead of silent fidelity downgrades.
- Adds task-based help and diagnostic guidance aimed at first-time operators,
  plus automatic route/readiness output before a live packet is sent.
- Makes every generated artifact collision-safe and gives stateless wire replay
  a metadata evidence report, improving repeatability and support handoff.

### Added

- A unified, task-based `livewire help` hub with common examples,
  troubleshooting, a complete command catalog, per-command routing, and typo
  suggestions. Running `livewire` with no arguments opens the same hub and exits
  successfully.
- A shared protocol-aware primary orchestrator for `reproduce <capture>` and
  `live <capture>`. It routes plaintext adapters and ordinary transports through
  the existing planner, TLS through key-log decryption and fresh verified TLS,
  FTPS through the FTP coordinator, and SSH through fresh explicit operations.
- Interactive secure-input resolution with non-interactive errors that name the
  exact required flags. Adjacent key logs and `SSLKEYLOGFILE` are suggested but
  never silently consumed; unified SSH requires a pinned host key.
- An explicit `--wire` escape hatch. Automatic mode blocks unknown opaque
  sessions, DNP3 Secure Authentication, and unsupported security rather than
  transmitting ciphertext or silently falling back to frame injection.
- `livewire help protocols` explains automatic protocol routing and its required
  inputs; `livewire help diagnose` gives a short check, reproduce, and support
  bundle workflow.
- `check` reports the automatic route, required secure inputs, and blockers in
  both human-readable and JSON output.
- Metadata-only JSON evidence for raw `replay` / `--wire`, including capture
  digest, interface, timing mode, packet and byte counts, limitation, and error.
- A shared `internal/planexec` executor used by both the CLI and dashboard, with
  guarded dispatch for blocked, semantic, coordinated FTP, stateless, and
  stateful replay plans.

### Changed

- The default help surface now contains only the two primary commands,
  `reproduce` and `live`. All narrower commands remain available in the full
  catalog; `tls-replay`, `ftp-replay`, and `ssh-replay` are compatibility entry
  points for the same secure drivers.
- Positional `live <capture>` uses the same automatic orchestration as
  `reproduce`. Historical `live -in <capture>` parsing and behavior are retained
  for existing scripts.
- Successful top-level help now writes to standard output so Windows PowerShell
  does not display it as a native-command error.
- Automatic TLS routing is based on TLS record bytes rather than a conventional
  port number; opaque detection inspects both directions.
- Secure repeated runs classify the actual redacted retermination report from
  each attempt, preserve separate evidence files, and distinguish completed but
  unverified exchanges from real response differences.
- Release publication now waits for the full compatibility and quality matrices
  across Go 1.25.14, 1.26.7, and 1.27.x before artifacts are uploaded.

### Fixed

- Default reports and evidence files use a numbered unused name; explicit
  output paths fail before network activity if they already exist. Report and
  actual-output paths may not alias each other.
- Atomic file publication now has consistent no-replace behavior on Windows and
  Unix, so a late collision cannot overwrite an existing artifact.
- `--require-complete-capture` is enforced for TLS, FTPS, and SSH retermination;
  unified mode refuses to replay only one lane of a multi-session capture.
- Blank SSH expectations no longer count as a comparison, and the summary calls
  such completed exchanges `unverified` instead of `different`.
- Repeated secure replay honors `--stop-when-different` using the recorded
  outcome, not merely whether the runner returned an error.
- Raw replay responds to Ctrl-C/SIGTERM during timing waits and still emits its
  evidence report.

## [0.7.0] - 2026-08-20

### Highlights

- Adds coordinated FTP replay and explicit/implicit FTPS retermination. Control
  and negotiated data sessions are planned exactly once; active/passive IPv4 and
  IPv6 transfers are renegotiated live and verified by reply class, direction,
  length, and SHA-256.
- Treats captures and the dashboard as hostile-input boundaries: bounded strict
  PCAP/PCAPNG parsing, rooted file access, CSRF/same-origin enforcement, JSON and
  body limits, loopback-only defaults, and graceful cancellation and cleanup.
- Produces reproducible Linux amd64, Linux arm64, and Windows amd64 artifacts
  with a deterministic Windows ZIP, CycloneDX SBOM, SHA-256 manifest, and GitHub
  provenance attestations.

### Added

- `livewire ftp-replay` for plain FTP, explicit FTPS after `AUTH TLS`, and
  implicit FTPS on port 990. NSS key logs recover captured plaintext; live TLS is
  always freshly negotiated and verified unless the lab-only override is used.
- FTP adapter support for commands, single/multiline replies, pipelining,
  strict/lenient comparison, and `PASV`, `EPSV`, `PORT`, and `EPRT` grouping.
- Coordinated replay-plan entries with related session IDs so control and data
  packets retain exact-once capture coverage.
- Dashboard `/api/ftp`, shared secret-variable handling, a random per-process
  CSRF token, route method policy, same-origin validation, a 1 MiB JSON limit,
  unknown-field rejection, and loopback Host enforcement.
- Shared PCAP limits: 16 MiB per record/block, 512 MiB decoded capture data, and
  1,000,000 records, plus malformed/oversized fixture coverage.
- Idempotent dashboard shutdown that cancels and joins the active job, releases
  RST guards, and aggregates cleanup failures.
- CycloneDX 1.6 SBOM, deterministic ZIP generation, committed checksums,
  byte-for-byte CI regeneration, immutable action pins, and build attestations.

### Changed

- CLI and dashboard capture loading now share one bounded loader and return all
  non-EOF parser errors. Writers reject inconsistent captured lengths and
  publish complete output through mode-0600 temporary files and atomic rename.
- Dashboard file access is rooted at its configured directory and rejects
  traversal, symlink/reparse-point escapes, unsupported extensions, and outside
  artifacts. Non-loopback binding now requires `web -unsafe-listen` and emits an
  unauthenticated-service warning.
- The dashboard HTTP server now applies 5-second header, 30-second read/write,
  60-second idle, and 64 KiB header limits and handles SIGINT/SIGTERM cleanly.
- One structured redactor now protects CLI, dashboard, reports, support bundles,
  errors, and logs, including quoted, escaped, multiline, and Unicode secrets.
- Npcap loads only from the Windows system Npcap directory. WinDivert loads only
  by an absolute executable-directory path with restricted DLL-search policy.
- WinDivert v2.2.2 setup is pinned to SHA-256
  `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`
  and validates available Authenticode signatures before installation.
- Release builds use Go 1.26.7. Compatibility CI covers Go 1.25.14, 1.26.7, and
  1.27.x; dependencies are pinned to x/crypto 0.55.0, x/net 0.58.0, x/sys
  0.47.0, x/term 0.45.0, and x/text 0.41.0.
- Release binaries omit Go's environment-dependent build ID while retaining
  module metadata, making clean-runner and local output byte-identical.

### Fixed

- Capture write, flush, close, report, evidence, and firewall cleanup failures
  can no longer be hidden behind a successful job result.
- Port, attempt, and timeout inputs are bounded; every port must be in
  `1..65535`. A dead DNS assignment and previously ignored guard-release errors
  were removed.
- PCAP/PCAPNG readers validate snap length, captured/original length, block
  alignment and minimums, duplicated footers, timestamps, and allocation
  arithmetic before allocating payload buffers.

### Security and verification notes

- Windows artifacts are Authenticode-unsigned and may show an unknown-publisher
  warning. Verify `SHA256SUMS` and GitHub provenance before execution.
- Automated source, parser, lifecycle, FTP, Windows-runtime, race, fuzz, static,
  vulnerability, cross-build, reproducibility, SBOM, ZIP, and checksum gates are
  required for publication.
- Physical NIC/device replay, native Linux arm64 execution, Authenticode trust,
  and physical DUT behavior are not claimed by this release. HTTP/2 and HTTP/3
  remain deferred.

## [0.6.0] - 2026-07-27

### Highlights

- The front door now shows five everyday commands instead of sixteen. Running
  `livewire` with no arguments points a first-time user at `reproduce` rather
  than listing every power-user tool alongside it.
- `check` merges the old `info` and `analyze` into one command that answers both
  "what is in this capture" and "can it be replayed".
- One option vocabulary across the whole CLI: `-in`, `-i`, `-t`, `-n`, `-o`,
  `-live`, `-details` mean the same thing on every command that has them.
- `-n` replays a capture several times and reports how often the device behaved
  the same, so an intermittent fault is reported as a rate instead of a single
  pass or failure.
- Every previous command name and option spelling still works.

### Added

- `livewire check` — capture summary plus replayability assessment in one
  offline command, with `-details` for the per-session plan and checksums and
  `-json` for the machine-readable assessment.
- `-n` iterations on `reproduce` and `live`, and an **Attempts** field on the
  dashboard's one-sided run form. Reports gain an `attempts` count and an
  `outcome` object holding the per-attempt verdict counts, whether the device was
  `consistent`, and an `intermittent` flag; each result carries its `attempt`
  number. `-gap` spaces the attempts and `-stop-when-different` ends the run at
  the first divergence.
- `-details` on `reproduce` and `check`, and `-all-flags` on every command, which
  lists the complete option set and marks the compatibility aliases.
- `livewire help --all` and `livewire help <command>`.
- `livereplay.Config.LocalPort`, so a repeated replay can present a different
  client port to the device.

### Changed

- `reproduce` prints the capture assessment and coverage table only under
  `-details`. Blockers are still always shown, in plain language, because they
  change what a result means.
- `rstdrop` moved off the everyday surface and its help now explains that
  `reproduce` and `live` arm the same guard automatically.
- `ssh-replay` is registered in the main command table rather than through an
  `init()`, so the whole surface is readable in one place.
- `capture` now stops on SIGTERM as well as Ctrl-C; a supervised capture
  previously lost its buffered tail on shutdown.
- Dashboard artifact filenames use millisecond timestamps, so two attempts
  finishing within the same second no longer collide.
- `SETUP.md` is now a copy-paste path from a bare machine to a first replay on
  Windows and Linux; `README.md` documents every command.

### Fixed

- The TCP tuple rewriter ignored a configured local port and always stamped the
  captured one, so a per-attempt port change would not have reached the wire.
- Removed the unused `compileCoverage` helper.

### Compatibility

- `info` and `analyze` remain available and behave exactly as they did in 0.5.0.
- Every superseded option spelling — `--to`, `--on`, `-iface`, `-target`, `-out`,
  `-loop`, `-count`, `-ip`, `-dry-run`, `-times`, `-iterations` — is still
  accepted wherever it previously worked. They are omitted from the default help
  to keep the visible surface small; `-all-flags` shows them.
- A single-run report is byte-for-byte identical to 0.5.0. The new fields appear
  only when a run actually repeats.

## [0.5.0] - 2026-07-23

### Highlights

- Replays every captured frame through an explicit semantic, stateful, wire, or
  blocked lane instead of silently dropping unsupported traffic.
- Adds stateful TCP, UDP, ICMP Echo, HTTP, DNS, MQTT, Modbus, and DNP3 replay
  with functional, timing, transport, and wire fidelity profiles.
- Adds `lab` for deterministic two-sided replay through firewalls, NATs,
  proxies, routers, and other devices under test.
- Adds honest TLS and SSH retermination: TLS requires a matching key log; SSH
  requires credentials and explicit commands.
- Produces structured reports, actual-traffic PCAP/PCAPNG evidence, and redacted
  support bundles.
- Ships a Windows ZIP with `livewire.exe`, a driver setup helper, and a concise
  copy-paste quick-start.

### Added

- Transport-neutral traces, sessions, events, replay plans, and explicit raw
  lanes with full capture-frame accounting.
- Functional, timing, transport, and wire fidelity profiles with explicit
  selected and achieved fidelity.
- Stateful UDP and ICMPv4/ICMPv6 Echo replay, IPv6 fragment reassembly, active
  NDP resolution on Linux and Windows, and protocol-aware receive filters.
- Cancellable one-sided replay with deterministic cleanup of guards and packet
  interfaces.
- `livewire lab` two-interface DUT harness, topology mapping, deterministic
  fault scenarios, NAT/PAT learning, and multi-interface PCAPNG evidence.
- Built-in HTTP/1, DNS, MQTT, Modbus/TCP, and DNP3 semantic adapters.
- TLS 1.2/1.3 AEAD key-log decryption and fresh verified TLS retermination.
- SSHv2 retermination with explicit credentials and command scripts in default
  builds.
- Capture-bound TLS/SSH coverage plans and redacted retermination reports;
  SSH command expectations and optional public-host-key pinning.
- Safe declarative JSON rule packs for proprietary framed TCP/UDP protocols.
- Concrete per-lane driver identities, configurable UDP idle boundaries, and
  identifier/sequence-accurate ICMP verification.
- DUT-crossing-gated two-sided actors, gateway MAC resolution, topology MTU
  enforcement, TCP proxy-clock ACK/SACK adaptation, per-session lab verdicts,
  and firewall-timeout evidence.
- Sequence-aware TCP application-stream reconstruction with retransmission,
  overlap, out-of-order, SYN-data, and 32-bit wrap handling; ambiguous gaps and
  conflicting overlaps are explicit adaptive blockers while wire mode remains
  available.
- Capture-timeline-aware TLS plaintext ordering, strict TLS record/handshake
  framing, and grouped pipelined application-response reads.
- MQTT broker packet-identifier learning and acknowledgement rewriting across
  server-originated QoS 1/2 flows.
- Fragment-safe incremental tuple/checksum rewriting, per-session lab latency,
  loss/duplicate/reorder evidence, and topology-aware raw-lane side inference.
- Redacted metadata-only support ZIPs with digest references instead of packet
  payload inclusion.
- Typed `-set name=value` runtime variables, live-value learning, and
  secret-aware report redaction.
- Plan/run/lab/validation/artifact web APIs and a redesigned offline embedded
  dashboard.
- In-memory DUT simulations and unit, malformed-input, fuzz-seed,
  cancellation, redaction, API, and end-to-end tests.
- A Windows quick-start guide and setup helper that detects Npcap, optionally
  launches its interactive installer, downloads the official WinDivert binary
  archive, and copies the required 64-bit files beside `livewire.exe`.
- A self-contained Windows release ZIP containing `livewire.exe`, setup helper,
  quick-start, changelog, license, and security guidance.

### Changed

- `reproduce` now compiles and executes protocol-adaptive plans instead of
  assuming every useful capture is TCP.
- `analyze` now emits a per-session protocol coverage matrix.
- Stateful failures no longer fall back silently to raw transmission.
- Reports include capture digest, replay plan, adapter versions,
  transformations, redacted variables, evidence, and limitations.
- Verification-off runs now report completion without ever claiming that live
  responses matched the recording; receive-only one-sided UDP is an explicit
  wire lane rather than an impossible request/response run.
- Minimum supported Go version is 1.25.
- Windows operator documentation now starts from an existing EXE and separates
  dependency checks, normal `reproduce`/`live -all` use, and manual `rstdrop`.

### Security

- TLS certificate verification is enabled unless explicitly disabled for a lab.
- Passwords, secrets, credentials, authorization values, key logs, and MQTT
  credentials are excluded from logs/reports and scrubbed from error text.
- Web artifact downloads reject traversal and unsupported file types.

### Known boundaries

- HTTP/2, HTTP/3, distributed agents, and high-scale traffic generation are
  outside this release.
- TLS needs a matching key log and supported AEAD suite; SSH needs credentials
  and explicit commands. Encrypted payloads are never guessed.
