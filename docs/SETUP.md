# Livewire setup

Copy-paste instructions to get Livewire working on a machine that has nothing
installed. Pick your operating system, run the blocks in order, then confirm with
[Check it works](#check-it-works).

The download blocks target **1.3.0** on the
[Releases page](https://github.com/kvmukilan/livewire/releases). If that release
is not available yet, use **1.0.1** and its
[1.0.1 command reference](https://github.com/kvmukilan/livewire/blob/v1.0.1/docs/COMMANDS.md)
with that binary: in 1.0.1, `reproduce` still invokes application replay and
`replay` is the stateless command. Do not apply the 1.1 command migration to an
older executable.
For replay intent and a preview before sending, start with [WORKFLOW.md](WORKFLOW.md).
Once it runs, [COMMANDS.md](COMMANDS.md) explains every command.

- [Windows](#windows)
- [Linux](#linux)
- [Check it works](#check-it-works)
- [When something goes wrong](#when-something-goes-wrong)
- [Build from source](#build-from-source)

---

## Windows

Packet-based replay needs **Npcap** to send and receive packets, and
**WinDivert** to suppress unwanted resets during stateful TCP replay.
Socket-based application replay, including HTTP/TLS/FTP/SSH, needs neither driver.

### 1. Download it

Open **PowerShell** (a normal one is fine for this step) and paste:

```powershell
$Version = "1.3.0"
$Release = "https://github.com/kvmukilan/livewire/releases/download/v$Version"
New-Item -ItemType Directory -Force C:\livewire | Out-Null
Set-Location C:\livewire
Invoke-WebRequest -UseBasicParsing -Uri "$Release/livewire-$Version-windows-amd64.zip" -OutFile livewire.zip
Invoke-WebRequest -UseBasicParsing -Uri "$Release/SHA256SUMS" -OutFile SHA256SUMS
$expected = (Select-String -Path .\SHA256SUMS -Pattern "livewire-$Version-windows-amd64.zip$").Line.Split(' ')[0]
$actual = (Get-FileHash .\livewire.zip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw 'Livewire ZIP checksum mismatch' }
Expand-Archive -Path livewire.zip -DestinationPath . -Force
Remove-Item livewire.zip
Get-ChildItem
```

You should see `livewire.exe` and `setup-windows.ps1`.
The Windows publisher is intentionally unsigned; the checksum check above is
required before accepting an unknown-publisher warning.

### 2. Install Npcap

Npcap has an interactive installer, so this is the one step you cannot fully
paste. Download it from **<https://npcap.com/>**, save it into `C:\livewire`, then
run:

```powershell
Get-ChildItem .\npcap-*.exe |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 1 |
  ForEach-Object { Start-Process -FilePath $_.FullName -Verb RunAs -Wait }
```

Click through the installer and accept the defaults. Leave **WinPcap API-compatible
mode** ticked — it is on by default.

Already installed? This prints `True` if so, and you can skip to step 3:

```powershell
(Get-Service npcap -ErrorAction SilentlyContinue) -ne $null -and
  (Test-Path "$env:WINDIR\System32\Npcap\wpcap.dll")
```

### 3. Install WinDivert

Close PowerShell and reopen it with **Run as administrator**, then:

```powershell
Set-Location C:\livewire
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\setup-windows.ps1 -ExeDirectory .
```

That downloads the official WinDivert files and puts them beside `livewire.exe`.
It also re-checks Npcap and tells you if it is still missing.

Packet capture, injection, and stateful transport replay need **Administrator** PowerShell — sending raw
packets is a privileged operation.

### 4. Replay a capture

```powershell
Set-Location C:\livewire
.\livewire.exe live .\issue.pcap -t 192.168.1.50
```

Replace `192.168.1.50` with your device's address and `issue.pcap` with the file
you were sent. Socket-based application routes need no packet interface. If the
selected route uses packets, Livewire asks which network connection to use and
pre-selects a suitable one — press Enter to accept it.

To skip that question, pass the connection with `-i`. Run `.\livewire.exe ifaces`
to list them, and paste the whole `\Device\NPF_{...}` value:

```powershell
.\livewire.exe live .\issue.pcap -t 192.168.1.50 -i '\Device\NPF_{PASTE_GUID_HERE}'
```

---

## Linux

### 1. Download it

```bash
VERSION=1.3.0
curl -fsSLO "https://github.com/kvmukilan/livewire/releases/download/v$VERSION/livewire-$VERSION-linux-amd64"
curl -fsSLO "https://github.com/kvmukilan/livewire/releases/download/v$VERSION/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
chmod +x "livewire-$VERSION-linux-amd64"
sudo mv "livewire-$VERSION-linux-amd64" /usr/local/bin/livewire
livewire version
```

On a 64-bit ARM machine (Raspberry Pi 4/5, AWS Graviton) download
`livewire-$VERSION-linux-arm64` instead. Native arm64 execution is not part of
the automated qualification; validate it on your target before relying on it.

There are no drivers to install. Packet access is built in, and RST suppression
uses `iptables`/`ip6tables`, which your distribution already has.

### 2. Replay a capture

```bash
livewire live issue.pcap -t 192.168.1.50
```

Replace `192.168.1.50` with your device's address. Socket-based application routes
need no packet interface. Packet routes ask which network connection to use and
pre-select a suitable one — press Enter to accept it. To skip that question,
list them with `livewire ifaces` and pass one:

```bash
sudo livewire live issue.pcap -t 192.168.1.50 -i eth0
```

### Running without sudo

Socket-based application replay already works without sudo. For packet access,
grant the two required capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/livewire
livewire live issue.pcap -t 192.168.1.50 -i eth0
```

Re-run `setcap` after replacing the binary — an upgrade clears it.

---

## Check it works

Three commands, on either platform. None sends a packet, so they are safe to run
anywhere.

```bash
livewire version    # prints the version you downloaded
livewire ifaces     # lists your network connections
livewire doctor     # checks drivers, privileges and interfaces, with a next step for each finding
```

```powershell
.\livewire.exe version
.\livewire.exe ifaces
.\livewire.exe doctor
```

`version` proves the binary runs. `ifaces` proves packet access works — on
Windows it is what confirms Npcap is installed correctly.

Then look at a capture without touching the network:

```bash
livewire check issue.pcap
```

If that prints a packet summary and a replay assessment, you are ready.

---

## When something goes wrong

| What you see | What to do |
|---|---|
| `wpcap.dll` not found *(Windows)* | Npcap is missing or was installed without WinPcap-compatible mode. Reinstall from <https://npcap.com/>. |
| `WinDivert.dll could not be loaded` *(Windows)* | Re-run step 3. `WinDivert.dll` and `WinDivert64.sys` must sit in the same folder as `livewire.exe`. |
| `Access is denied` / nothing is sent *(Windows)* | Use an **Administrator** PowerShell. |
| `operation not permitted` *(Linux)* | Put `sudo` in front, or apply the `setcap` line above. |
| The connection resets immediately | For a stateful packet TCP route, check RST suppression: WinDivert and elevation on Windows, `iptables` on Linux. Socket-based application routes do not use that guard. A reset from the *device* may be the real finding. |
| `couldn't find a usable network connection` | Run `livewire ifaces` and pass one with `-i`. On Windows use the full `\Device\NPF_{...}` value, not a friendly name like `Ethernet 2`. |
| `more than one network connection is possible` | Same fix — name one with `-i`. |
| `cannot find the file specified` / `no such file or directory` | The capture path is wrong. The `Hint:` line under the error shows the folder Livewire looked in and, when a similarly named file is there, which one you probably meant. |
| `unrecognized file magic` | The file is not a PCAP or PCAPNG capture. Unpack `.gz`/`.zip` archives first, or re-save from Wireshark with **File > Save As > pcapng**. |
| `flag provided but not defined` | An option is mistyped. Livewire suggests the closest one; `livewire <command> -all-flags` lists them all. |
| The dashboard says `Cannot reach Livewire` | The terminal window running `livewire web` was closed. Start it again and reload the page. |
| Windows blocks the download or the exe | The release is Authenticode-unsigned. Verify `SHA256SUMS` and the GitHub provenance attestation, then allow the unknown publisher only if both match. |

Still stuck? Run the command with `-details` and send us the output along with the
report file.

---

## Build from source

Only needed if you are changing Livewire. Compatibility starts at **Go 1.26.11**,
which is also the toolchain the official artifacts are reproducibly built with.
[CONTRIBUTING.md](https://github.com/kvmukilan/livewire/blob/v1.0.1/CONTRIBUTING.md) covers the full developer workflow.

```bash
git clone https://github.com/kvmukilan/livewire.git
cd livewire
go build -o livewire ./cmd/livewire
./livewire version
```

```powershell
git clone https://github.com/kvmukilan/livewire.git
Set-Location livewire
go build -o livewire.exe .\cmd\livewire
.\livewire.exe version
```

On Windows, packet routes still need the relevant drivers from steps 2 and 3
above; point the setup script at your build directory with `-ExeDirectory`.
Socket-based application routes need neither driver.

TLS, FTPS, and SSH retermination are included in the default build and are
selected automatically by positional `live <capture>`. TLS creates a fresh
verified handshake directly from public capture metadata. Application replay
uses matching embedded PCAPNG secrets or explicit `-keylog`; without secrets,
application replay remains incomplete. FTPS requires recoverable encrypted
control/data messages. Unified SSH needs credentials, explicit
`-cmd` operations, and a pinned `-host-key`. Protocol-specific replay commands
remain available for older scripts. The build is pure Go — no cgo or C toolchain.

Before sending changes:

```bash
go run ./scripts/task check
```

Cross-compilation and release procedures are in
[DOCUMENTATION.md](DOCUMENTATION.md#17-building-and-releasing).
