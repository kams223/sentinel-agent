# Sentinel deployment

Sentinel supports Windows, macOS, and Linux. Service registrations start
in **Audit Only** mode and retain local alerts on uninstall. Run
`sentinel-daemon` with no subcommand for the foreground developer workflow.

## Build the release folder

1. On each target OS and architecture, install Python 3, the Rust toolchain,
   and the native Tauri prerequisites. Linux needs WebKitGTK 4.1 and tray
   development libraries. Windows needs the MSVC build tools and WebView2.
2. From the repository root, run `python scripts/package_release.py` (use
   `python3` if that is your interpreter name). The script stages both
   release executables, app and tray icons, and this guide in
   `dist/sentinel-release-<os>/`.
3. Use the staged folder for signing and native distribution. Its
   executables are built for the host architecture and are initially unsigned.

## Windows

1. Copy both executables to a stable location such as
   `C:\Program Files\Sentinel`. For a service deployment, make sure the
   installation directory and its binaries can only be modified by administrators.
2. From an elevated PowerShell in that directory, run
   `.\sentinel-daemon.exe install-service`, then
   `.\sentinel-daemon.exe service-status`. SCM automatically starts
   `SentinelAgent` at boot. After failures, it retries after 5 seconds and
   30 seconds, then stops retrying until the failure count resets.
3. The service runs as LocalSystem and uses
   `%SystemRoot%\System32\config\systemprofile\AppData\Local\Sentinel`
   for the database and canaries. The clipboard guard is disabled in the
   service session. For interactive use, run the daemon and companion under
   the same desktop account instead of registering the LocalSystem service.
4. To uninstall, run `.\sentinel-daemon.exe uninstall-service` from an
   elevated PowerShell. After it returns, remove the deployed binaries when
   the companion is closed.

### Authenticode checklist

1. Obtain a trusted Authenticode signing certificate and make it available
   to the Windows SDK SignTool, hardware token, or signing service.
2. Sign each executable and any installer. For a certificate in the
   Windows certificate store, run
   `signtool sign /a /fd SHA256 /tr <RFC3161-timestamp-url> /td SHA256 <artifact>`.
3. Verify each distributed artifact with
   `signtool verify /pa /v <artifact>` and validate the publisher and
   timestamp on a clean Windows machine.

[Microsoft SignTool documentation](https://learn.microsoft.com/en-us/windows/desktop/seccrypto/signtool)

## macOS

1. Copy the executables to a stable location. Use a user-owned directory
   such as `~/Library/Application Support/Sentinel/bin` for an interactive
   LaunchAgent. For a system LaunchDaemon, put them in an administrator-managed,
   root-owned directory before invoking `sudo`.
2. In a logged-in graphical session, run
   `/absolute/path/to/sentinel-daemon install-service`. This installs
   `~/Library/LaunchAgents/com.sentinel.agent.plist`. For boot-wide
   monitoring, prefix the same command with `sudo` to install
   `/Library/LaunchDaemons/com.sentinel.agent.plist`.
3. Run `/absolute/path/to/sentinel-daemon service-status` with the same
   privilege level used to install. The user job starts on graphical login
   and can pair with the companion launched under the same account.
   The system job starts at boot and disables clipboard monitoring.
   Both use `Library/Application Support/Sentinel` in their respective
   user or system scope for local data.
4. Run `/absolute/path/to/sentinel-daemon uninstall-service` with the
   original privilege level. For a user agent, run it within that user's
   logged-in graphical session. Then remove the deployed binaries.

[Apple launchd documentation](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html)

### Developer ID signing and notarization checklist

1. Sign executables with a **Developer ID Application** identity and
   hardened runtime. For example, run
   `codesign --sign "Developer ID Application: Your Company (TEAMID)" --options runtime --timestamp <binary>`.
   For a companion distributed as an app bundle, sign nested code first
   and sign the outer app last. Verify signatures using
   `codesign --verify --strict --verbose=2 <artifact>`.
2. Package the signed code in a signed DMG or a PKG signed with **Developer ID
   Installer**. Submit the distribution with
   `xcrun notarytool submit <artifact> --keychain-profile <profile> --wait`.
3. After acceptance, run `xcrun stapler staple <artifact>` and
   `xcrun stapler validate <artifact>`. Verify Gatekeeper acceptance
   and launch behavior on a clean Mac.

[Apple notarization documentation](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

## Linux

1. Copy the executables to a stable path and ensure they are executable.
   For a system unit, use a root-owned directory such as `/usr/local/bin`
   before invoking `sudo`.
2. Run `/absolute/path/to/sentinel-daemon install-service` as the desktop
   user. This enables the unit in `${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/`.
   For boot-wide monitoring, run the command with `sudo` to install
   `/etc/systemd/system/sentinel-agent.service`.
3. Run `/absolute/path/to/sentinel-daemon service-status` using the same
   scope. Both units run in Audit Only mode, restart automatically, and
   disable clipboard monitoring. User data is stored under
   `${XDG_STATE_HOME:-$HOME/.local/state}/sentinel-agent`. System data is
   stored under `/var/lib/sentinel-agent`. Open the companion in the same
   user session when using the user unit.
4. Run `/absolute/path/to/sentinel-daemon uninstall-service` as the
   original installing user or with `sudo` for the system service. Then
   remove the deployed executables.

[systemd service documentation](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html)

## Companion access and updates

The local IPC endpoint permits the daemon's own account. Use one Sentinel
daemon per host because all instances use the same endpoint name. Stop any
foreground copy before service installation. When moving the binaries to a
new location, unregister the old service first, then register the installed
binary at its new stable location. Uninstall retains databases and canaries
for recovery or deliberate removal by the operator.


## Ransomware protection

Service registrations enable `--protect-user-dirs`. For foreground use, add
that flag to monitor existing Desktop and Documents directories for the
daemon's account. A system service uses its service account's directories.
Use a per-user service where supported, or foreground execution in the
desktop account, to cover that user's files.

Sentinel records a critical alert when at least 15 distinct paths are
modified or renamed within one second. Recovery-tampering alerts with a
process PID follow the configured protection mode. The locker reported for a
canary is evidence of an open handle, so it does not trigger suspension by
itself. Native file watchers and locker queries can miss short-lived handles.

## Network containment and offline indicators

Audit Only simulates Block IP and Isolate Host. To apply or remove firewall
rules, run the daemon with firewall permissions and use Active Defense.
Windows requires an enabled firewall that accepts local rules. Linux needs
`iptables`, `ip6tables`, and their restore tools in `/usr/sbin`, with
permission to manage both address families. macOS requires enabled PF and
an active `anchor "com.sentinel"` filter rule. Reserve that anchor for
Sentinel. Sentinel only loads that anchor's contents.

Isolate Host blocks external IPv4 and IPv6 traffic. Loopback, private LAN
ranges, and local control traffic remain reachable under existing firewall
policy. This includes local DHCP and private or link-local DNS. DNS
forwarded to a public resolver can become unavailable. Use Restore Network
in Active Defense to remove the quarantine while retaining individual
IP blocks. Changing back to Audit Only leaves previously applied rules
in place.

The daemon account's `~/.sentinel/intel/` directory can contain UTF-8
JSON files with `sha256`, `ips`, and `domains` arrays, or CSV files with
`type,value` rows and the types `sha256`, `ip`, and `domain`.
Entries are merged with the embedded seed at startup and refreshed every
30 seconds. If a refresh fails validation, the previous loaded set stays
active. Domain matches include subdomains. SHA-256 matches require a
whole-file hash.

The embedded SHA-256 is a historical malware indicator reported in a
CISA LockBit advisory. The seed IPs and domain are reserved test indicators.
Deploy current IP and domain intelligence through custom files.

[CISA LockBit advisory](https://www.cisa.gov/sites/default/files/2023-11/aa23-325a_lockbit_3.0_ransomware_affiliates_exploit_cve-2023-4966_citrix_bleed_vulnerability_0.pdf#page=14)
[Windows Firewall command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-advfirewall)
[PF configuration reference](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+26.7&query=pf.conf&sektion=5)

## Process telemetry

The companion shows the active process telemetry backend in Security Pulse.
Windows first attempts the Microsoft Kernel Process ETW provider. Linux
first attempts the kernel process connector, which requires kernel connector
support and appropriate privileges, typically CAP_NET_ADMIN. If a native
subscription cannot start or stops, Sentinel switches to user-space polling.
`--process-poll-ms` controls the polling fallback interval.

The macOS Endpoint Security adapter is a scaffold. Stock macOS builds use
polling. A native subscription requires an implementation in a signed build
with Apple's Endpoint Security client entitlement.

[Apple Endpoint Security entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client)

## On-demand IOC enrichment

Choose **Enrich IOC** for an IPv4 alert, a Sandbox file with a whole-file
SHA-256, or a Sandbox domain. Sentinel checks the local indicator list
on each uncached lookup. Configure `VT_API_KEY`, `ABUSEIPDB_KEY`, or
`OTX_API_KEY` in the daemon environment to enable external lookups.
With any key configured, Sentinel also tries the public OTX endpoint
when its own key is missing. With all keys unset, lookups stay local.

Online lookups send the selected indicator to the applicable providers.
Private and reserved addresses and domains stay local. Successful
online results are cached for 24 hours. The engine ratio comes from
VirusTotal. AbuseIPDB confidence and OTX pulse counts appear separately.

[VirusTotal API](https://docs.virustotal.com/reference/api-search)
[AbuseIPDB API](https://docs.abuseipdb.com/api/v2)
[AlienVault OTX API](https://otx.alienvault.com/api)

## Custom analyst rules

Sentinel loads UTF-8 `.json`, `.yar`, and `.yara` files from `~/.sentinel/rules/` under the daemon account. An empty directory gets `example_ransom_note.yar` on startup. File changes take effect on the next two-second check. Use **Reload Rules** in **Security Score** to reload immediately and view the active and skipped counts.

YARA-style rules support quoted literals, hex bytes with optional `??` wildcards, and `any of them` or `all of them`. The supported metadata includes `author`, `description`, `severity`, `target`, and `process_name`.

A JSON file can contain one rule or an array of rules. This example matches a command line only for `worker.exe`.

```json
{
  "name": "worker_audit_marker",
  "author": "Endpoint SOC",
  "description": "Flag a worker launched with the audit marker",
  "severity": "low",
  "target": "process",
  "process_name": "worker.exe",
  "strings": ["--audit-marker"],
  "condition": "any"
}
```

Targets are `any`, `bytes`, and `process`. Severities are `info`, `low`, `high`, and `critical`. Add byte patterns as an optional `hex` array of strings such as `"4D 5A ?? 00"`. Process-rule hits create alerts without suspending the process. File and memory rules use the existing inspection budgets.

## Private IPC and decoy lifecycle

On Linux and macOS, run the companion under the same account as the interactive
daemon. Both use `$XDG_RUNTIME_DIR/sentinel-agent.sock` when that runtime directory
is owned by the account and has mode `0700`. Otherwise they use
`~/.sentinel/run/sentinel-agent.sock`. The socket has mode `0600` and peer UIDs
must match. The Linux system unit uses `/run/sentinel-agent/sentinel-agent.sock`
for the root-owned endpoint. On Windows the local named pipe admits the daemon
account, administrators, and LocalSystem, and rejects remote clients.

Foreground startup deploys five decoys under the daemon account's existing
Desktop, Documents, SSH, or AWS directories, falling back to Documents or home.
Use `--canary-dir <path>` with a new `--db-path <path>` to keep a test installation
inside a sandbox. The database's manifest is authoritative after the first run,
including any entries whose files have disappeared. Back up the database to
preserve these paths and baselines.

Use `sentinel-daemon --db-path <path> list-decoys` to look up a missing decoy's
ID. After reviewing the alert, run
`sentinel-daemon --db-path <path> restore-decoy <id>` to recreate it.
Restoration refuses to overwrite an existing file. For the local simulator,
pass the daemon's database path as `python scripts/simulate_attack.py --db-path <path>`.
