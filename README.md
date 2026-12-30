\# 🛡️ Sentinel Agent



\*\*Calm, ambient cybersecurity for laptops—powered by sub-millisecond Rust containment and local AI forensics.\*\*



\[!\[License: AGPL v3](https://shields.io)](LICENSE)

\[!\[Platforms](https://shields.io)](#quick-start-build-from-source)

\[!\[Built with Rust](https://shields.io)](https://rust-lang.org)



Sentinel protects everyday users and security professionals against ransomware, AI-driven attacks, fileless malware, and malicious downloads—without cloud bloat or invasive telemetry.



\---



\## ✨ Why Sentinel?



Most security tools are either noisy, resource-heavy antivirus suites or cloud-tethered enterprise agents that ship raw system logs off your machine. Sentinel uses a \*\*two-speed local-first architecture\*\*:



1\. \*\*Deterministic Rust Fast-Path (< 1 ms):\*\* Sub-millisecond containment freezes suspicious processes (`NtSuspendProcess` / `SIGSTOP`) the instant a behavioral tripwire fires—preserving memory state for forensics without blindly deleting files.

2\. \*\*Privacy-First AI Triage (`sentinel-brain`):\*\* Strips user paths, tokens, and secrets locally before querying an open-weight LLM (local \*\*Ollama\*\* or \*\*Groq / OpenRouter\*\*) to explain attacks in plain English.



\---



\## 🚀 Key Capabilities



\### Open-Core Engine (`crates/\*` — AGPL-3.0)

\* \*\*Anti-Ransomware Shield:\*\* Detects shadow-copy/recovery tampering (`vssadmin`, `wbadmin`, `bcdedit`, `tmutil`), high-velocity mass file encryption bursts, and randomized per-install \*\*canary tripwires\*\*.

\* \*\*AI-Speed \& LotL Behavioral Detection:\*\* Catches browsers/documents spawning shells (`PowerShell`, `bash`, `curl`) and rapid machine-speed reconnaissance bursts (`whoami`, `netstat`, `ipconfig`).

\* \*\*Downloads \& Persistence Watchdogs:\*\* Automatically inspects new files in `\~/Downloads` for disguised extensions (e.g., `.pdf.exe`) and monitors startup registry keys / `LaunchAgents` / `systemd` units.

\* \*\*Clipboard Prompt-Injection Guard:\*\* Protects local AI coding assistants and agents from hidden indirect prompt-injection payloads and zero-width unicode smuggling.

\* \*\*Active Network Containment:\*\* One-click remote IP blocking and emergency host isolation (`loopback` + local LAN preserved).

\* \*\*Custom YARA \& JSON Rules:\*\* Drop hot-reloading `.yar` or `.json` detection rules into `\~/.sentinel/rules/`.



\### Sentinel Companion \& Pro Features (`apps/sentinel-ui`)

\* \*\*Ambient Desktop Co-Pilot:\*\* Frosted-glass floating companion with system tray integration, live Security Posture Score (0–100), and one-click \*\*Resume / Terminate\*\* process controls.

\* \*\*Sentinel Sandbox \& Static Reverse Engineering:\*\* Drag and drop any `.exe`, `.dll`, `.so`, `.dylib`, or URL to dissect binary imports, detect packed sections, extract IOCs, and inspect live `RWX` process memory safely.

\* \*\*Conversational SOC Threat Hunting:\*\* Ask questions in plain English (\*"Hunt unsigned external connections this week"\*) backed by a safe read-only SQLite query tool and MITRE ATT\&CK tactic mapping.



\---



\## 🏗️ Architecture



```text

┌───────────────────────────────────────────────────────────────────┐

│                 Sentinel Companion UI (Tauri v2)                  │

│   Ambient Timeline • Ask Sentinel Chat • Sandbox • Posture Score  │

└─────────────────────────────────┬─────────────────────────────────┘

&#x20;                                 │ Local IPC (Named Pipe / Unix Socket)

┌─────────────────────────────────▼─────────────────────────────────┐

│                    sentinel-daemon (Rust / Tokio)                 │

│  ┌──────────────┐  ┌──────────────────┐  ┌─────────────────────┐  │

│  │ Fast-Path    │  │ Telemetry \&      │  │ PII Sanitizer \&     │  │

│  │ Containment  │  │ Canary Watchers  │  │ SQLite Forensics    │  │

│  └──────────────┘  └──────────────────┘  └──────────┬──────────┘  │

└─────────────────────────────────────────────────────┼─────────────┘

&#x20;                                                     │ Sanitized Context

&#x20;                                        ┌────────────▼────────────┐

&#x20;                                        │     sentinel-brain      │

&#x20;                                        │  Ollama (Local) / Cloud │

&#x20;                                        └─────────────────────────┘

```



\---



\## ⚡ Quick Start (Build from Source)



\### Prerequisites

\* \*\*Rust toolchain\*\* (1.78+): \[rustup.rs](https://rustup.rs)

\* \*\*Python 3\*\* (optional, for running the safe attack simulator)

\* \*\*Ollama\*\* (optional, for 100% offline AI forensic triage with `qwen2.5-coder:7b`)



\### 1. Run the Daemon (Audit-Only Safe Mode by Default)

```bash

git clone https://github.com/kams223/sentinel-agent.git

cd sentinel-agent

cargo run -p sentinel-daemon -- --audit-only

```



\### 2. Launch the Companion UI

```bash

cargo run --manifest-path apps/sentinel-ui/src-tauri/Cargo.toml

```



\### 3. Test Detection Safely

Run the included zero-harm simulator in a separate terminal to test canary tripwires, recon bursts, and prompt-injection alerts:

```bash

python scripts/simulate\_attack.py --scenario burst

```



\---



\## 🔒 Privacy \& Security Guarantees

\* \*\*Audit-Only Default:\*\* Sentinel never suspends processes or alters firewall rules until you explicitly enable \*\*Active Defense\*\*.

\* \*\*Zero Unredacted Cloud Telemetry:\*\* All local paths (`\~`), API tokens, and credentials are scrubbed by `sentinel-store` before any prompt reaches an LLM.

\* \*\*100% Offline Capable:\*\* Works completely air-gapped using local SQLite storage, offline threat intelligence caches, and local Ollama inference.



\---



\## 📄 Licensing

\* \*\*Core Engine (`crates/\*`, `rules/\*`):\*\* Licensed under \*\*AGPL-3.0\*\*—free to audit, modify, and self-host.

\* \*\*Sentinel Pro \& Companion UI (`apps/sentinel-ui`):\*\* Commercial features and pre-built signed installers are available under \*\*Sentinel Pro\*\*. See \[LICENSE-PRO](LICENSE-PRO) for details.



