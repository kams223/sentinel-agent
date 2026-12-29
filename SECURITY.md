# Security Policy

## Supported Versions

Sentinel Agent provides security updates for the latest minor release of the Open-Core engine (`crates/*`) and the Sentinel Companion (`apps/sentinel-ui`).

| Version | Supported |
| :--- | :--- |
| `0.1.x` (Current) | :white_check_mark: Yes |
| `< 0.1.0` | :x: No |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Because `sentinel-daemon` operates with elevated OS privileges to monitor processes, filesystems, and network interfaces, premature public disclosure puts active users at risk.

### GitHub Private Vulnerability Reporting

Navigate to the repository’s **Security** tab and click **Report a vulnerability** to open a private advisory.

### What to Include in Your Report

To help us reproduce and patch the issue quickly, please include:

* **Affected Component:** (e.g., `sentinel-daemon` IPC server, `sentinel-os-windows`, `sentinel-canary`, `sentinel-store` PII sanitizer, or `sentinel-ui`).
* **Platform & Version:** Operating system, architecture, and commit hash or release tag.
* **Impact Assessment:** What an attacker can achieve (e.g., local privilege escalation via IPC, sandbox escape, containment bypass, or unredacted PII leak).
* **Proof of Concept (PoC):** Step-by-step reproduction instructions, minimal code, or logs.

---

## Response Timeline & Disclosure Process

We commit to the following coordinated disclosure timeline:

* **Initial Acknowledgment:** Within **48 hours** of receiving your report.
* **Triage & Severity Assessment:** Within **5 business days**, including confirmation of reproducibility.
* **Patch & Release:** Critical and High severity vulnerabilities are targeted for a patch within **14–30 days**, depending on complexity.
* **Public Advisory:** Once a patched release is published, we will publish a GitHub Security Advisory crediting you (unless you prefer to remain anonymous).

---

## Security Architecture & Scope

### In Scope

* **Local IPC Privilege Boundaries:** Any bypass of Unix socket (`0600` / peer UID) or Windows Named Pipe (`SDDL` / `PIPE_REJECT_REMOTE_CLIENTS`) access controls allowing unprivileged local processes to alter defense modes or resume suspended processes.
* **Containment & Watchdog Bypasses:** Deterministic flaws allowing malware to evade process suspension (`NtSuspendProcess` / `SIGSTOP`), ransomware behavioral heuristics, or rule evaluation.
* **Privacy & PII Sanitization Flaws:** Bugs in `sentinel-store` that allow raw file paths, environment secrets, or credentials to leak into outbound LLM prompts (`sentinel-brain`).
* **SQL Injection or Memory Corruption:** Any unsafe memory handling or query injection in Rust crates or Tauri IPC commands.

### Out of Scope

* **Physical / Root-Level Compromise:** Attackers who already possess `root` / `SYSTEM` / kernel-mode execution prior to Sentinel startup.
* **Social Engineering / User-Approved Actions:** A user explicitly disabling Active Defense or resuming a flagged process via the UI.
* **Denial of Service via Malformed Custom Rules:** Crashes caused by intentionally invalid `.yar` or `.json` rules manually placed in `~/.sentinel/rules/` by the machine owner.
* **Third-Party Upstream Models:** Hallucinations or prompt-following quirks in external LLM providers (Ollama, Groq, OpenRouter) that do not bypass local IPC or PII boundaries.

---

## Safe Harbor

We consider security research conducted in good faith under this policy to be authorized. We will not pursue legal action against researchers who:

* Test exclusively against systems and instances they own or have explicit permission to test.
* Avoid accessing, modifying, or exfiltrating other users' data.
* Allow reasonable time for remediation before publicly disclosing vulnerability details.
