# Andrew Yeager: Security Projects

I'm a SOC analyst with five years in MSSP security operations: incident response, threat hunting, and KQL/SPL detection work across Microsoft 365, Defender XDR, Sentinel, Splunk and CrowdStrike. These are the things I build outside of client work.

This repo shows what each project does, how it's designed, and a few hand-picked samples. The full source stays private. I'm glad to walk through any of it in an interview.

[LinkedIn](https://www.linkedin.com/in/its-andrew-y)

## Projects

| Project | What it shows | Status |
|---|---|---|
| [Threat Intelligence and DFIR Workbench](projects/threat-intel-dfir-workbench/) | AI drafts cited briefings and analysts sign off. Code, not the model, extracts indicators. Evidence is kept under a hash-chained chain of custody on write-once storage. Exports follow NIST SP 800-61r3 and SP 800-86. 40 hunt templates came from hunts I first wrote by hand. | **Built.** Runs end to end; 150 tests |
| [Helm-Packaged Threat Intel Workbench](projects/helm-threat-intel-workbench/) | The workbench packaged for a company Kubernetes cluster, with two-way OpenCTI integration, MISP lookups, SIEM forwarding and OIDC single sign-on | **Built, not yet deployed.** 185 tests |
| [Attack-and-Defense SOC Lab](projects/attack-defense-soc-lab/) | Three attack scenarios (PHP web shell, EternalBlue, and a December 2026 IIS/ASP.NET RCE) watched by Wazuh, Zeek and Suricata. Custom Wazuh rules for each, Sigma converted to five SIEM backends, attack, patch, then re-attack, and a disclosure gate for real CVEs. | **Built** |
| [Malware Analysis Lab](projects/malware-analysis-lab/) | An isolated FLARE-VM and CAPE sandbox for static and dynamic analysis. FLARE-VM is set up and I've run WannaCry in it; CAPE is next | **In progress** |

## Training and practice

- **TryHackMe:** top 1%, 200+ rooms completed since 2021 and four learning paths finished. Blue-team and DFIR rooms include Tempest, Boogeyman 1-3, Windows Forensics, KAPE, Volatility, Velociraptor, Sysmon and Splunk. [Public profile](https://tryhackme.com/p/ITS.Andrew.Y)
- **PortSwigger Web Security Academy:** 61 labs solved (12 Apprentice, 43 Practitioner, 6 Expert). I've published 14 video walkthroughs of the authentication labs.

## How to read the status labels

I label each claim with where it stands, because I'd rather you trust the "built" items than wonder about all of them.

- **Built:** it exists, it runs, and its tests pass.
- **Built, not yet deployed:** the code and tests are done, but it hasn't been installed against live production services.
- **In progress:** I'm building it now. No results are claimed yet.

## What's here and what isn't

| Here | Held back |
|---|---|
| Design write-ups and architecture diagrams | Application source code |
| Five of the 40 hunt templates, annotated | The other templates and the engine that fills them in |
| Wazuh and Sigma rules for the lab's public scenarios | Exploit details and rules for a real CVE still under disclosure embargo |
| Report formats and what each section is for | Deployment manifests, installers, configuration |
| Test and verification summaries | Anything from client work. Nothing here comes from a client environment. |

## Tools I use day to day

Microsoft Sentinel, Defender XDR, Splunk, CrowdStrike Falcon, SentinelOne, Wazuh, Zeek, Suricata, Wireshark · KQL, SPL, CQL, Sigma, Python, PowerShell, Bash · Microsoft 365, Entra ID, Windows, Linux · Kubernetes (k3s), Helm, Docker, Hyper-V · Claude Code, Codex

CompTIA CySA+ · B.S. Information Security Assurance, University of Hawaii

---
© Andrew Yeager. Shared for review; not licensed for reuse.
