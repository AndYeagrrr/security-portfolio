# Attack-and-Defense SOC Lab

**Status: Built.** I wrote custom detection rules for each of the three scenarios and tested them by running the attack.

The lab is a private network where I run an attack from Kali, investigate it from the SOC side, apply the fix, and then run the attack again to show that it fails.

## Layout

```mermaid
flowchart LR
    K[Kali attacker] -->|web attacks| WAF[WAF<br/>ModSecurity + OWASP CRS]
    WAF --> V[Victim<br/>one per scenario]
    K -->|SMB| V
    V -->|host logs, FIM,<br/>process events| W[Wazuh SIEM<br/>custom rules]
    Z[Zeek] -->|network logs| W
    S[Suricata IDS] -->|alerts| W
    WAF -->|audit log| W
    W --> D[SOC desktop<br/>Wazuh dashboard]
```

- The attack network has no internet access. Kali has a separate internet connection that I turn off before attacks.
- Linux victims run as containers. Windows victims run as full VMs (QEMU/KVM) inside containers, with a Wazuh agent installed during setup.
- Sensors: a Wazuh agent on every victim, a Linux endpoint sensor, Zeek, and Suricata running ET Open signatures.

## Scenarios

| # | Scenario | Victim | Attack | ATT&CK |
|---|---|---|---|---|
| 1 | PHP web shell | Debian, Apache, PHP 8.4 | An unrestricted file upload (CWE-434) plants a PHP web shell, which runs commands as `www-data` | T1190, T1505.003, T1059.004 |
| 2 | EternalBlue | Windows 7 SP1 VM, SMBv1 | MS17-010 via Metasploit gives a SYSTEM shell with no credentials | T1210, T1059.003 |
| 3 | IIS/ASP.NET RCE | Windows Server 2022, IIS, ASP.NET 4.8 | A December 2026 remote code execution flaw, exploited in the wild | T1190, T1059.003, T1505.003 |

Each scenario folder holds the victim, the attack, the patch, the detections, and a `verify` step. The verify step runs the attack, applies the patch, runs the attack again, and expects it to fail.

## Detections

| Layer | What's included |
|---|---|
| [Core Wazuh rules](detections/core/wazuh_core_rules.xml) (13) | Apply to every victim: web server child processes and shells, PHP runtime errors, port scans, Nmap user agents, Suricata alerts, and WAF matches, blocks and virtual-patch blocks |
| [Scenario 1](detections/01-php-web-shell/) | A Wazuh rule for new PHP files in the web root. Three Sigma rules (PHP file written to the web root, web server spawns a shell, recon commands run as the web server account), [converted with pySigma](detections/01-php-web-shell/converted/) to Splunk, Defender XDR KQL, Sentinel ASIM KQL, Elastic and CrowdStrike LogScale |
| [Scenario 2](detections/02-eternalblue/wazuh_rules.xml) | Three Wazuh rules: Suricata EternalBlue/DoublePulsar signatures, a command shell started under SYSTEM's logon ID (Windows 7's event 4688 doesn't record the parent process), and files dropped on the public desktop |
| Scenario 3 | Six Wazuh rules and two Suricata rules. **Held back until the disclosure date** (see below) |

## Responsible disclosure

Scenario 3 uses a real vulnerability that was patched in December 2026 and is being exploited in the wild. The lab enforces a publishing rule:

- **Lab-built bugs** (scenario 1) can be published any time.
- **Real CVEs** can be published 30 days after the patch, or **90 days** if the CVE is exploited in the wild.
- **No working exploit code** for real CVEs goes in the repo. Public tools are referenced, not copied.

A git pre-push hook refuses to push while an embargoed scenario is in the commit, and the lab's export command leaves embargoed scenarios out. That's why scenario 3's details and rules aren't here yet.

## Built, not yet run end to end

- **Detection proving:** imports detection packs from my [threat intel workbench](../threat-intel-dfir-workbench/), checks their Sigma logic against the lab's recorded events with pySigma, and reports a HIT or MISS for each rule.
- **Virtual patches:** turns Sigma web rules into ModSecurity rules. A rule loads only after I approve it, and the WAF keeps its last working rules if a change fails its config check.

**Stack:** Docker Compose, QEMU/KVM, Kali Linux, Wazuh, Zeek, Suricata, ModSecurity v3 + OWASP CRS, pySigma, PowerShell
