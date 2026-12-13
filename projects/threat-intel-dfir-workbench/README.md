# Threat Intelligence and DFIR Workbench

**Status: Built.** Runs end to end on a local Kubernetes cluster. 150 automated tests pass.

Give it an indicator or a threat name. It researches the topic, saves every source it reads as evidence, and drafts a briefing and hunt workbook where every statement cites a saved source. Nothing goes out until an analyst approves it.

## The problem

Researching one indicator properly means checking several feeds, reading the vendor write-ups, pulling out indicators and techniques, and writing it up. AI can speed up the writing, but it also invents things that look real, like a hash no source mentions or a technique the article never described. And if a case turns into an incident, the evidence behind it needs a chain of custody.

## Design principles

1. **Code handles anything that must be exact.** Code, not the model, pulls out URLs, domains, IPs, emails, hashes, CVEs and ATT&CK IDs. It handles defanged forms like `hxxp://` and `[.]`, keeps the sentence each indicator came from, and drops private ranges and boilerplate domains.
2. **AI drafts, analysts decide.** The model (a local one by default, or Claude) writes the draft, and every statement must cite a saved source. Automated checks flag a missing or unknown citation, and flag any indicator or technique that no source contains. The analyst approves, edits or rejects each item with a reason. The sign-off is tied to the hash of the approved content.
3. **Save it before reading it.** Every byte the workbench fetches is hashed (SHA-256 and SHA-1) and written once to storage that can't be changed (S3 Object Lock in compliance mode) before anything parses it. Each item has a hash-chained custody record: collected, stored, access granted, accessed, verified. Every read needs a one-time grant with a stated purpose and re-checks the hash first.
4. **Never touch the indicator.** Feed lookups are read-only (VirusTotal, urlscan.io, URLhaus, ThreatFox, NVD, CISA KEV, OpenCTI), and nothing is ever submitted for scanning. Research traffic goes through a proxy that refuses internal address ranges. The evidence zone has no internet path at all.
5. **The audit log can't be quietly rewritten.** It is append-only and hash-chained. A daily job verifies the chain and saves its latest hash as evidence, so any later change to the history would show.

## Architecture

```mermaid
flowchart LR
    A[Analyst] -->|SSH tunnel<br/>password + TOTP| C[Review console]
    C --> API[Core API]
    API --> COL[Collector]
    COL --> P[Egress proxy<br/>public 80/443 only]
    P --> WEB[(Articles and<br/>search results)]
    COL --> F[Read-only feed lookups]
    COL --> EI[Evidence intake<br/>hash on entry]
    EI --> S3[(Write-once store<br/>S3 Object Lock)]
    EI --> CL[Custody ledger<br/>hash-chained]
    API --> IOC[Indicator and ATT&CK<br/>extraction: code, not AI]
    API --> D[Drafting<br/>local model or Claude]
    D --> CHK[Citation and<br/>indicator checks]
    CHK --> C
    C -->|sign-off| EXP[Exports]
    API --> AU[(Audit log<br/>hash-chained,<br/>anchored daily)]
```

It runs on k3s on Ubuntu 24.04 VMs on a host-only Hyper-V network, installed by a PowerShell script. The cluster has five namespaces, Pod Security set to `restricted`, and network policies that deny traffic by default. One SSH bastion is the only way in, and every session is recorded with its hash in the audit log.

One choice worth explaining: the evidence store is SeaweedFS with Object Lock. MinIO's community edition stopped publishing images in October 2025, so I didn't build on it.

## Hunt templates

Before I automated any hunts, I wrote them by hand. Doing them manually first is how I knew which ones were worth turning into templates. The workbench has **40 templates**: 13 hunt behaviours for Microsoft Defender for Endpoint, the same 13 for CrowdStrike Falcon (CQL), and the same 13 plus a host-name helper for Azure Data Explorer or Sentinel over Falcon Data Replicator data. The behaviours cover suspicious logons, persistence, pre-ransomware tradecraft, data staging and exfiltration.

- Indicator values are validated by type before they go into a query. A hash must be hex of the right length, an IP must be public IPv4, and a domain must be a plain host name. That way text from a source or the model can't break out of a query string.
- Every pack passes static checks before it's served: balanced brackets, no trailing commas, correct hash lengths, no leftover placeholders, and for Defender, no unknown tables or columns. The same checks flag broken KQL in model drafts.
- The workbench never runs a query. Every pack is marked NOT YET RUN, and each run is recorded in the hunt workbook.

**Samples:** [five annotated templates](hunt-samples/), one from each behaviour group, covering all three query languages. They have been statically checked but not run against production data.

## Exports

| Export | Format | Released only after sign-off |
|---|---|---|
| Intelligence briefing | TLP 2.0 marked: bottom line, key judgements, observed activity, defanged indicators, ATT&CK techniques, recommended actions, intelligence gaps, each with source citations | Yes |
| Hunt workbook | Approved hunts with a run record for each | Yes |
| Incident record | NIST SP 800-61r3, organized by CSF 2.0 function: identification, detect, respond, recover, evidence, contacts, lessons learned, next steps | |
| Chain of custody form | NIST SP 800-86: per-item hashes and the full custody event history | |

## Verification

- 150 unit, manifest and shell-script tests pass on the main branch.
- Integration tests run against a real SeaweedFS store with Object Lock and a real PostgreSQL database.
- Gate scripts check on the running cluster that isolation holds, that the audit and custody chains verify, that deletes are refused, that access rules hold, and that egress rules hold.

## In progress

- **Sigma conversion:** turning CVE research into Sigma rules with pySigma, so detections can go to any SIEM. The code and tests are written, but it hasn't had a live run yet.
- **Wazuh link:** sending approved indicators to Wazuh. Tested against a Wazuh manager container, not merged yet.

**Stack:** Python, FastAPI, PostgreSQL, SeaweedFS, Ollama, Claude API, k3s, Hyper-V, PowerShell, pytest
