# Helm-Packaged Threat Intel Workbench

**Status: Built, not yet deployed.** 185 automated tests pass. It hasn't been installed on a live cluster or connected to live OpenCTI, MISP or SIEM instances yet.

This is the [workbench](../threat-intel-dfir-workbench/) packaged to run on a company Kubernetes cluster that already has a threat intel platform. An analyst opens a case for an indicator, CVE or campaign. The workbench researches it, saves every source under chain of custody, checks it against OpenCTI, MISP and public feeds, and drafts a cited briefing, hunts and Sigma rules. Nothing leaves until an analyst signs off.

## Integrations

| Integration | What it does |
|---|---|
| OpenCTI, both ways | Looks up observables, indicators and reports during research. Publishes each signed-off case as a TLP-marked OpenCTI report with STIX-pattern indicators, CVEs and ATT&CK techniques. Reports tagged with a set label open a case automatically. |
| MISP | Attribute lookups |
| SIEM forwarding | Sends the audit log and approved indicators over syslog/TLS (RFC 5424), TCP JSON lines, HTTP NDJSON or Splunk HEC, with a TLP limit per destination |
| Single sign-on | An oauth2-proxy sidecar works with any OIDC identity provider, and roles come from IdP groups. A local password plus TOTP is still an option. |
| Internal CA | Trusts a company certificate authority for every outbound connection |

## Deployment design

```mermaid
flowchart TB
    subgraph NS[Workbench namespace: default-deny network policies]
      UI[Console + oauth2-proxy] --> API[Core API]
      API --> PG[(PostgreSQL<br/>3 databases, 3 users)]
      API --> EV[(Evidence store<br/>Object Lock)]
      API --> LLM[Local model]
      API --> SQ[Egress proxy<br/>refuses private ranges]
    end
    IDP[Company OIDC IdP] --> UI
    API <--> OCTI[OpenCTI]
    API --> MISP[MISP]
    API --> SIEM[SIEM]
    SQ --> CORP[Corporate proxy / internet]
```

- Every pod runs as non-root with a read-only root filesystem and no service account token.
- Network policies deny traffic by default, with one allow-list per component.
- PostgreSQL, the evidence store and the local model come bundled, and each can point at an existing service instead.
- Service tokens are generated at install and kept on upgrade, or can be supplied for GitOps (Argo CD).

## Verification

- 185 tests pass (6 integration tests are skipped because they need a live store and database). They cover the OpenCTI client, publisher and intake against a fake GraphQL server, plus MISP, every SIEM output, SSO, and the rendered chart.
- `helm lint` and `kubeconform -strict` (Kubernetes 1.30) report no errors.
- The bundled database setup script has been run against a real PostgreSQL.
- **Not yet done:** a live install, and live OpenCTI, MISP or SIEM connections.

**Stack:** Python, Helm, Kubernetes, PostgreSQL, SeaweedFS, oauth2-proxy, Squid, Ollama
