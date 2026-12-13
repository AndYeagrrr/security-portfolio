# Hunt template samples

These are five of the workbench's 40 hunt templates. I picked one from each behaviour group and covered all three query languages. Placeholders are filled with the default settings so each query reads as written.

| File | Platform | Hunts for | ATT&CK |
|---|---|---|---|
| [01-offhours-privileged-remote-logons.kql](01-offhours-privileged-remote-logons.kql) | Defender for Endpoint | Admin and service-account remote logons at night and on weekends | T1078, T1021 |
| [02-scheduled-task-persistence.kql](02-scheduled-task-persistence.kql) | ADX / Sentinel over Falcon FDR | Scheduled tasks that run scripts, LOLBins or remote-access tools | T1053.005 |
| [03-pre-ransomware-tradecraft.kql](03-pre-ransomware-tradecraft.kql) | Defender for Endpoint | GPO staging, Defender tampering, credential dumping, shadow copy deletion | T1484.001, T1562.001, T1003, T1490, T1070.001 |
| [04-rare-outbound-from-lolbins.cql](04-rare-outbound-from-lolbins.cql) | CrowdStrike Falcon | Outbound connections from scripting engines and LOLBins to rarely-contacted IPs | T1105, T1218, T1071 |
| [05-failed-logon-burst-then-success.cql](05-failed-logon-burst-then-success.cql) | CrowdStrike Falcon | 10+ failed logons from one source, then a success | T1110 |

Each file starts with what it looks for, its usual false positives, and its ATT&CK mapping.

**Status:** statically checked, not run against production telemetry. Run each one on a short time window first, review what comes back, and tune it for the environment.
