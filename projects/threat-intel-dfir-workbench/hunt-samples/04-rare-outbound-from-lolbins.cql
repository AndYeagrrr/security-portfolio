// Platform: CrowdStrike Falcon event search (CQL)
// Looks for: Public-IP connections made by scripting engines and LOLBins (PowerShell, certutil, bitsadmin, mshta, rundll32...), kept only where three or fewer hosts talk to that destination.
// Usual false positives: Update checks from admin scripts, monitoring agents that shell out to PowerShell.
// MITRE ATT&CK: T1105 Ingress Tool Transfer · T1218 System Binary Proxy Execution · T1071 Application Layer Protocol
// Note: Rarity is per destination and port, so one noisy script won't hide a new beacon.
// Status: statically linted (brackets, arrays, hash lengths, schema for Defender); not run against production telemetry. Run on a short window first.

#event_simpleName=NetworkConnectIP4
| cidr(RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"], negate=true)
| join({#event_simpleName=ProcessRollup2 ImageFileName=/\\(powershell|pwsh|cmd|certutil|bitsadmin|curl|wget|mshta|rundll32|regsvr32|wscript|cscript|msbuild|installutil)\.exe$/i},
    field=[aid, ContextProcessId], key=[aid, TargetProcessId],
    include=[ImageFileName, CommandLine])
| groupBy([RemoteAddressIP4, RemotePort, ImageFileName],
    function=[count(as=Connections), count(aid, distinct=true, as=Hosts),
              min(@timestamp, as=First), max(@timestamp, as=Last),
              collect([ComputerName], limit=5), selectLast(CommandLine)])
| Hosts <= 3
| formatTime("%Y-%m-%d %H:%M:%S", field=First, as=FirstSeen, timezone="UTC")
| formatTime("%Y-%m-%d %H:%M:%S", field=Last, as=LastSeen, timezone="UTC")
| drop([First, Last])
| sort(Connections, order=desc, limit=500)
