// Platform: CrowdStrike Falcon event search (CQL)
// Looks for: Source IPs with 10+ failed logons against a host followed by at least one success.
// Usual false positives: Users fighting an expired password, misconfigured service accounts, vulnerability scanners.
// MITRE ATT&CK: T1110 Brute Force
// Note: Raise the failure threshold for internet-facing hosts.
// Status: statically linted (brackets, arrays, hash lengths, schema for Defender); not run against production telemetry. Run on a short window first.

#event_simpleName=/^(UserLogonFailed2|UserLogon)$/
| RemoteAddressIP4=*
| case {
    #event_simpleName=UserLogonFailed2 | Outcome:="Fail";
    * | Outcome:="Success" }
| Fail := if(Outcome=="Fail", then=1, else=0)
| Success := if(Outcome=="Success", then=1, else=0)
| groupBy([aid, RemoteAddressIP4],
    function=[sum(Fail, as=Failures), sum(Success, as=Successes),
              count(UserName, distinct=true, as=DistinctUsers),
              min(@timestamp, as=First), max(@timestamp, as=Last),
              collect([ComputerName, UserName, LogonType], limit=10)])
| Failures >= 10
| Successes > 0
| formatTime("%Y-%m-%d %H:%M:%S", field=First, as=FirstSeen, timezone="UTC")
| formatTime("%Y-%m-%d %H:%M:%S", field=Last, as=LastSeen, timezone="UTC")
| drop([First, Last])
| sort(Failures, order=desc, limit=200)
