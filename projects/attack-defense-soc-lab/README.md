# Attack-and-Defense SOC Lab

**Status: Built.** Each of the three scenarios has custom Wazuh detection rules, and each rule has been tested by running the attack.

The lab is a private network where I run an attack from Kali and then investigate it from the defender's side, using the same kind of alerts and logs I work with in a SOC.

## Layout

```mermaid
flowchart LR
    K[Kali attacker] -->|attack traffic| T1[IIS web server]
    K --> T2[PHP web app]
    K --> T3[Unpatched Windows host<br/>SMBv1]
    T1 & T2 & T3 -->|agent logs| W[Wazuh SIEM<br/>custom rules]
    Z[Zeek network sensor] -->|network logs| W
    W --> D[Wazuh dashboard]
```

## Scenarios

| # | Scenario | What happens | ATT&CK |
|---|---|---|---|
| 1 | IIS web shell | A web shell is planted on an IIS server and used to run commands | T1190, T1505.003 |
| 2 | PHP web-to-shell | A flaw in a PHP web app leads to command execution and a shell | T1190, T1505.003, T1059 |
| 3 | EternalBlue | MS17-010 SMBv1 exploitation of an unpatched Windows host | T1210 |

## Detection

Wazuh collects host logs from the targets, and Zeek watches the network. Each scenario has its own custom Wazuh rules, and I tested each rule by running the attack and confirming it fired.

<!-- Rule files go in detections/ once copied from the lab. -->

**Stack:** Kali Linux, Wazuh, Zeek, IIS, PHP, Windows
