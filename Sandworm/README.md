# Sandworm (APT44) — Threat Actor Profile

**A detection-focused adversary profile**  ·  Nov 28, 2026  ·  Author: @Jessie Parker

*Classification: TLP:CLEAR — compiled from open-source intelligence for portfolio and training use.*

## Executive Summary

Sandworm is a Russian state-sponsored threat group operated by Unit 74455 of the GRU (military intelligence). In April 2024 Mandiant formally graduated the group to a named advanced persistent threat, **APT44**, consolidating a decade of overlapping activity into a single long-running actor. It is tracked in MITRE ATT&CK as **G0034** and by Microsoft as **Seashell Blizzard**.

What sets Sandworm apart from other Russian state groups is intent. Most specialize in quiet espionage; Sandworm is a full-spectrum sabotage unit whose purpose is to disrupt, destroy and destabilize in support of Russian strategic objectives. It is the pioneer of grid-attacking ICS malware and the most prolific documented user of wiper malware — and it remains the only actor to have caused power outages with code, twice.

For a critical-infrastructure defender, Sandworm is the archetype of the "actually pulled the trigger" threat: an adversary that has repeatedly demonstrated both the capability and the willingness to reach from an IT foothold into operational technology and cause physical consequence. This profile covers attribution, targeting, the attack lifecycle, tooling, notable operations, the rationale for a detection-first treatment, and concrete detection opportunities for a Sysmon/Wazuh-style stack.

## Group Overview & Attribution

| Attribute | Assessment |
| --- | --- |
| Aliases | APT44, Seashell Blizzard, Voodoo Bear, Telebots, FROZENBARENTS, BlackEnergy Group |
| Attribution | Russian GRU, Main Center for Special Technologies (GTsST), Military Unit 74455 |
| MITRE ATT&CK | G0034 |
| Active since | At least 2009 |
| Primary motivation | Sabotage, espionage and influence operations in support of Russian state goals |
| Sophistication | High — the only actor to cause malware-induced grid blackouts |

Attribution confidence is high. In October 2020 the US unsealed an indictment naming six GRU Unit 74455 officers in connection with the 2015/2016 Ukraine grid attacks, NotPetya, the Olympic Destroyer operation and other campaigns. Mandiant's 2024 graduation report ([APT44: Unearthing Sandworm](https://cloud.google.com/blog/topics/threat-intelligence/apt44-unearthing-sandworm)) consolidated the vendor-naming sprawl into one actor and documented a global espionage-plus-attack footprint.

## Targeting & Victimology

Sandworm's center of gravity is Ukraine — its energy grid, government and telecommunications — but its reach extends to NATO states and to critical infrastructure globally where Russian interests intersect. Its operations tend to track geopolitical events: grid attacks timed to winters and to the 2022 invasion, influence operations around elections, and NotPetya seeded through a Ukrainian supply chain but detonating worldwide.

The defining characteristic for defenders is that Sandworm selects targets for *disruptive effect*, not for data. When it reaches operational technology, the goal is to manipulate or destroy a physical process. That changes the defensive calculus: the worst-case outcome is not a breach of confidentiality but a loss of availability or safety in a system people depend on.

## Attack Lifecycle

Sandworm's grid operations follow a consistent pattern: an IT foothold, reconnaissance of the OT environment, a protocol-native ICS payload, and paired wipers to block recovery. The diagram describes that chain at the level of public reporting.

```mermaid
flowchart TD
    A["IT foothold — phishing / edge-device exploit / supply chain"] --> B["Credential theft & lateral movement"]
    B --> C["OT reconnaissance — protocols, device addressing, topology"]
    C --> D["ICS payload (Industroyer2) — native IEC-104 to substations"]
    C --> E["Wipers (CaddyWiper, *SHRED family) — anti-recovery"]
    D --> F["Physical impact — breakers operated, power lost"]
    E --> F
    style D stroke:#B22222,stroke-width:3px
    style F stroke:#B22222,stroke-width:3px
```

*From IT access to physical consequence — the pattern worth internalizing.*

1. **Initial Access (T1566 / T1190 / T1195.002).** Spear-phishing of energy and government networks; exploitation of internet-facing edge devices (routers, VPNs, mail servers); and software supply-chain compromise (the M.E.Doc update used to seed NotPetya; the Centreon platform). The 2025 **BadPilot** subgroup systematized n-day exploitation of exposed appliances (including ConnectWise ScreenConnect CVE-2024-1709 and Fortinet devices) for persistent global access.
2. **Execution (T1059).** Native interpreters and LOLBins — `cmd.exe`, PowerShell, `vssadmin`, `wbadmin`, `bcdedit` — for staging and anti-recovery.
3. **Persistence & Privilege Escalation (T1505.003 / T1543.003 / T1136.002).** Web shells, service creation, and the creation of domain accounts for durable, elevated access.
4. **Credential Access & Lateral Movement (T1003.001 / T1210 / T1047).** LSASS dumping (Olympic Destroyer); SMBv1 exploitation (EternalBlue/EternalRomance in NotPetya); WMI and PsExec-style execution for propagation.
5. **OT Reconnaissance & Impact (ICS: T0831 / T0827).** Industroyer/Industroyer2 issue control-direction commands over native ICS protocols to operate substation equipment directly — the malware speaks the legitimate protocol, so the equipment obeys.
6. **Destructive Impact (T1485 / T1561).** Wipers destroy workstations and block recovery — MBR/MFT destruction (NotPetya, KillDisk) and the CaddyWiper / ORCSHRED / SOLOSHRED / AWFULSHRED family deployed alongside Industroyer2.

## Malware & Tooling Arsenal

| Tool | Type | Role in the chain |
| --- | --- | --- |
| BlackEnergy3 | Modular malware | IT access & staging for the 2015 grid attack |
| Industroyer / CRASHOVERRIDE | ICS attack framework | First malware built to attack grid equipment; native ICS protocols (2016) |
| Industroyer2 | ICS attack malware | Hard-coded IEC-104 to specific substation devices (2022) |
| KillDisk | Wiper | Anti-recovery in the 2015 grid attack |
| NotPetya (ExPetr) | Wiper-as-ransomware | MBR/MFT destruction; ~$10B global damage (2017) |
| Olympic Destroyer | Wiper | Destructive attack on the 2018 Winter Olympics; false-flag artifacts |
| CaddyWiper | Wiper | Paired with Industroyer2 to cover tracks and block recovery (2022) |
| ORCSHRED / SOLOSHRED / AWFULSHRED | Linux/Solaris wipers | Destructive payloads in the 2022 energy-provider attack |

## Notable Campaigns

| Period | Operation | Notable detail |
| --- | --- | --- |
| Dec 2015 | Ukraine grid blackout #1 | BlackEnergy3 + KillDisk; breakers opened manually; ~230,000 without power — first outage ever caused by a cyberattack |
| Dec 2016 | Ukraine grid blackout #2 / Industroyer | First malware framework built to attack grid equipment |
| Jun 2017 | NotPetya | Wiper via the M.E.Doc supply chain; ~$10B in global damage |
| Feb 2018 | Olympic Destroyer | Disruptive wiper vs. the Pyeongchang Olympics; deliberate false-flag misattribution |
| Apr 2022 | Industroyer2 | Third blackout attempt during the invasion; paired with CaddyWiper and the *SHRED family; thwarted by CERT-UA/ESET |
| Oct 2022 | Power-facility disruption | OT attack timed to coincide with missile strikes |
| 2025 | BadPilot subgroup | Multi-year initial-access campaign exploiting n-day edge vulnerabilities for persistent global access |

## Adversary Emulation — Scope & Rationale

Other profiles in this series pair a lab-scoped emulation playbook with the detection section. **This report deliberately does not**, and that choice is itself worth stating.

Sandworm's defining capabilities are destructive: ICS malware that issues native IEC-104 commands to substation equipment, and wipers built to make recovery harder. Unlike a commodity-RAT phishing chain — which reproduces cleanly in a lab with benign stand-ins — the parts of Sandworm worth emulating *are* the dangerous parts. A step-by-step playbook for driving grid protocols or executing destructive payloads offers more uplift to an attacker than value to a defender, whatever the lab framing. For a destructive critical-infrastructure actor, that is a line worth holding.

The defensive half is where the value is, and it is fully developed below. Where you do want to validate these detections safely, exercise the *behavior*, not the payload: use published, benign atomic tests for the enterprise-side techniques (inhibit-recovery commands, scheduled-task creation, credential access) in an isolated range, and validate OT detections with protocol traffic from a dedicated ICS test harness — never against production or internet-reachable equipment.

## Detection & Hunting Opportunities (Purple / Blue)

Sandworm's destructive stages are loud — if you are logging for them. Detection concentrates on the pre-wipe staging, the execution mechanism, the destructive behavior itself, and OT-protocol anomalies. Rules are Sigma-style pseudocode; adapt field names to your stack.

### Inhibit System Recovery (pre-wipe staging)

Use of `vssadmin`, `wbadmin` and `bcdedit` to delete shadow copies and disable recovery — a near-universal precursor to a wipe. **Source:** process creation with command line (Event ID 4688 / Sysmon 1).

```yaml
title: Inhibit System Recovery Commands
logsource: { category: process_creation, product: windows }
detection:
  sel_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains: 'delete shadows'
  sel_bcdedit:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains:
      - 'recoveryenabled no'
      - 'bootstatuspolicy ignoreallfailures'
  sel_wbadmin:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains: 'delete catalog'
  condition: 1 of sel_*
level: high
```

### Scheduled-Task Execution from Unusual Paths

Industroyer2 was launched via a scheduled task. Hunt for task registration that runs binaries from temp, public or ProgramData directories. **Source:** Event ID 4698; TaskScheduler/Operational.

```
// Scheduled tasks executing from suspicious paths (last 7 days)
EventID == 4698
| where TaskContent has_any ("\\Temp\\", "\\Users\\Public\\", "\\ProgramData\\")
| project TimeCreated, Computer, TaskName, Account, TaskContent
```

### Destructive / Wiper Behavior

Wipers open raw handles to physical drives and perform mass file overwrites. Flag non-system processes acquiring handles to physical drives, and abnormal file-modification volume per host. **Source:** Sysmon 1 + file events; EDR raw-disk telemetry.

```
// Non-system processes opening raw physical-disk handles
DeviceEvents / Sysmon
| where FileName has "\\\\.\\PhysicalDrive"
| where InitiatingProcessFolderPath !startswith "C:\\Windows\\System32"
```

### OT Protocol Anomalies (IEC-104)

Industroyer/Industroyer2 issue control-direction commands over IEC 60870-5-104 (TCP 2404). On the OT network, baseline the legitimate master/outstation pairs and alert on any unexpected source issuing control commands or an unscheduled General Interrogation. **Source:** OT-aware network monitoring with IEC-104 dissection (Zeek + ICS parser, Dragos, Nozomi) — a network detection, not a Windows rule.

- Watch for: new TCP/2404 sessions from unauthorized hosts; control-direction command messages from a non-master; interrogation or clock-sync traffic outside the maintenance baseline.

> **Log sources to enable:** command-line process auditing (4688 with command line), Sysmon (IDs 1/11/13), the TaskScheduler operational log, OT network monitoring with IEC-104 DPI, and offline, tested backups validated against a wiper scenario.

## ATT&CK Technique Matrix

| Tactic | Technique (ID) | How Sandworm uses it |
| --- | --- | --- |
| Initial Access | Phishing (T1566) | Spear-phishing of energy & government networks |
| Initial Access | Exploit Public-Facing App (T1190) | Edge devices, routers, VPNs (BadPilot n-day) |
| Initial Access | Supply Chain Compromise (T1195.002) | M.E.Doc / NotPetya; Centreon |
| Execution | Command & Scripting (T1059) | cmd, PowerShell, vssadmin, wbadmin, bcdedit |
| Persistence | Web Shell (T1505.003) | Server-side persistence |
| Persistence | Windows Service (T1543.003) | Service-based persistence |
| Priv. Escalation | Create Account: Domain (T1136.002) | Durable elevated access |
| Credential Access | LSASS Memory (T1003.001) | Credential dumping (Olympic Destroyer) |
| Lateral Movement | Exploit Remote Services (T1210) | EternalBlue/EternalRomance via SMBv1 |
| Lateral Movement | WMI (T1047) | Propagation (NotPetya) |
| Impact | Data Destruction (T1485) | Wipers (CaddyWiper, *SHRED family) |
| Impact | Disk Wipe (T1561) | MBR/MFT destruction (NotPetya, KillDisk) |
| Impact (ICS) | Manipulation of Control (T0831) | Operate substation equipment (Industroyer2) |
| Impact (ICS) | Loss of Control (T0827) | Denial of control over OT processes |

## Assessment, Mitigations & References

**Outlook.** Sandworm/APT44 is the high-water mark of destructive cyber capability aimed at critical infrastructure. Its decade-long willingness to cause real-world, physical harm makes it the benchmark against which grid-defense programs should model their worst case. Its tooling is modular and re-targetable — Industroyer2 can be adapted to other ICS protocols — and its reach is global, so no critical-infrastructure operator should treat the threat as geographically contained.

**Prioritized mitigations.**

1. Segment IT from OT with enforced, monitored boundaries (Purdue-model zoning); treat any IT→OT traversal as a high-fidelity alert.
2. Harden and monitor the edge — patch internet-facing appliances aggressively; Sandworm's modern initial access leans on n-day edge exploitation.
3. Baseline OT protocol traffic; deploy OT-aware monitoring with IEC-104/61850/Modbus DPI and alert on unexpected command sources.
4. Prefer behavioral detection over IOC matching — hunt scheduled-task creation, service installs and vssadmin/wbadmin use.
5. Plan for destructive recovery: maintain offline, tested backups of HMIs and engineering workstations; assume wipers target the recovery path itself.
6. Enforce phishing-resistant MFA and least-privilege domain accounts.

**References.**

1. Mandiant — [APT44: Unearthing Sandworm](https://cloud.google.com/blog/topics/threat-intelligence/apt44-unearthing-sandworm) (April 2024)
2. ESET / CERT-UA — [Industroyer2: Industroyer reloaded](https://www.welivesecurity.com/2022/04/12/industroyer2-industroyer-reloaded/) (April 2022)
3. Dragos — CRASHOVERRIDE: Analysis of the Threat to Electric Grid Operations (2017)
4. CISA / NSA / FBI — joint advisories on Russian state-sponsored cyber activity
5. US Department of Justice — 2020 indictment of six GRU Unit 74455 officers
6. MITRE ATT&CK — [Sandworm Team (G0034)](https://attack.mitre.org/groups/G0034/)

*Prepared as an open-source intelligence portfolio piece. All techniques are drawn from the public vendor, government and court reporting cited above.*
