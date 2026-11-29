# Volt Typhoon (G1017) — Threat Actor Profile

**A detection-focused adversary profile**  ·  Nov 28, 2026  ·  Author: @Jessie Parker

*Classification: TLP:CLEAR — compiled from open-source intelligence for portfolio and training use.*

## Executive Summary

Volt Typhoon is a People's Republic of China (PRC) state-sponsored threat group that has compromised the IT networks of US critical infrastructure — confirmed by CISA, NSA and FBI across the communications, energy, transportation, and water/wastewater sectors. It is tracked in MITRE ATT&CK as **G1017** and under numerous vendor names including **Vanguard Panda**, **BRONZE SILHOUETTE**, **Voltzite** (Dragos) and **Insidious Taurus** (Microsoft).

What makes Volt Typhoon distinct — and alarming — is its objective. Its targeting and behavior are not consistent with traditional espionage. US agencies assess with high confidence that the group is **pre-positioning** on IT networks to enable the disruption or destruction of operational technology during a major crisis or conflict with the United States. FBI Director Christopher Wray described the activity as "the defining threat of our generation," aimed at disrupting the US military's ability to mobilize.

If Sandworm is the actor that has pulled the trigger, Volt Typhoon is the actor quietly loading the weapon. It steals almost nothing, plants almost nothing, and simply lives inside the network — blending into normal administrative activity, waiting. For defenders, that stealth is the whole challenge: there is often no malware to find and no exfiltration to catch. This profile covers attribution, targeting, the living-off-the-land tradecraft, the FBI disruptions, the rationale for a detection-first treatment, and concrete detection opportunities.

## Group Overview & Attribution

| Attribute | Assessment |
| --- | --- |
| Aliases | Vanguard Panda, BRONZE SILHOUETTE, Dev-0391, UNC3236, Voltzite, Insidious Taurus |
| Attribution | People's Republic of China (PRC), state-sponsored |
| MITRE ATT&CK | G1017 |
| Active since | At least mid-2021 |
| Primary motivation | Pre-positioning for disruptive/destructive attacks on US critical infrastructure |
| Sophistication | High operational discipline; near-zero malware footprint |

Attribution to PRC state sponsorship is assessed with high confidence by the US and allied (Five Eyes) authoring agencies. The central public reference is the February 2024 joint advisory [AA24-038A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a), which documented confirmed compromises and the group's living-off-the-land tradecraft, drawn from US incident-response activity.

## Targeting & Victimology

Volt Typhoon's confirmed targets are US critical infrastructure in the Communications, Energy, Transportation, and Water & Wastewater sectors — including Guam and other non-continental US locations. The choice of targets is the attribution signal: there is no data-theft pattern consistent with espionage. Instead, the footholds sit on IT networks positioned to enable lateral movement toward operational technology.

US agencies have documented dwell times of as long as **five years** inside some victim environments — patience that is itself an indicator of strategic, rather than opportunistic, intent. The targeting of Guam and Pacific-relevant infrastructure is consistent with an interest in disrupting US military mobilization in a Pacific contingency.

## Attack Lifecycle

Volt Typhoon's hallmark is that it does not rely on malware. It abuses built-in tools already present on victim systems, which lets it blend into legitimate activity and leave little in default logging.

```mermaid
flowchart TD
    A["Exploit internet-facing edge device"] --> B["Harvest creds stored on the appliance"]
    B --> C["NTDS.dit theft via VSS (vssadmin / ntdsutil)"]
    C --> D["Native-tool discovery (wmic, netsh, PowerShell)"]
    D --> E["Covert C2 via compromised SOHO routers (KV-botnet)"]
    E --> F["Pre-positioned — lateral movement toward OT (objective)"]
    style F stroke:#C77D0A,stroke-width:3px
```

*Every box is a legitimate built-in tool or a compromised consumer device — there is almost no malware in the chain.*

1. **Initial Access (T1190 / T1078).** Exploitation of internet-facing appliances and edge devices; in some cases, credentials recovered from a public-facing network appliance.
2. **Credential Access (T1003.003).** Theft of **NTDS.dit** — the Active Directory credential database — via Volume Shadow Copy (`vssadmin`) and `ntdsutil`, working from a shadow copy to bypass file locks.
3. **Discovery (T1082 / T1016 / T1047).** Environment mapping with native utilities (`wmic`, `netsh`, PowerShell); security event logs extracted to `.dat` files to study the environment while minimizing footprint.
4. **Defense Evasion (T1070 / T1218).** Living-off-the-land — abuse of signed, built-in binaries; indicator removal; deliberate minimization of the logging footprint.
5. **Command & Control (T1090.003).** Traffic routed through compromised **SOHO routers** (end-of-life Cisco, Netgear, Fortinet, DrayTek) so it appears to originate from a local ISP in the victim's own geography — the "KV-botnet."
6. **Objective (T1021).** Pre-positioned access toward OT-adjacent assets, held for a future contingency rather than exploited immediately.

## Malware & Tooling Arsenal

Volt Typhoon's "arsenal" is notable mostly for what isn't in it. The group leans on native Windows tooling and compromised consumer hardware rather than custom malware.

| Tool | Type | Role in the chain |
| --- | --- | --- |
| vssadmin / ntdsutil | Native Windows | NTDS.dit extraction via shadow copy |
| wmic / netsh / PowerShell | Native Windows | Discovery, port-proxy relays, scripted actions |
| netsh portproxy | Native Windows | Signature relay for the SOHO pivot |
| wevtutil / Get-WinEvent | Native Windows | Security-log harvesting to `.dat` files |
| KV-botnet | Compromised SOHO routers | Covert C2 obfuscation via local-ISP egress |
| Self-signed TLS certs | Infrastructure | Covert routing in the rebuilt (JDYFJ) botnet cluster |

## Notable Campaigns

| Period | Event | Notable detail |
| --- | --- | --- |
| Mid-2021 onward | Initial compromises | Pre-positioning across US critical-infrastructure IT networks begins |
| May 2023 | First public disclosure | NSA/CISA joint advisory on PRC LOTL activity |
| Feb 2024 | AA24-038A | Confirmed compromises across four sectors; five-year dwell documented |
| Jan 2024 | KV-botnet takedown | FBI court-authorized operation wiped malware from hundreds of EoL US routers; Lumen null-routed the infrastructure |
| 2024 | Rebuild attempt | Volt Typhoon scanned for new devices within days; largely foiled under sustained null-routing |
| 2025–2026 | Resurgence (JDYFJ) | SecurityScorecard tracked the botnet re-emerging with the same core infrastructure, self-signed certs and non-standard ports |

## Adversary Emulation — Scope & Rationale

Other profiles in this series pair a lab-scoped emulation playbook with the detection section. **This report keeps the focus on detection.**

Volt Typhoon's danger is not a novel payload — every technique it uses is a legitimate built-in tool. Its danger is strategic: patient, stealthy pre-positioning inside critical infrastructure for disruption during a future crisis. The individual enterprise techniques (NTDS.dit access, `netsh` port-proxy, native-tool discovery) already exist as benign, lab-scoped atomic tests, and validating your detections against those public tests in an isolated range is the right way to exercise this profile.

What this report deliberately does not do is assemble those steps into an operational playbook for persistent stealth access to infrastructure networks — for a critical-infrastructure actor, that reads as a how-to more than a lab exercise, whatever the framing. Validate the detections below against the published atomic tests for each technique, in an isolated range with command-line, PowerShell and WMI logging turned on — which, as the detection section stresses, is the precondition for seeing any of it.

## Detection & Hunting Opportunities (Purple / Blue)

Because Volt Typhoon leaves almost no malware, detection is entirely about catching the abuse of native tools — which makes the right logging the precondition for everything else. Rules are Sigma-style pseudocode; adapt field names to your stack.

### NTDS.dit Theft via Shadow Copy

`ntdsutil` Install-From-Media ("create full"), or a `vssadmin` shadow copy followed by access to `ntds.dit` — either extracts the entire Active Directory credential database. **Source:** process creation with command line (4688 / Sysmon 1); VSS shadow-created events.

```yaml
title: NTDS.dit Extraction via ntdsutil / VSS
logsource: { category: process_creation, product: windows }
detection:
  sel_ntdsutil:
    Image|endswith: '\ntdsutil.exe'
    CommandLine|contains|all:
      - 'ac i ntds'
      - 'create full'
  sel_vss_copy:
    CommandLine|contains: 'HarddiskVolumeShadowCopy'
    CommandLine|contains: 'ntds.dit'
  condition: 1 of sel_*
level: critical
```

### netsh Port Proxy (the SOHO-pivot hallmark)

`netsh interface portproxy add` — Volt Typhoon's signature relay technique, also visible as a registry write under the PortProxy service key. **Source:** process creation (4688 / Sysmon 1); registry monitoring (Sysmon 13).

```yaml
title: netsh Port Proxy Configuration
logsource: { category: process_creation, product: windows }
detection:
  selection:
    Image|endswith: '\netsh.exe'
    CommandLine|contains|all:
      - 'portproxy'
      - 'add'
  condition: selection
level: high
```

**Fleet hunt** — sweep every host for existing portproxy entries (persistence often predates your logging):

```
reg query "HKLM\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp"
```

### Security Event-Log Harvesting

Volt Typhoon exports security logs to `.dat` files for offline study. Watch for `wevtutil epl` or PowerShell `Get-WinEvent` writing to `.dat`. **Source:** process creation (4688 / Sysmon 1); PowerShell script-block logging (4104).

```yaml
title: Security Log Export to .dat
logsource: { category: process_creation, product: windows }
detection:
  sel_wevtutil:
    Image|endswith: '\wevtutil.exe'
    CommandLine|contains: 'epl'
    CommandLine|contains: '.dat'
  sel_ps:
    CommandLine|contains|all: ['Get-WinEvent', '.dat']
  condition: 1 of sel_*
level: medium
```

### Rare-Tool Behavioral Anomaly

The strongest Volt Typhoon signal isn't any single command — it's a native tool (`ntdsutil`, `wmic`, `netsh`) run by an account or on a host where it normally never appears. Baseline legitimate usage, then alert on deviation. **Source:** centralized 4688 / Sysmon 1 feeding UEBA / anomaly analytics.

```
// ntdsutil / netsh by unusual accounts (last 30 days)
process_creation
| where Image has_any ("ntdsutil.exe","netsh.exe","wmic.exe")
| summarize count() by Account, Computer, Image
| where Account !in (known_admin_accounts)
```

> **Log sources to enable (the precondition for all of the above):** command-line process auditing (4688 with command line), PowerShell script-block logging (4104), WMI-Activity/Operational, registry auditing on the PortProxy key, and centralized retention long enough to look back months — Volt Typhoon's dwell time is measured in years.

## ATT&CK Technique Matrix

| Tactic | Technique (ID) | How Volt Typhoon uses it |
| --- | --- | --- |
| Reconnaissance | Gather Victim Network Info (T1590) | Extensive pre-compromise recon |
| Initial Access | Exploit Public-Facing App (T1190) | Internet-facing edge appliances |
| Initial Access | Valid Accounts (T1078) | Credentials stored on public-facing devices |
| Execution | PowerShell (T1059.001) | Discovery and scripted actions |
| Execution | WMI (T1047) | Native-tool discovery |
| Credential Access | NTDS (T1003.003) | NTDS.dit via Volume Shadow Copy |
| Discovery | System/Network Config (T1082 / T1016) | Native-tool environment mapping |
| Collection | Data from Local System (T1005) | Security event-log extraction to .dat |
| Defense Evasion | Indicator Removal (T1070) | Minimize logging footprint |
| Defense Evasion | System Binary Proxy (T1218) | LOTL abuse of signed built-ins |
| Command & Control | Multi-hop Proxy (T1090.003) | Compromised SOHO routers (KV-botnet) |
| Lateral Movement | Remote Services (T1021) | Movement toward OT-adjacent assets (objective) |

## Assessment, Mitigations & References

**Outlook.** Volt Typhoon inverts the usual threat model: no ransom note, no data dump, no destructive payload to recover from — only quiet, patient access held against a future contingency. Its resilience through repeated FBI disruption, and its focus on infrastructure that would matter in a Pacific conflict, make it a priority for every critical-infrastructure defender, particularly in communications, energy, water and transportation. The correct posture is to assume pre-positioning may already have occurred and to hunt for living-off-the-land behavior accordingly.

**Prioritized mitigations.**

1. Make logging the precondition — enable and centralize command-line, PowerShell script-block and WMI logging; most LOTL activity is invisible in default logs.
2. Detect on behavior, not IOCs — baseline normal admin activity and alert on anomalous `vssadmin`/`ntdsutil` use or unexpected `netsh` port-proxy configuration.
3. Patch and replace the edge — prioritize internet-facing appliances; replace end-of-life SOHO and network devices used for covert C2.
4. Guard the IT→OT boundary — segment and monitor it; the group's objective is lateral movement from IT toward OT.
5. Enforce phishing-resistant MFA, and never store credentials on public-facing appliances.
6. Hunt for long dwell — assume compromise and look back weeks and months; patience is the adversary's edge.

**References.**

1. CISA / NSA / FBI — [AA24-038A: PRC State-Sponsored Actors Compromise and Maintain Persistent Access to U.S. Critical Infrastructure](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a) (February 2024)
2. CISA / NSA / FBI — [Identifying and Mitigating Living Off the Land Techniques](https://www.cisa.gov/resources-tools/resources/identifying-and-mitigating-living-land-techniques) (February 2024)
3. US Department of Justice — KV-botnet takedown announcement (January 2024)
4. Lumen Black Lotus Labs — KV-botnet analysis and null-routing
5. SecurityScorecard — JDYFJ botnet resurgence reporting (2025–2026)
6. MITRE ATT&CK — [Volt Typhoon (G1017)](https://attack.mitre.org/groups/G1017/)

*Prepared as an open-source intelligence portfolio piece. All techniques are drawn from the public government and vendor reporting cited above.*
