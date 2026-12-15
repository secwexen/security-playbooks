# Lateral Movement Hunting Hypotheses

## 1. Purpose

This document defines threat hunting hypotheses for identifying potential lateral movement activity within an environment.

The objective is to detect suspicious attempts to move between systems, access remote resources, execute commands remotely, or expand access across the network.

The investigation focuses on identifying unusual authentication patterns, remote execution activity, administrative access, and suspicious communication between internal systems.

## 2. Scope

This hypothesis covers potential lateral movement activity involving:

- Remote service execution.
- Remote desktop connections.
- Windows administrative shares.
- Remote authentication activity.
- Internal network connections.
- Remote command execution.
- Abuse of legitimate administrative tools.
- Movement between servers, workstations, and other network assets.

The investigation should consider both compromised credentials and legitimate accounts used for unauthorized purposes.

## 3. Hunting Hypotheses

The following hypotheses guide the investigation:

1. An attacker may use compromised credentials to authenticate to multiple internal systems.
2. Unusual remote service creation may indicate unauthorized remote execution.
3. Unexpected RDP connections may indicate movement between workstations or servers.
4. Administrative shares may be abused to transfer tools or access remote files.
5. Remote management utilities may be used to execute commands on other systems.
6. Unusual authentication relationships between systems may indicate lateral movement.
7. A compromised host may initiate connections to systems it does not normally communicate with.

These hypotheses must be evaluated against available telemetry and environmental context.

## 4. MITRE ATT&CK Mapping

Relevant MITRE ATT&CK techniques include:

| Technique                             | Technique ID | Description                                                                |
| ------------------------------------- | ------------ | -------------------------------------------------------------------------- |
| Remote Services                       | T1021        | Using remote services to access and move between systems.                  |
| Remote Desktop Protocol               | T1021.001    | Using RDP for remote system access.                                        |
| SMB/Windows Admin Shares              | T1021.002    | Using SMB and administrative shares for lateral movement.                  |
| Distributed Component Object Model    | T1021.003    | Using DCOM to interact with remote systems.                                |
| SSH                                   | T1021.004    | Using SSH for remote system access.                                        |
| VNC                                   | T1021.005    | Using VNC for remote access.                                               |
| Windows Remote Management             | T1021.006    | Using WinRM for remote management and access.                              |
| Cloud Services                        | T1021.007    | Using cloud services for remote access.                                    |
| Direct Cloud VM Connections           | T1021.008    | Using direct connections to cloud virtual machines.                        |
| Remote Service Session Hijacking      | T1563        | Hijacking existing remote service sessions.                                |
| SSH Hijacking                         | T1563.001    | Hijacking existing SSH sessions.                                           |
| RDP Hijacking                         | T1563.002    | Hijacking existing RDP sessions.                                           |
| Lateral Tool Transfer                 | T1570        | Transferring tools or files between systems.                               |
| Exploitation of Remote Services       | T1210        | Exploiting remote services to gain access to other systems.                |
| Use Alternate Authentication Material | T1550        | Using alternative authentication material to access systems.               |
| Pass the Hash                         | T1550.002    | Using stolen password hashes for authentication.                           |
| Pass the Ticket                       | T1550.003    | Using Kerberos tickets for authentication.                                 |
| Windows Management Instrumentation    | T1047        | Abusing WMI to execute commands and interact with local or remote systems. |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

The investigation may use the following telemetry sources:

- Windows Security Event Logs.
- Windows System Event Logs.
- Windows PowerShell logs.
- Sysmon process creation events.
- Sysmon network connection events.
- Authentication and logon records.
- Remote Desktop connection logs.
- SMB access and file-sharing logs.
- Windows service creation events.
- Endpoint Detection and Response telemetry.
- Firewall and network traffic logs.
- VPN authentication records.
- Identity provider authentication logs.
- Cloud audit logs, where applicable.

Relevant Windows Security Event IDs may include:

| Event ID | Description                                 |
| -------- | ------------------------------------------- |
| 4624     | Successful account logon.                   |
| 4625     | Failed account logon.                       |
| 4648     | Logon using explicit credentials.           |
| 4672     | Special privileges assigned to a new logon. |
| 4697     | Service installation.                       |
| 4768     | Kerberos authentication ticket requested.   |
| 4769     | Kerberos service ticket requested.          |
| 4776     | NTLM credential validation.                 |
| 5140     | Network share accessed.                     |
| 5145     | Network share object access checked.        |
| 7045     | New service installed.                      |

Event availability and interpretation depend on audit policy, operating system configuration, and telemetry collection settings.

## 6. Investigation Objectives

The investigation should determine:

- Whether authentication activity is consistent with normal user behavior.
- Whether a host is accessing unusual internal systems.
- Whether remote services are being used unexpectedly.
- Whether administrative shares are accessed suspiciously.
- Whether remote execution tools are being abused.
- Whether credentials may have been compromised.
- Whether activity indicates movement from an initially compromised system.
- Whether additional systems require investigation.

The investigation should establish the source, destination, account, activity, and timeline of suspicious events.

## 7. Investigation Procedure

### Step 1 - Identify Suspicious Authentication Activity

Review authentication events for unusual access patterns.

Investigate:

- Accounts authenticating to multiple systems unexpectedly.
- Logons from unusual source addresses.
- Unusual interactive or network logon activity.
- Repeated authentication failures followed by successful logons.
- Privileged accounts accessing systems outside their normal scope.

Correlate authentication activity with known user roles and administrative responsibilities.

### Step 2 - Analyze Remote Access Activity

Investigate remote access protocols and services.

Review:

- RDP connections between internal systems.
- SMB and administrative share access.
- WinRM and SSH activity.
- Remote management connections.
- Unexpected remote service sessions.

Determine whether the activity is consistent with approved administrative operations.

### Step 3 - Investigate Remote Execution

Identify processes and services associated with remote execution.

Review:

- New service creation.
- Remote process execution.
- WMI activity.
- PowerShell remoting.
- PsExec-like execution patterns.
- Unusual parent-child process relationships.

Correlate process activity with authentication events and network connections.

### Step 4 - Correlate Source and Destination Systems

Establish relationships between systems involved in suspicious activity.

Review:

- Source and destination hostnames.
- Internal IP addresses.
- User and service accounts.
- Authentication timestamps.
- Network connection patterns.
- Process execution timelines.

Determine whether the observed access relationships are expected for the environment.

### Step 5 - Assess Potential Compromise and Scope

Evaluate whether suspicious lateral movement activity is associated with a compromised account or endpoint.

Investigate:

- Evidence of credential theft.
- Suspicious privileged account usage.
- Unusual access to sensitive systems.
- Repeated movement across multiple hosts.
- Related persistence or execution activity.
- Additional systems potentially affected.

Preserve relevant evidence and correlate findings with other security alerts.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized remote administration, approved access, or expected system communication.
- **Suspicious:** Unusual authentication or remote access activity exists, but malicious lateral movement is not established.
- **Malicious:** Evidence supports unauthorized remote access, remote execution, or movement between compromised systems.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. Related Detection Rules

Relevant detection coverage may include rules identifying:

- Suspicious RDP connections.
- Unusual SMB and administrative share access.
- Remote service creation.
- Suspicious WMI execution.
- Abnormal PowerShell remoting.
- Pass-the-Hash activity.
- Pass-the-Ticket activity.
- Unusual privileged authentication.
- Remote execution from compromised endpoints.

Detection references should be linked to existing repository rules when a direct mapping has been verified.

## 9. Related Threat Hunting Queries

Relevant hunting queries may include:

- Unusual authentication across multiple hosts.
- Remote service creation events.
- Suspicious RDP connection patterns.
- SMB administrative share access.
- WMI-based remote execution.
- Unusual privileged account activity.
- Internal network connections between uncommon host pairs.

Query implementations may be maintained under:

- `threat-hunting/queries/kql/`
- `threat-hunting/queries/spl/`
- `threat-hunting/queries/elastic/`

Query references should be added when their actual coverage has been verified.

## 10. Related Playbooks

Relevant playbook references include:

- `playbooks/response/lateral-movement-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/persistence-removal-response.md`

These playbooks provide investigation and response guidance when lateral movement is associated with account compromise, endpoint compromise, or persistence.

## 11. Investigation Considerations

Analysts should consider the following limitations:

- Legitimate administrators may access multiple systems.
- Service accounts may generate repeated authentication events.
- Vulnerability scanners and management tools may produce unusual network activity.
- Remote management software may generate behavior resembling lateral movement.
- Missing audit events may limit investigation visibility.
- Shared infrastructure may create unusual but legitimate access patterns.

A single authentication event or remote connection should not independently establish malicious lateral movement.

Findings should be evaluated using multiple telemetry sources and environmental context.
