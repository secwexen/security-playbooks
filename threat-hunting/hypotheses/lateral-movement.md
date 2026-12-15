# Lateral Movement - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Lateral Movement  
**Tactic ID:** TA0008  
**Objective:** Identify suspicious activities that may indicate an attacker is moving between systems, accounts, or network segments within an organization's environment.

Lateral movement allows attackers to expand access after obtaining an initial foothold. This activity may involve remote services, administrative protocols, stolen credentials, remote execution, or exploitation of internal systems.

Hunting should focus on unusual internal connections, unexpected remote authentication, suspicious administrative activity, remote process execution, and abnormal access between systems.

## 2. Hunting Hypothesis

An attacker who has obtained access to an organizational system may attempt to reach additional systems, compromise other accounts, and expand their control across the environment.

This activity may involve Remote Desktop Protocol (RDP), Server Message Block (SMB), Windows Remote Management (WinRM), remote services, exploitation of internal systems, or the use of compromised accounts.

**Primary hypothesis:**

> An attacker is attempting to move laterally within the organization's environment by abusing legitimate accounts, remote services, administrative protocols, or internal system vulnerabilities to access additional resources.

## 3. Investigation Objectives

- Identify unusual authentication between internal systems.
- Detect suspicious use of remote access protocols.
- Investigate unexpected RDP, SMB, and WinRM connections.
- Identify suspicious remote service creation and execution.
- Detect abnormal administrative account usage.
- Investigate possible exploitation of internal systems.
- Identify suspicious access to administrative shares.
- Detect unusual connections between network segments.
- Correlate lateral movement with credential access and privilege escalation.
- Determine affected systems, accounts, and network segments.
- Assess whether observed activity represents unauthorized movement within the environment.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                                                 | Technique ID | Description                                                                 |
| --------------------------------------------------------- | ------------ | --------------------------------------------------------------------------- |
| Remote Services                                           | T1021        | Using remote services to access and move between systems.                   |
| Remote Desktop Protocol                                   | T1021.001    | Using RDP for remote system access.                                         |
| SMB/Windows Admin Shares                                  | T1021.002    | Using SMB and administrative shares to access remote systems.               |
| Distributed Component Object Model                        | T1021.003    | Using DCOM for remote execution and system access.                          |
| SSH                                                       | T1021.004    | Using SSH to access remote systems.                                         |
| VNC                                                       | T1021.005    | Using VNC for remote system access.                                         |
| Windows Remote Management                                 | T1021.006    | Using WinRM for remote management and execution.                            |
| Cloud Services                                            | T1021.007    | Using cloud services for lateral movement.                                  |
| Direct Cloud VM Connections                               | T1021.008    | Connecting directly to cloud virtual machines.                              |
| Exploitation of Remote Services                           | T1210        | Exploiting vulnerabilities in remote services to access additional systems. |
| Remote Services Session Hijacking                         | T1563        | Hijacking existing remote service sessions.                                 |
| RDP Hijacking                                             | T1563.002    | Hijacking Remote Desktop sessions.                                          |
| Lateral Tool Transfer                                     | T1570        | Transferring tools or files between systems during lateral movement.        |
| Remote Access Software                                    | T1219        | Abusing remote access software to control additional systems.               |
| Use Alternate Authentication Material                     | T1550        | Using alternative authentication material to access systems and services.   |
| Pass the Hash                                             | T1550.002    | Using password hashes to authenticate to remote systems.                    |
| Pass the Ticket                                           | T1550.003    | Using Kerberos tickets to authenticate to remote systems.                   |
| Use Alternate Authentication Material: Web Session Cookie | T1550.004    | Using stolen web session cookies to access services.                        |
| Valid Accounts                                            | T1078        | Using legitimate accounts to access additional systems.                     |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Windows Security Event Logs.
- Windows System Event Logs.
- Domain Controller authentication logs.
- Active Directory audit logs.
- Endpoint Detection and Response (EDR) telemetry.
- Remote Desktop Services logs.
- SMB and file-sharing audit logs.
- Windows Remote Management logs.
- PowerShell operational logs.
- Process creation and command-line telemetry.
- Firewall and network traffic logs.
- Network Detection and Response (NDR) telemetry.
- VPN and remote access logs.
- SSH authentication logs.
- Cloud identity and access audit logs.
- Privileged account activity logs.
- Remote access software audit records.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unusual authentication between internal systems.
- Remote logins from unexpected endpoints.
- Repeated authentication attempts against multiple systems.
- Administrative accounts accessing systems outside their normal scope.
- Unexpected RDP, SMB, SSH, or WinRM connections.
- Suspicious access to administrative shares.
- Remote service creation outside approved maintenance windows.
- Unexpected remote process execution.
- Unusual use of PowerShell or administrative utilities.
- Remote access from compromised or unmanaged endpoints.
- Authentication using unusual Kerberos tickets or password hashes.
- File transfers between systems without an established business justification.
- Remote access activity followed by privilege escalation or persistence.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving unusual internal connections, remote authentication, or administrative activity.
- Identify source systems, destination systems, affected accounts, and relevant time windows.
- Record observed protocols, connection details, authentication events, and process activity.
- Determine the suspected lateral movement method.
- Identify whether the source system was previously associated with suspicious activity.

### Step 2 - Establish the Baseline

- Determine normal communication patterns between internal systems.
- Identify approved remote administration tools and protocols.
- Review expected administrative account usage.
- Identify authorized system-to-system connections.
- Establish normal authentication patterns for users and service accounts.
- Compare observed activity with historical network and endpoint behavior.

### Step 3 - Analyze Remote Access Activity

- Review RDP, SMB, SSH, and WinRM authentication and connection events.
- Examine access to administrative shares and remote services.
- Investigate unusual remote logins and authentication sequences.
- Review process creation events associated with remote execution.
- Examine remote access software usage and session activity.
- Determine whether the observed access was authorized and consistent with established administrative procedures.

### Step 4 - Investigate Potential Compromise

- Identify whether compromised credentials may have been used for remote access.
- Examine suspicious service creation and remote process execution.
- Review file transfers and tool deployment between systems.
- Investigate unusual Kerberos ticket and authentication material usage.
- Determine whether internal vulnerabilities may have been exploited.
- Identify systems accessed without an established business justification.

### Step 5 - Correlate Related Activity

- Correlate remote access events with credential access activity.
- Review preceding privilege escalation and initial access events.
- Investigate suspicious persistence mechanisms on accessed systems.
- Examine subsequent command-and-control and data collection activity.
- Identify additional systems and accounts potentially affected.
- Determine whether lateral movement resulted in broader unauthorized access.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized remote administration, approved system access, or expected internal communication.
- **Suspicious:** Unusual lateral movement indicators exist, but unauthorized access is not established.
- **Malicious:** Evidence supports unauthorized remote access, system-to-system movement, or attacker-controlled activity across multiple systems.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent or outcome.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble lateral movement include:

- Authorized system administration.
- IT support and remote troubleshooting.
- Approved RDP and SSH sessions.
- Software deployment and patch management.
- Configuration management platforms.
- Vulnerability scanning and penetration testing.
- Backup and recovery operations.
- Authorized PowerShell remoting.
- Scheduled administrative tasks.
- Approved file transfers between internal systems.
- Remote monitoring and management tools.
- Service account activity supporting legitimate business operations.

Validate the source system, destination system, account, protocol, administrative authorization, and business justification before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Suspicious RDP authentication and sessions.
- Unusual SMB and administrative share access.
- Unexpected WinRM and PowerShell remoting activity.
- Suspicious remote service creation.
- Remote process execution.
- Unusual internal authentication patterns.
- Pass-the-Hash and Pass-the-Ticket activity.
- Suspicious lateral file transfers.
- Remote access software abuse.
- Exploitation of internal remote services.
- Administrative account usage across multiple systems.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/lateral-movement-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/persistence-removal-response.md`
- `playbooks/response/malware-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious lateral movement activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Unusual internal authentication.
- Suspicious RDP and remote access activity.
- SMB and administrative share access.
- WinRM and PowerShell remoting.
- Remote service creation.
- Remote process execution.
- Pass-the-Hash and Pass-the-Ticket activity.
- Suspicious internal file transfers.
- Remote access software usage.
- Lateral movement followed by privilege escalation or persistence.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized access to additional systems, suspicious remote execution, abuse of authentication material, or other attacker-controlled activity consistent with lateral movement.

The hypothesis is not supported when observed remote access and internal connections are consistent with authorized administration, approved business operations, or established system communication patterns and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish whether unauthorized lateral movement occurred, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Source and destination systems.
- Affected user and service accounts.
- Observed remote access protocols and services.
- Authentication events and session details.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Evidence of remote execution or unauthorized access.
- Suspicious file transfers and administrative activity.
- Related credential access and privilege escalation activity.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
