# Defense Impairment - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Defense Evasion  
**Tactic ID:** TA0005  
**Objective:** Identify suspicious activities involving the disabling, modification, or impairment of security tools, defensive controls, and security monitoring capabilities.

Defense impairment may occur during legitimate security administration, troubleshooting, software deployment, or endpoint maintenance. Hunting should therefore focus on unauthorized configuration changes, unexpected service interruptions, security control tampering, and behavior inconsistent with approved administrative activity.

## 2. Hunting Hypothesis

An attacker or unauthorized insider may attempt to weaken or disable security controls to reduce detection capabilities, interfere with monitoring, and maintain access to compromised systems.

This activity may involve disabling antivirus protection, modifying endpoint security configurations, interfering with logging, impairing firewalls, or tampering with security-related processes and services.

**Primary hypothesis:**

> An account or process is modifying, disabling, or interfering with security controls in an unusual or unauthorized manner to reduce defensive visibility and enable further malicious activity.

## 3. Investigation Objectives

- Identify unauthorized changes to endpoint security configurations.
- Detect attempts to disable or modify antivirus and endpoint protection tools.
- Identify suspicious changes to firewall and security policies.
- Detect unexpected interruptions of logging and monitoring services.
- Correlate security control impairment with suspicious administrative or process activity.
- Determine whether the activity is associated with malware, persistence, or broader intrusion activity.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                         | Technique ID | Description                                                                   |
| --------------------------------- | ------------ | ----------------------------------------------------------------------------- |
| Impair Defenses                   | T1562        | Disabling or modifying security controls to avoid detection.                  |
| Disable or Modify Tools           | T1562.001    | Disabling or modifying security tools and defensive software.                 |
| Disable Windows Event Logging     | T1562.002    | Disabling Windows event logging to reduce visibility.                         |
| Impair Command History Logging    | T1562.003    | Interfering with command history logging.                                     |
| Disable or Modify System Firewall | T1562.004    | Disabling or modifying system firewall protections.                           |
| Indicator Removal                 | T1070        | Removing or modifying artifacts to conceal activity.                          |
| Clear Windows Event Logs          | T1070.001    | Clearing Windows event logs to remove evidence.                               |
| Clear Linux or Mac System Logs    | T1070.002    | Clearing or modifying Linux or macOS system logs.                             |
| Modify Registry                   | T1112        | Modifying Windows Registry settings, potentially affecting security controls. |
| Modify Authentication Process     | T1556        | Modifying authentication mechanisms to weaken security controls.              |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment. Parent techniques and sub-techniques should not be counted as separate confirmed behaviors without supporting evidence.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Endpoint Detection and Response (EDR) process and configuration telemetry.
- Microsoft Defender Antivirus operational logs.
- Windows Security Event Logs.
- Windows System Event Logs.
- PowerShell and command execution logs.
- Windows service and scheduled task activity.
- Windows Registry change monitoring.
- Windows Firewall configuration and activity logs.
- Linux audit logs and system journal records.
- macOS security and system logs.
- Endpoint security management platform audit logs.
- Identity provider authentication and administrative activity logs.
- SIEM alerts and centralized log collection records.

Record telemetry coverage and retention limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unexpected antivirus or endpoint protection service termination.
- Unauthorized changes to real-time protection or security exclusions.
- Suspicious modifications to firewall rules or security policies.
- Unexpected changes to audit or logging configurations.
- Security event logs being cleared or modified.
- Attempts to interfere with EDR agents or security processes.
- Unusual administrative activity preceding security control changes.
- Suspicious scripts or processes associated with security configuration changes.
- Multiple security controls being impaired on the same endpoint.
- Security control impairment followed by suspicious execution, persistence, or lateral movement.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving disabled security tools, modified security settings, or interrupted monitoring.
- Identify the affected endpoint, account, process, and relevant time window.
- Determine which defensive control or security component was affected.
- Establish whether the activity represents a completed configuration change, an unsuccessful attempt, or a monitoring interruption.

### Step 2 - Establish the Baseline

- Determine the expected security configuration for the affected endpoint.
- Review approved endpoint security policies and administrative procedures.
- Compare the observed configuration with the organization's security baseline.
- Identify authorized maintenance, troubleshooting, deployment, or security testing activities.
- Determine whether similar changes occurred on other endpoints.

### Step 3 - Analyze Security Control Changes

- Review antivirus, EDR, firewall, and endpoint security configuration changes.
- Identify unexpected service stops, configuration modifications, or security exclusions.
- Examine audit policy and logging configuration changes.
- Review relevant administrative accounts and privileged sessions.
- Determine whether the changes were authorized and whether they affected security coverage.

### Step 4 - Investigate Related Process and Administrative Activity

- Review process execution and parent-child process relationships.
- Examine PowerShell, shell, and script execution telemetry.
- Identify suspicious administrative tools or commands associated with security changes.
- Correlate service, registry, scheduled task, and policy modifications.
- Investigate whether the same account or process modified multiple security controls.

### Step 5 - Correlate with Broader Intrusion Activity

- Review malware, persistence, and suspicious execution alerts.
- Investigate authentication anomalies and privilege changes.
- Identify possible lateral movement or remote administrative activity.
- Correlate endpoint findings with centralized security and identity telemetry.
- Determine whether security control impairment enabled or preceded additional suspicious activity.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Security control changes are consistent with authorized administration, maintenance, or approved testing.
- **Suspicious:** Unexpected security control changes or interruptions are observed, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized impairment of defensive controls or deliberate reduction of security visibility.
- **Inconclusive:** Available telemetry is insufficient to determine the cause or intent of the activity.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble defense impairment include:

- Approved endpoint security maintenance.
- Antivirus or EDR product upgrades.
- Authorized troubleshooting and configuration changes.
- Firewall policy deployments.
- Group Policy or endpoint management updates.
- Approved security testing and validation.
- Log rotation and retention management.
- Operating system updates and service restarts.
- Migration between endpoint security products.

Validate the account, process, change authorization, management policy, and business justification before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Unexpected antivirus or EDR service termination.
- Unauthorized security configuration changes.
- Suspicious antivirus exclusion modifications.
- Firewall policy or configuration changes.
- Unexpected logging service interruptions.
- Event log clearing or modification.
- Suspicious administrative activity affecting security controls.
- Multiple defensive control changes on the same endpoint.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/defense-impairment/disable-defender.md`
- `playbooks/defense-impairment/disable-or-modify-system-firewall.md`
- `playbooks/defense-impairment/credential-security-tool-disabling.md`
- `playbooks/defense-impairment/event-log-clearing.md`
- `playbooks/defense-impairment/amsi-bypass.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that a security control change is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Unexpected security service termination.
- Antivirus and EDR configuration changes.
- Suspicious security exclusions.
- Firewall configuration changes.
- Audit policy and logging modifications.
- Event log clearing.
- Suspicious administrative activity.
- Security control impairment preceding additional malicious activity.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized or suspicious modification, disabling, or impairment of defensive controls that reduces security visibility or protection.

The hypothesis is not supported when the observed changes are consistent with authorized administration, approved maintenance, or documented security management activity and corroborating evidence does not indicate suspicious behavior.

If telemetry is insufficient, retain the result as inconclusive rather than treating the absence of evidence as proof of benign activity.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected endpoints and accounts.
- Defensive controls and security components involved.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Observed security configuration changes.
- Process and administrative activity.
- Supporting evidence and event references.
- False positive assessment.
- Related detection rules and response playbooks.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
