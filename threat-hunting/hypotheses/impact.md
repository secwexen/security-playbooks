# Impact - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Impact  
**Tactic ID:** TA0040  
**Objective:** Identify malicious activities intended to disrupt availability, damage systems, destroy data, manipulate information, or otherwise negatively affect organizational operations.

Impact activities may involve ransomware, data destruction, service disruption, resource hijacking, system manipulation, or other actions that affect the confidentiality, integrity, or availability of organizational assets.

Hunting should focus on abnormal system behavior, destructive operations, unexpected service interruptions, unusual resource consumption, and activity inconsistent with established operational baselines.

## 2. Hunting Hypothesis

An attacker may perform destructive or disruptive operations against organizational systems to interrupt business operations, destroy or manipulate data, deny access to resources, or cause financial and operational damage.

This activity may involve ransomware deployment, file encryption, data destruction, service disruption, resource hijacking, or manipulation of system availability.

**Primary hypothesis:**

> A compromised account, process, or system is performing unusual destructive or disruptive operations that may indicate an attempt to damage organizational assets or interrupt business operations.

## 3. Investigation Objectives

- Identify suspicious file encryption or destructive file operations.
- Detect unauthorized deletion or modification of critical data.
- Investigate unexpected service and system interruptions.
- Identify suspicious resource consumption or resource hijacking.
- Detect activities that may affect system or data availability.
- Investigate unusual changes to critical infrastructure and business services.
- Correlate impact-related activity with preceding intrusion activities.
- Identify affected systems, users, applications, and business services.
- Determine the scope and operational impact of the activity.
- Assess whether observed behavior is authorized or malicious.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                     | Technique ID | Description                                                                        |
| ----------------------------- | ------------ | ---------------------------------------------------------------------------------- |
| Data Destruction              | T1485        | Destroying data to interrupt operations or cause damage.                           |
| Data Encrypted for Impact     | T1486        | Encrypting data to prevent access to organizational resources.                     |
| Data Manipulation             | T1565        | Manipulating stored or transmitted data to affect its integrity.                   |
| Stored Data Manipulation      | T1565.001    | Manipulating data stored on systems or applications.                               |
| Transmitted Data Manipulation | T1565.002    | Manipulating data while it is being transmitted.                                   |
| Runtime Data Manipulation     | T1565.003    | Manipulating data during application or process execution.                         |
| Disk Wipe                     | T1561        | Wiping data from storage devices.                                                  |
| Disk Content Wipe             | T1561.001    | Removing or overwriting disk contents.                                             |
| Disk Structure Wipe           | T1561.002    | Destroying disk structures to prevent normal system operation.                     |
| Service Stop                  | T1489        | Stopping services to disrupt system or business operations.                        |
| Inhibit System Recovery       | T1490        | Preventing recovery mechanisms from restoring affected systems.                    |
| Network Denial of Service     | T1498        | Disrupting network availability through denial-of-service activity.                |
| Endpoint Denial of Service    | T1499        | Disrupting endpoint availability through resource exhaustion or other methods.     |
| Resource Hijacking            | T1496        | Abusing system resources for unauthorized purposes, such as cryptocurrency mining. |
| Firmware Corruption           | T1495        | Corrupting firmware to damage or disrupt system functionality.                     |
| System Shutdown/Reboot        | T1529        | Shutting down or rebooting systems to disrupt operations.                          |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Endpoint Detection and Response (EDR) alerts and process telemetry.
- Windows Security Event Logs.
- Windows System Event Logs.
- Sysmon file creation, deletion, and process execution events.
- Linux audit logs and system activity records.
- File integrity monitoring (FIM) events.
- File server and storage audit logs.
- Backup and recovery platform logs.
- Antivirus and endpoint security alerts.
- Application and database audit logs.
- Network Detection and Response (NDR) telemetry.
- Firewall and network availability logs.
- Cloud infrastructure and service audit logs.
- Virtualization and infrastructure management logs.
- System performance and resource utilization metrics.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unusual file encryption or mass file modification activity.
- Unexpected deletion of files, directories, or storage resources.
- Unauthorized modification of critical business data.
- Unexpected termination or disabling of essential services.
- Suspicious changes to backup or recovery configurations.
- Attempts to disable security or recovery mechanisms.
- Unusual CPU, memory, disk, or network resource consumption.
- Unexpected system shutdowns or reboots.
- Abnormal service availability or repeated application failures.
- Unusual changes to firmware or system configuration.
- Multiple systems experiencing similar destructive activity.
- Impact-related activity following suspicious lateral movement or privilege escalation.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving destructive activity, service disruption, or abnormal resource consumption.
- Identify affected systems, accounts, applications, and relevant time windows.
- Record observed file operations, service changes, and system events.
- Determine whether the activity involves encryption, deletion, modification, resource exhaustion, or service disruption.

### Step 2 - Establish the Baseline

- Determine normal system and application behavior.
- Identify critical services, business applications, and protected data resources.
- Review expected maintenance, backup, and recovery operations.
- Compare observed resource consumption and service availability with historical baselines.
- Check whether the activity corresponds to an approved administrative or operational change.

### Step 3 - Analyze Destructive or Disruptive Activity

- Examine file creation, modification, encryption, and deletion events.
- Identify processes responsible for suspicious file operations.
- Review service termination and system configuration changes.
- Investigate unusual resource consumption and application failures.
- Determine whether critical data or system functionality has been affected.

### Step 4 - Investigate Recovery and Availability

- Review backup and recovery platform activity.
- Identify unauthorized changes to recovery configurations.
- Examine attempts to disable backup services or recovery mechanisms.
- Investigate unexpected system shutdowns and reboots.
- Assess the availability and integrity of affected systems and business services.

### Step 5 - Correlate Related Activity

- Identify accounts and processes associated with the impact-related activity.
- Review preceding execution, persistence, privilege escalation, and lateral movement events.
- Correlate destructive operations with suspicious network connections and command-and-control activity.
- Determine whether similar activity occurred across other systems.
- Identify affected business services, data resources, and operational dependencies.
- Assess the scope and potential consequences of the activity.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized maintenance, administrative operations, or approved system changes.
- **Suspicious:** Abnormal destructive or disruptive behavior exists, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized destructive activity, data manipulation, or deliberate service disruption.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble impact-related behavior include:

- Authorized system maintenance.
- Approved software updates and upgrades.
- Scheduled service restarts.
- Backup and recovery operations.
- Data migration and archival activities.
- Approved file encryption and data protection processes.
- Database maintenance and data cleanup.
- Authorized infrastructure changes.
- Load testing and performance testing.
- Disaster recovery exercises.
- Planned system shutdowns and reboots.

Validate the affected system, initiating account, process, business justification, and approved change records before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Ransomware-like file encryption activity.
- Mass file deletion or modification.
- Suspicious service termination.
- Attempts to disable backup or recovery mechanisms.
- Unauthorized system shutdowns and reboots.
- Abnormal resource consumption.
- Suspicious data manipulation.
- Unexpected changes to critical system configurations.
- Multiple endpoints exhibiting similar destructive behavior.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/ransomware-response.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/data-exfiltration-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious impact-related activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Suspicious file encryption and mass file modification.
- Unexpected file and directory deletion.
- Unauthorized service termination.
- Attempts to disable backup and recovery mechanisms.
- Abnormal system resource consumption.
- Unexpected system shutdowns and reboots.
- Suspicious data manipulation.
- Destructive activity across multiple endpoints.
- Impact-related activity following lateral movement or privilege escalation.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized destructive or disruptive activity that affects, or is intended to affect, the availability, integrity, or normal operation of organizational systems and data.

The hypothesis is not supported when the observed activity is consistent with authorized maintenance, approved administrative operations, or documented business processes and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish the nature, scope, or intent of the activity, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected systems, accounts, and business services.
- Observed destructive or disruptive activities.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Processes and accounts associated with the activity.
- Affected files, applications, and infrastructure resources.
- Backup and recovery status.
- Operational impact and affected business functions.
- Supporting evidence and event references.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
