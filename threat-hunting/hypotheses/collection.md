# Collection - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Collection  
**Tactic ID:** TA0009  
**Objective:** Identify suspicious activities involving the collection, staging, aggregation, or preparation of data before potential exfiltration or unauthorized disclosure.

Collection activities may occur during legitimate business operations. Hunting should therefore focus on unusual access patterns, unexpected data aggregation, abnormal staging locations, and behavior inconsistent with the user's role or established baseline.

## 2. Hunting Hypothesis

An attacker or unauthorized insider may collect sensitive organizational data from endpoints, file shares, cloud storage, collaboration platforms, or enterprise applications before attempting to exfiltrate it.

This activity may involve accessing multiple files, collecting data from unusual locations, creating archives, staging information in temporary directories, or accessing resources outside normal business requirements.

**Primary hypothesis:**

> An account or process is accessing and aggregating organizational data in an unusual pattern, potentially preparing that data for unauthorized transfer or disclosure.

## 3. Investigation Objectives

- Identify unusual access to sensitive files and data repositories.
- Detect abnormal file aggregation or staging activity.
- Identify suspicious archive creation and compression behavior.
- Correlate collection activity with unusual authentication or privilege changes.
- Determine whether the activity is consistent with the user's role and normal behavior.
- Identify possible relationships between collection activity and subsequent exfiltration.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                          | Technique ID | Description                                               |
| ---------------------------------- | ------------ | --------------------------------------------------------- |
| Data from Local System             | T1005        | Collecting data from local systems.                       |
| Data from Network Shared Drive     | T1039        | Collecting data from network shared resources.            |
| Email Collection                   | T1114        | Collecting email data.                                    |
| Automated Collection               | T1119        | Automating the collection of data.                        |
| Data from Information Repositories | T1213        | Collecting data from enterprise information repositories. |
| Data Staged                        | T1074        | Staging collected data before further activity.           |
| Archive Collected Data             | T1560        | Compressing or archiving collected data.                  |
| Clipboard Data                     | T1115        | Capturing data from the clipboard.                        |
| Input Capture                      | T1056        | Capturing user input, potentially including keystrokes.   |
| Keylogging                         | T1056.001    | Capturing and recording user keystrokes.                  |
| Screen Capture                     | T1113        | Capturing screenshots or screen content.                  |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Endpoint Detection and Response (EDR) process and file activity.
- Windows Security Event Logs.
- File server and network share access logs.
- Linux audit logs.
- Cloud storage audit logs.
- Microsoft 365 or equivalent collaboration platform audit logs.
- Identity provider authentication and access logs.
- Data Loss Prevention (DLP) alerts.
- Network and proxy logs.
- Archive utility and file compression process telemetry.

Record telemetry coverage and retention limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unusual access to large numbers of files.
- Repeated access to sensitive directories or network shares.
- Access to data repositories outside normal working patterns.
- Unexpected file copying or aggregation.
- Archive creation in temporary or unusual directories.
- Execution of scripting tools associated with bulk file operations.
- Access to multiple repositories by the same account within a short investigation window.
- Collection activity followed by suspicious outbound network connections.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving unusual file access, copying, or archive creation.
- Identify the affected endpoint, account, process, and relevant time window.
- Establish whether the activity involves a local system, network share, cloud repository, or enterprise application.

### Step 2 - Establish the Baseline

- Determine the user's normal access patterns.
- Compare the observed activity with historical access behavior.
- Check whether the accessed resources are relevant to the user's role.
- Identify whether similar activity occurs regularly for the same user or department.

### Step 3 - Analyze File and Repository Access

- Review file access and modification events.
- Identify unusual access volume or access to unrelated repositories.
- Check for access to sensitive or restricted data.
- Correlate file access with authentication and privilege events.

### Step 4 - Investigate Staging and Archiving

- Review process execution and command-line telemetry.
- Identify archive creation and compression activity.
- Examine temporary directories and unusual staging locations.
- Determine whether collected files were copied, renamed, compressed, or moved.

### Step 5 - Correlate with Potential Exfiltration

- Review network connections following the collection activity.
- Identify unusual outbound transfers.
- Correlate endpoint, identity, proxy, cloud, and DLP telemetry.
- Investigate whether staged data was transferred to an external destination.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with an authorized business process.
- **Suspicious:** Anomalous collection behavior exists, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized data collection or preparation for exfiltration.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble collection behavior include:

- Authorized backups and synchronization jobs.
- Data migration activities.
- E-discovery and compliance investigations.
- Bulk reporting and analytics operations.
- Administrative file operations.
- Approved archive creation.
- Software deployment and automated maintenance tasks.

Validate the account, process, business justification, and approved change or maintenance records before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Unusual file access patterns.
- Bulk file collection.
- Suspicious archive creation.
- Abnormal access to network shares.
- Cloud repository access anomalies.
- Unusual outbound data transfers.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/data-exfiltration-response.md`
- `playbooks/response/insider-threat-response.md`
- `playbooks/response/cloud-incident-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that a collection event is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Unusual file access.
- Bulk data collection.
- Archive creation and staging.
- Access to network shares or cloud repositories.
- Collection activity preceding possible exfiltration.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unusual or unauthorized data collection, aggregation, or staging that cannot be adequately explained by legitimate activity.

The hypothesis is not supported when the observed behavior is consistent with an authorized process and corroborating evidence does not indicate suspicious activity.

If telemetry is insufficient, retain the result as inconclusive rather than treating the absence of evidence as proof of benign activity.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected accounts, endpoints, and repositories.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Observed collection and staging activity.
- Supporting evidence and event references.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
