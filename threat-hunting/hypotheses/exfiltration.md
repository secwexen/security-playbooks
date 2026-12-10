# Exfiltration - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Exfiltration  
**Tactic ID:** TA0010  
**Objective:** Identify suspicious activities involving unauthorized transfer of data from organizational systems to external destinations or locations outside the organization's intended security boundaries.

Data exfiltration may occur through network connections, cloud storage services, removable media, email, web services, or other transfer mechanisms. Hunting should focus on unusual data transfer volumes, unexpected destinations, abnormal transfer patterns, and activity inconsistent with established user and system behavior.

## 2. Hunting Hypothesis

An attacker may collect and transfer sensitive organizational data from compromised systems to external destinations using unauthorized channels or legitimate services abused for data theft.

This activity may involve outbound network connections, cloud storage uploads, email attachments, web services, removable media, or automated data transfer mechanisms.

**Primary hypothesis:**

> A user account, process, or compromised system is transferring an unusual amount of organizational data to an external or unauthorized destination, potentially indicating data exfiltration.

## 3. Investigation Objectives

- Identify unusual outbound data transfers.
- Detect unexpected connections to external destinations.
- Investigate abnormal upload volumes and transfer patterns.
- Identify suspicious use of cloud storage and file-sharing services.
- Detect possible exfiltration through email and web services.
- Investigate transfers involving removable media where telemetry is available.
- Identify unusual protocols, ports, and transfer mechanisms.
- Correlate data transfers with preceding collection and staging activities.
- Determine whether observed transfers are authorized and consistent with business operations.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                                              | Technique ID | Description                                                                                |
| ------------------------------------------------------ | ------------ | ------------------------------------------------------------------------------------------ |
| Exfiltration Over C2 Channel                           | T1041        | Transferring collected data through an existing command-and-control channel.               |
| Exfiltration Over Alternative Protocol                 | T1048        | Transferring data using alternative network protocols.                                     |
| Exfiltration Over Unencrypted Non-C2 Protocol          | T1048.003    | Exfiltrating data over an unencrypted network protocol other than the existing C2 channel. |
| Exfiltration Over Web Service                          | T1567        | Transferring data through web services.                                                    |
| Exfiltration to Cloud Storage                          | T1567.002    | Transferring data to cloud storage services.                                               |
| Exfiltration Over Webhook                              | T1567.004    | Transferring data through webhook services.                                                |
| Exfiltration Over Other Network Medium                 | T1011        | Transferring data through alternative network communication media.                         |
| Exfiltration Over USB                                  | T1052.001    | Transferring data using USB-connected removable media.                                     |
| Automated Exfiltration                                 | T1020        | Automatically transferring collected data.                                                 |
| Data Transfer Size Limits                              | T1030        | Limiting data transfer sizes to avoid detection.                                           |
| Scheduled Transfer                                     | T1029        | Transferring data according to a scheduled interval.                                       |
| Exfiltration Over Symmetric Encrypted Non-C2 Protocol  | T1048.001    | Exfiltrating data using symmetric encryption over a non-C2 protocol.                       |
| Exfiltration Over Asymmetric Encrypted Non-C2 Protocol | T1048.002    | Exfiltrating data using asymmetric encryption over a non-C2 protocol.                      |
| Transfer Data to Cloud Account                         | T1537        | Transferring collected data to a cloud account controlled by the adversary.                |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Firewall and network traffic logs.
- Network Detection and Response (NDR) telemetry.
- Endpoint Detection and Response (EDR) network activity.
- DNS query logs.
- Proxy and secure web gateway logs.
- Cloud storage and file-sharing audit logs.
- Cloud access security broker (CASB) events.
- Email gateway and mail audit logs.
- Data Loss Prevention (DLP) alerts.
- VPN and remote access logs.
- Identity provider authentication and access logs.
- Endpoint file access and removable media events.
- NetFlow and other network flow records.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unusually large outbound data transfers.
- Unexpected uploads to external cloud storage services.
- Connections to unfamiliar or untrusted destinations.
- Repeated outbound transfers involving the same destination.
- Data transfers outside normal business hours.
- Unusual activity from accounts that do not normally transfer large amounts of data.
- Suspicious use of web services or file-sharing platforms.
- Unexpected email attachments or unusually large outbound messages.
- Transfers involving removable media without an established business purpose.
- Repeated small transfers that may indicate attempts to avoid volume-based detection.
- Data transfers following suspicious collection or staging activity.
- Network activity inconsistent with the endpoint's normal communication patterns.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving unusual outbound traffic or suspected data transfers.
- Identify the affected endpoint, user account, destination, and relevant time window.
- Record transfer volume, protocol, destination address, and connection frequency.
- Determine whether the activity involves cloud storage, email, web services, removable media, or another transfer mechanism.

### Step 2 - Establish the Baseline

- Determine normal outbound traffic patterns for the affected endpoint and account.
- Identify approved external services and business-related transfer destinations.
- Compare observed transfer volumes with historical activity.
- Review normal working hours and expected data transfer behavior.
- Check whether the activity is associated with an approved business process or scheduled operation.

### Step 3 - Analyze the Data Transfer

- Examine outbound connection records and available network flow data.
- Identify unusual transfer volumes, durations, and connection patterns.
- Review destination domains, IP addresses, and service reputation.
- Determine whether data transfers use unusual protocols or unexpected services.
- Examine available endpoint and cloud audit records to identify the files or resources involved.

### Step 4 - Investigate the Transfer Mechanism

- Determine whether the transfer occurred through cloud storage, email, web services, network protocols, or removable media.
- Review relevant application and service audit logs.
- Investigate unexpected use of file-sharing platforms or external storage services.
- Examine available DLP alerts and policy violations.
- Determine whether encryption, compression, or transfer segmentation may have affected visibility.

### Step 5 - Correlate Related Activity

- Review preceding data collection and staging activities.
- Identify processes and user actions associated with the transfer.
- Correlate transfer activity with suspicious authentication or account behavior.
- Examine related command-and-control and lateral movement activity.
- Determine whether the transfer is associated with other indicators of compromise.
- Assess whether the destination, transferred data, and initiating account have a legitimate business justification.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Data transfer is consistent with authorized business operations or approved data-sharing activities.
- **Suspicious:** Unusual data transfer behavior exists, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized data transfer or attempted exfiltration.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble data exfiltration include:

- Authorized cloud backups.
- Enterprise file synchronization.
- Approved cloud storage uploads.
- Software distribution and update services.
- Business-related large file transfers.
- Authorized email attachments.
- Scheduled data exports and reporting jobs.
- Disaster recovery and replication operations.
- Approved removable media usage.
- Data migration and system maintenance activities.

Validate the user, destination, transferred data, business justification, and approved change records before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Unusual outbound data transfer volumes.
- Suspicious external network connections.
- Unexpected cloud storage uploads.
- Abnormal file-sharing service usage.
- Suspicious email attachment activity.
- Unusual removable media usage.
- Repeated small outbound transfers.
- Data transfer following suspicious collection or staging activity.
- Connections to known malicious or untrusted destinations.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/data-exfiltration-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/cloud-incident-response.md`
- `playbooks/response/isolate-host-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious data transfer is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Unusual outbound network traffic.
- Large or repeated data transfers.
- Suspicious cloud storage uploads.
- External file-sharing activity.
- Abnormal email attachment transfers.
- Suspicious DNS and proxy activity.
- Unusual removable media usage.
- Data transfer following collection or staging activity.
- Potential command-and-control-related data transfers.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized or suspicious data transfer to an external or otherwise unapproved destination, with supporting context indicating potential data theft.

The hypothesis is not supported when the observed transfer is consistent with an authorized business process and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish the destination, transferred data, or legitimacy of the activity, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected accounts and endpoints.
- Destination domains, IP addresses, and services.
- Transfer volume, duration, and frequency.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Identified transfer mechanisms.
- Available evidence of transferred files or resources.
- Related collection, staging, and command-and-control activity.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
