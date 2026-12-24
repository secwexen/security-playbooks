---
id: "event-log-clearing"
name: "Event Log Clearing Response"
category: "defense-impairment"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-24T11:00:00Z"
updated_at: "2026-12-24T11:00:00Z"
description: "Detects and investigates unauthorized attempts to clear, delete, or manipulate operating system event logs and coordinates evidence preservation, containment, and recovery."
objective: "Determine whether system logs were intentionally or unintentionally cleared or modified, identify the responsible activity and affected systems, preserve available evidence, and restore reliable security monitoring."
severity: "high"
mitre_attack:
  - "T1685.005"
  - "T1685.006"
triggers:
  - "Windows Security audit log is unexpectedly cleared."
  - "Windows System or Application event logs are unexpectedly cleared."
  - "Linux or macOS system log files are deleted, truncated, or modified without authorization."
  - "Unexpected gaps appear in endpoint or authentication log timelines."
  - "Log forwarding or collection stops unexpectedly."
  - "Audit or logging configuration changes occur without an approved change record."
  - "Threat hunting identifies suspicious activity targeting system logs."
prerequisites:
  - "Access to endpoint and operating system event logs."
  - "Access to centralized SIEM or log collection infrastructure."
  - "Access to endpoint detection and response telemetry."
  - "Access to identity and administrative activity logs."
  - "Authorized endpoint isolation and incident response capabilities."
tags:
  - "defense-impairment"
  - "event-logs"
  - "log-clearing"
  - "audit-logs"
  - "windows"
  - "linux"
  - "macos"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1685/005/"
  - "https://attack.mitre.org/techniques/T1685/006/"
  - "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102"
  - "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/other-events"
steps:
  - id: "identify-log-clearing-alert"
    order: 1
    name: "Identify Log Clearing Alert"
    action: "investigate"
    description: "Identify the detection source, affected system, event timestamp, affected log source, and reported clearing or modification activity."
    expected_result: "The suspected log impairment event and affected system are identified."
  - id: "preserve-available-evidence"
    order: 2
    name: "Preserve Available Evidence"
    action: "collect"
    description: "Preserve remaining local logs, centralized log records, endpoint telemetry, relevant alerts, and administrative activity before performing recovery actions."
    expected_result: "Available evidence and its collection context are preserved."
  - id: "verify-logging-state"
    order: 3
    name: "Verify Logging State"
    action: "analyze"
    description: "Determine which log sources are affected, whether logging is still operational, and whether collection or forwarding has been interrupted."
    expected_result: "The current logging state and affected log sources are established."
  - id: "investigate-log-changes"
    order: 4
    name: "Investigate Log Clearing and Configuration Changes"
    action: "investigate"
    description: "Review log-clearing events, file activity, audit configuration changes, service activity, administrative sessions, and approved maintenance records."
    expected_result: "The log impairment timeline, likely mechanism, and authorization status are assessed."
  - id: "correlate-related-activity"
    order: 5
    name: "Correlate Related Activity"
    action: "analyze"
    description: "Correlate log impairment with process execution, authentication activity, privilege changes, security tool impairment, suspicious file activity, and other indicators of compromise."
    expected_result: "Related suspicious activity and potential evidence concealment are identified."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify other affected systems, accounts, and centralized logging components. Apply approved containment measures when unauthorized activity or an active threat is identified."
    expected_result: "The incident scope is established and ongoing unauthorized activity is contained where necessary."
  - id: "restore-and-validate-logging"
    order: 7
    name: "Restore and Validate Logging"
    action: "recover"
    description: "Restore approved logging and forwarding configurations, verify event generation and collection, and address identified causes of log impairment."
    expected_result: "Required logging sources and centralized collection are operational and verified."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document the evidence, affected systems, identified cause, containment and recovery actions, and remaining risks."
    expected_result: "The log impairment investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "event-log-clearing"
---

# Event Log Clearing Response

## Purpose

This playbook provides a structured response procedure for suspected or confirmed unauthorized clearing, deletion, or modification of operating system event logs.

System logs provide evidence of authentication, process execution, configuration changes, and other security-relevant activity. An attacker may attempt to remove or manipulate these records to conceal intrusion activity and interfere with investigations.

Not every log-clearing event is malicious. Authorized maintenance, log rotation, retention policies, troubleshooting, and system administration can cause legitimate log changes.

The objective is to establish whether logs were improperly impaired, identify the affected systems and responsible activity, preserve available evidence, and restore reliable security monitoring.

## MITRE ATT&CK

| Technique | Name                           | Relevance                                                                             |
| --------- | ------------------------------ | ------------------------------------------------------------------------------------- |
| T1685.005 | Clear Windows Event Logs       | Relevant when Windows event logs are cleared to conceal activity.                     |
| T1685.006 | Clear Linux or Mac System Logs | Relevant when Linux or macOS system logs are deleted or modified to conceal activity. |

Technique applicability must be established from observed behavior. A missing log entry or collection gap alone does not confirm adversarial activity.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Windows Security audit log is unexpectedly cleared.
- Windows System or Application event logs are unexpectedly cleared.
- Linux or macOS log files are deleted, truncated, or modified without authorization.
- Unexpected gaps appear in authentication, process, or system activity records.
- Centralized log collection stops receiving events from an endpoint.
- Audit policy or logging configuration changes unexpectedly.
- Suspicious administrative activity occurs before or after a log-clearing event.
- Threat monitoring identifies attempts to remove evidence of endpoint activity.

## Scope

The investigation should consider:

- affected hostname and device identifier;
- operating system and version;
- affected event log channels or log files;
- log-clearing timestamps;
- local logging service status;
- audit policy and logging configuration;
- centralized log collection status;
- SIEM ingestion and forwarding status;
- administrative accounts and sessions;
- process execution and command-line telemetry;
- file deletion or modification activity;
- related security alerts;
- other affected endpoints;
- available backup or archived log records.

## Investigation Procedure

### Step 1 - Identify Log Clearing Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- affected hostname;
- device identifier;
- operating system;
- affected log source;
- reported clearing or modification activity;
- initial detection context.

Determine whether the alert indicates an explicit log-clearing event, suspicious file modification, or an unexpected loss of log collection.

Record the original alert details before performing recovery actions.

### Step 2 - Preserve Available Evidence

Preserve available evidence before changing the affected system.

Collect:

- remaining local event logs;
- centralized SIEM records;
- EDR alerts and endpoint telemetry;
- relevant authentication records;
- process execution records;
- audit and logging configuration;
- administrative activity;
- available log backups or archived records.

For Windows systems, prioritize the Security and System event channels, including relevant records surrounding the suspected clearing event.

For Linux and macOS systems, preserve available system, authentication, audit, and service logs.

Record evidence collection timestamps, source systems, and any collection limitations.

Do not clear additional logs, restart logging services unnecessarily, or overwrite relevant evidence before preservation.

**Expected outcome:** Available local and centralized evidence is preserved with sufficient context for investigation.

### Step 3 - Verify Logging State

Determine which logging components are affected and whether event generation and collection are still operational.

For Windows systems, review:

- Security event log;
- System event log;
- Application event log;
- Windows Event Log service status;
- audit policy configuration;
- event forwarding status;
- SIEM ingestion status.

For Linux and macOS systems, review:

- system logging service status;
- authentication logs;
- system and application logs;
- audit logging configuration;
- log rotation configuration;
- centralized forwarding status.

Distinguish between:

- logs being cleared;
- logs being rotated or archived;
- logging services stopping;
- event forwarding failing;
- SIEM ingestion being interrupted;
- expected retention or storage behavior.

A gap in centralized telemetry does not necessarily mean local logs were deleted. Verify local and remote collection independently where possible.

**Expected outcome:** The affected log sources, current logging state, and collection or forwarding limitations are documented.

### Step 4 - Investigate Log Clearing and Configuration Changes

Review relevant operating system events and log activity.

For Windows systems, examine the following events:

| Event ID | Event Description                              | Investigation Relevance                                                              |
| -------- | ---------------------------------------------- | ------------------------------------------------------------------------------------ |
| 1102     | The audit log was cleared                      | Indicates that the Windows Security audit log was cleared.                           |
| 104      | A log file was cleared                         | Indicates that a Windows event log channel was cleared; review the affected channel. |
| 1100     | The event logging service has shut down        | May indicate an interruption in event logging.                                       |
| 1104     | The security log is now full                   | May explain logging interruptions or require investigation of log capacity.          |
| 1108     | The event logging service encountered an error | May indicate an event processing problem.                                            |
| 4719     | System audit policy was changed                | Helps identify changes affecting audit coverage.                                     |

For relevant events, record:

- event timestamp;
- event identifier;
- affected channel;
- initiating account, where available;
- logon session identifier, where available;
- related process or administrative activity;
- preceding and subsequent events.

For Linux and macOS systems, review available evidence of:

- log file deletion or truncation;
- unexpected ownership or permission changes;
- logging service interruptions;
- audit configuration changes;
- suspicious activity involving system log directories;
- unexpected changes to log rotation or retention settings.

Correlate the findings with approved maintenance, system administration, log rotation, and configuration management records.

Do not assume that every logging interruption or configuration change represents malicious activity.

**Expected outcome:** The log impairment timeline, affected sources, and authorization status are established.

### Step 5 - Correlate Related Activity

Investigate activity surrounding the suspected log-clearing period.

Review:

- process creation and parent-child process relationships;
- PowerShell, shell, and script execution telemetry;
- authentication and privileged account activity;
- remote administrative sessions;
- service installation, modification, or termination;
- audit policy and security configuration changes;
- suspicious file deletion or modification;
- endpoint security tool impairment;
- scheduled task creation or modification;
- related malware or intrusion alerts;
- suspicious activity on connected systems.

Determine whether log impairment occurred independently or as part of a broader intrusion.

Pay particular attention to suspicious administrative activity immediately before the logging gap. Correlate available local telemetry with centralized records and identity logs.

**Expected outcome:** Related malicious activity, potential evidence concealment, and the likely cause of log impairment are documented.

### Step 6 - Determine Scope and Contain the Threat

Determine whether the incident affects additional systems, accounts, or centralized logging infrastructure.

Investigate:

- other endpoints with similar log-clearing activity;
- accounts used to modify or clear logs;
- privileged sessions and shared administrative credentials;
- centralized log collectors and forwarding agents;
- systems with unexpected telemetry gaps;
- changes to audit policies or retention settings;
- evidence of lateral movement or additional defense impairment.

When unauthorized activity or an active threat is identified, apply approved containment measures.

Depending on the incident, consider:

- isolating affected endpoints through the organization's EDR platform;
- restricting compromised administrative accounts;
- blocking identified malicious indicators;
- protecting centralized log collection infrastructure;
- preventing further unauthorized changes to logging configuration;
- coordinating containment with endpoint, identity, and infrastructure administrators.

Do not interrupt critical production logging or isolate business-critical systems without considering operational impact and following the organization's incident-response authorization process.

Document systems that could not be examined and any limitations affecting the investigation.

**Expected outcome:** The incident scope is established and identified ongoing threats are contained.

### Step 7 - Restore and Validate Logging

Restore the approved logging configuration through authorized management mechanisms.

Review and address:

- unauthorized logging configuration changes;
- stopped or impaired logging services;
- audit policy modifications;
- unauthorized log forwarding changes;
- compromised administrative access;
- log rotation or retention misconfiguration;
- endpoint and centralized collection failures.

After restoration, verify:

- required event channels or log sources are operational;
- expected events are being generated;
- audit policies match the approved baseline;
- log forwarding is working;
- centralized collection receives new events;
- SIEM ingestion and alerting are operational;
- log retention and access controls match organizational requirements.

Where local evidence has been permanently lost, identify available centralized copies, backups, or archived records. Do not represent reconstructed timelines as complete when evidence is unavailable.

Do not return the endpoint to normal operation until required containment and recovery checks are complete.

**Expected outcome:** Required logging sources and centralized collection are restored to the approved operational state.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, recovery, and follow-up actions.

## Evidence to Collect

| Evidence                | Description                                                               |
| ----------------------- | ------------------------------------------------------------------------- |
| Alert                   | Detection source, alert identifier, severity, and timestamp               |
| Endpoint                | Hostname, device identifier, operating system, and device status          |
| Event Logs              | Remaining local Security, System, Application, or platform-specific logs  |
| Log Clearing Events     | Relevant Windows event records and log modification evidence              |
| Audit Configuration     | Audit policy, logging configuration, and configuration changes            |
| Process Activity        | Process execution, parent-child relationships, and command-line telemetry |
| Authentication          | Account activity, logon records, and privileged sessions                  |
| File Activity           | Relevant log file deletion, truncation, or modification records           |
| Logging Services        | Logging service status and configuration                                  |
| Log Forwarding          | Endpoint forwarding agent and centralized collection status               |
| SIEM Records            | Available centralized events and ingestion records                        |
| Administrative Activity | Account, privilege, and configuration management events                   |
| Timeline                | Sequence of log impairment and related endpoint activity                  |
| Scope                   | Other affected endpoints, accounts, and logging components                |
| Response Actions        | Containment, recovery, and validation records                             |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- log clearing or rotation is linked to an approved maintenance activity;
- the responsible account and administrative mechanism are authorized;
- the activity matches documented retention or log management procedures;
- logging and forwarding remain compliant with organizational requirements;
- no evidence of associated malicious activity is identified.

Document the change authorization and operational justification before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- logs are cleared or modified unexpectedly;
- the responsible account or process cannot be identified;
- the change lacks an available authorization record;
- unexpected gaps appear in endpoint or centralized telemetry;
- suspicious administrative or process activity is observed;
- additional investigation is required to establish intent.

Continue investigation and maintain appropriate containment controls.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized clearing or deletion of system event logs;
- deliberate modification of audit or logging configuration to reduce visibility;
- log impairment associated with compromised administrative accounts;
- log clearing associated with malware, unauthorized access, or lateral movement;
- attempts to conceal intrusion activity by removing security-relevant records.

Escalate to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether the log impairment was authorized or malicious.

Document:

- evidence collected;
- evidence unavailable;
- affected log sources;
- telemetry limitations;
- affected systems;
- additional investigation requirements;
- current logging and containment status.

## Escalation

Escalate the incident when:

- unauthorized log clearing is confirmed;
- multiple endpoints are affected;
- privileged or administrative accounts are involved;
- centralized logging infrastructure is affected;
- log impairment is associated with malware or ransomware;
- evidence of lateral movement or persistence is identified;
- audit coverage remains impaired;
- critical investigation evidence is unavailable.

## Response Guidance

For confirmed malicious log impairment:

1. Preserve remaining local and centralized telemetry.
2. Identify affected systems, log sources, and accounts.
3. Determine whether the activity is part of a broader compromise.
4. Contain affected endpoints and accounts according to approved procedures.
5. Protect centralized logging and collection infrastructure.
6. Investigate and address unauthorized logging configuration changes.
7. Restore required logging and forwarding mechanisms.
8. Verify event generation, centralized ingestion, and alerting.
9. Review other systems for similar activity.
10. Document the incident timeline, evidence gaps, containment, and recovery state.

Do not treat restored logging as proof that the endpoint is clean. Complete the required compromise and persistence investigation before returning the system to normal operation.

## Related Playbooks

- `playbooks/defense-impairment/disable-defender.md`
- `playbooks/defense-impairment/disable-or-modify-system-firewall.md`
- `playbooks/defense-impairment/credential-security-tool-disabling.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/ransomware-response.md`
- `playbooks/response/isolate-host-response.md`

## Validation

Validate this playbook against controlled Windows, Linux, and macOS logging scenarios and authorized endpoint management environments.

Validation should confirm that:

- log-clearing events can be identified;
- relevant local and centralized evidence can be collected;
- logging interruptions can be distinguished from log deletion;
- administrative changes can be correlated with approved records;
- related endpoint activity can be investigated;
- affected systems and accounts can be scoped;
- containment actions are documented;
- logging and forwarding can be restored and verified.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security validation, and authorized system administration.

Do not clear, overwrite, or modify event logs as part of routine investigation. Preserve available evidence and follow approved organizational procedures when restoring logging configurations.
