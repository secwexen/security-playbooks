---
id: "disable-defender"
name: "Microsoft Defender Disablement Response"
category: "defense-impairment"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-21T11:35:00Z"
updated_at: "2026-12-21T11:35:00Z"
description: "Detects and investigates unauthorized attempts to disable, weaken, or modify Microsoft Defender Antivirus protections and coordinates containment and recovery of affected endpoints."
objective: "Determine whether Microsoft Defender protections were intentionally or unintentionally impaired, identify the responsible activity and affected endpoints, contain associated threats, and restore the endpoint to a trusted protection state."
severity: "high"
mitre_attack:
  - "T1562.001"
triggers:
  - "Microsoft Defender real-time protection is unexpectedly disabled."
  - "Microsoft Defender Antivirus configuration changes without an approved change record."
  - "Tamper Protection reports blocked or suspicious configuration changes."
  - "Microsoft Defender Antivirus services or protection features stop unexpectedly."
  - "Unexpected changes to antivirus exclusions or security settings are detected."
  - "EDR or SIEM reports suspicious attempts to impair endpoint protection."
  - "Threat hunting identifies suspicious activity targeting Microsoft Defender."
prerequisites:
  - "Access to Microsoft Defender Antivirus operational logs."
  - "Access to endpoint detection and response telemetry."
  - "Access to endpoint configuration and security management records."
  - "Access to identity and administrative activity logs."
  - "Authorized endpoint isolation and remediation capabilities."
tags:
  - "defense-impairment"
  - "microsoft-defender"
  - "antivirus"
  - "tamper-protection"
  - "endpoint-security"
  - "defense-evasion"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1562/001/"
  - "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus"
  - "https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-windows-configure"
  - "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-problems-with-tamper-protection"
steps:
  - id: "identify-alert"
    order: 1
    name: "Identify Defender Protection Alert"
    action: "investigate"
    description: "Identify the detection source, affected endpoint, alert timestamp, reported protection change, and initial security context."
    expected_result: "The suspected Defender impairment event and affected endpoint are identified."
  - id: "preserve-evidence"
    order: 2
    name: "Preserve Initial Evidence"
    action: "collect"
    description: "Preserve relevant alerts, Defender operational events, endpoint telemetry, configuration details, and available administrative change records before performing remediation."
    expected_result: "The initial evidence and event context are preserved for investigation."
  - id: "verify-protection-state"
    order: 3
    name: "Verify Defender Protection State"
    action: "analyze"
    description: "Determine the current state of Microsoft Defender Antivirus, real-time protection, Tamper Protection, security intelligence updates, and relevant protection settings. Distinguish an actual protection impairment from a reporting delay or expected configuration state."
    expected_result: "The affected protection components and their current configuration state are established."
  - id: "investigate-configuration-changes"
    order: 4
    name: "Investigate Protection Configuration Changes"
    action: "investigate"
    description: "Review Defender configuration-change events, security management policies, administrative activity, account usage, and approved change records to identify when and how the protection settings changed."
    expected_result: "The origin, timeline, and authorization status of the configuration changes are assessed."
  - id: "correlate-endpoint-activity"
    order: 5
    name: "Correlate Related Endpoint Activity"
    action: "analyze"
    description: "Correlate Defender impairment events with process execution, script activity, service changes, scheduled tasks, suspicious files, security exclusions, and other endpoint behavior around the same period."
    expected_result: "Potentially related malicious activity and the likely cause of the protection impairment are identified."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify other affected endpoints, accounts, and related security controls. When unauthorized impairment or associated malicious activity is suspected, apply approved containment measures such as endpoint isolation, account restriction, or blocking identified malicious indicators."
    expected_result: "The affected environment is scoped and ongoing unauthorized activity is contained where necessary."
  - id: "restore-defender-protection"
    order: 7
    name: "Restore and Validate Defender Protection"
    action: "recover"
    description: "Restore the approved Defender configuration through the organization's authorized management mechanism. Verify Tamper Protection, real-time protection, security intelligence updates, exclusions, and endpoint reporting. Investigate and remove identified causes of impairment before returning the endpoint to normal operation."
    expected_result: "Defender protection is restored to the approved state and its operational status is verified."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation, document the evidence, affected endpoints, identified cause, containment and recovery actions, and any remaining risks or follow-up requirements."
    expected_result: "The Defender impairment investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "disable-defender"
---

# Microsoft Defender Disablement Response

## Purpose

This playbook provides a structured response procedure for suspected or confirmed unauthorized impairment of Microsoft Defender Antivirus protections.

An attacker may attempt to disable security tools or modify their configuration to reduce endpoint visibility and avoid detection. Such activity is mapped to **T1562.001 - Impair Defenses: Disable or Modify Tools** in MITRE ATT&CK.

Not every Defender configuration change is malicious. Security administration, policy deployment, troubleshooting, product updates, and migration to another endpoint security solution can produce legitimate changes.

The objective is to establish whether protection was improperly impaired, identify the cause and affected systems, contain associated threats, and restore the endpoint to an approved security state.

## MITRE ATT&CK

| Technique | Name                                     | Relevance                                                                                                                                  |
| --------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Relevant when an adversary disables or modifies Microsoft Defender Antivirus or other security tooling to impair detection and protection. |

Technique applicability must be established from observed behavior. A Defender configuration change alone does not confirm adversarial activity.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Real-time protection is unexpectedly disabled.
- Microsoft Defender Antivirus configuration changes without an approved change record.
- Tamper Protection reports blocked attempts to modify protected settings.
- Defender protection features or services stop unexpectedly.
- Antivirus exclusions are added or modified without authorization.
- Endpoint telemetry identifies suspicious activity targeting Defender processes, services, or configuration.
- Security monitoring reports a loss of endpoint protection or visibility.

## Scope

The investigation should consider:

- affected endpoint;
- hostname and device identifier;
- operating system and version;
- Microsoft Defender Antivirus status;
- real-time protection status;
- Tamper Protection status;
- security intelligence update status;
- antivirus exclusions;
- Defender configuration changes;
- relevant Windows Defender operational events;
- process and script execution;
- service and scheduled-task changes;
- administrative accounts and sessions;
- endpoint management policies;
- EDR reporting status;
- related alerts and affected endpoints.

## Investigation Procedure

### Step 1 - Identify Defender Protection Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- affected hostname;
- device identifier;
- reported protection component;
- reported configuration change;
- initial detection context.

Record whether the alert indicates an actual protection change, an attempted change blocked by Tamper Protection, or a loss of endpoint telemetry.

Preserve the original alert details before performing remediation.

### Step 2 - Preserve Initial Evidence

Collect available evidence before making configuration changes.

Preserve:

- Microsoft Defender Antivirus operational events;
- EDR alerts and endpoint telemetry;
- relevant process execution records;
- security configuration details;
- administrative activity;
- endpoint management policy information;
- relevant timestamps and event identifiers.

Record the evidence collection time and the systems from which the evidence was obtained.

Avoid deleting suspicious files, clearing logs, or changing security settings before required evidence has been preserved.

### Step 3 - Verify Defender Protection State

Determine the current security state of the affected endpoint.

Review:

- Microsoft Defender Antivirus operational status;
- real-time protection;
- behavior monitoring;
- Tamper Protection;
- security intelligence update status;
- antivirus exclusions;
- endpoint detection and response connectivity;
- active endpoint security policies.

Where authorized, use the following PowerShell command to inspect relevant protection status:

```powershell
Get-MpComputerStatus | Select-Object `
    AMServiceEnabled, `
    AntivirusEnabled, `
    RealTimeProtectionEnabled, `
    BehaviorMonitorEnabled, `
    IsTamperProtected, `
    AntivirusSignatureLastUpdated
```

Compare the reported state with the organization's approved endpoint security baseline.

A missing or stale management-console status should not automatically be interpreted as proof that local protection is disabled. Correlate local endpoint state with management and EDR telemetry.

**Expected outcome:** The affected Defender components, their current state, and any deviation from the approved security baseline are documented.

### Step 4 - Investigate Protection Configuration Changes

Review the following event log:

`Microsoft-Windows-Windows Defender/Operational`

Pay particular attention to:

| Event ID | Event Description                          | Investigation Relevance                                      |
| -------- | ------------------------------------------ | ------------------------------------------------------------ |
| 5000     | Real-time protection enabled               | May indicate protection was restored.                        |
| 5001     | Real-time protection disabled              | Indicates a real-time protection state change.               |
| 5004     | Real-time protection feature configured    | Helps identify changes to individual protection features.    |
| 5007     | Antimalware platform configuration changed | Provides old and new configuration values for investigation. |
| 5012     | Antivirus scanning disabled                | Indicates antivirus scanning was disabled.                   |
| 5013     | Tamper Protection blocked a change         | Indicates an attempted modification was blocked.             |

For relevant events, record:

- event timestamp;
- event identifier;
- affected configuration;
- previous value;
- new value, where available;
- initiating account or process, if available;
- related administrative activity.

Correlate the events with approved change requests, Group Policy, Intune, Configuration Manager, and other authorized endpoint management activity.

Do not assume that every configuration-change event represents malicious activity.

**Expected outcome:** The protection-change timeline and authorization status are established, with relevant administrative or management activity identified.

### Step 5 - Correlate Related Endpoint Activity

Investigate endpoint activity around the identified configuration-change period.

Review:

- process creation and parent-child process relationships;
- PowerShell and script execution telemetry;
- suspicious administrative tools;
- service installation, modification, or termination;
- scheduled task creation or modification;
- unauthorized antivirus exclusions;
- suspicious file creation or execution;
- account and privilege changes;
- related malware or ransomware detections;
- attempts to impair other security controls.

Determine whether Defender impairment occurred independently or as part of a broader intrusion.

Correlate suspicious activity with relevant detection rules and threat intelligence where available.

**Expected outcome:** Related malicious activity, potential persistence, and the likely cause of Defender impairment are documented.

### Step 6 - Determine Scope and Contain the Threat

Determine whether the incident affects additional endpoints or security management components.

Investigate:

- other endpoints with similar Defender configuration changes;
- accounts used to modify security settings;
- shared administrative credentials;
- management policies affecting multiple devices;
- related endpoint alerts;
- suspicious activity on connected systems;
- evidence of lateral movement or additional defense impairment.

When unauthorized activity or an active threat is identified, apply approved containment measures.

Depending on the incident, consider:

- isolating affected endpoints through the organization's EDR platform;
- restricting compromised administrative accounts;
- blocking identified malicious indicators;
- preventing further unauthorized administrative changes;
- coordinating containment with endpoint and identity administrators.

Do not isolate or disable critical production systems without considering operational impact and following the organization's incident-response authorization process.

Document systems that could not be examined and any limitations affecting the investigation.

**Expected outcome:** The incident scope is established and identified ongoing threats are contained.

### Step 7 - Restore and Validate Defender Protection

Restore the approved endpoint protection configuration through authorized management mechanisms.

Review and address:

- unauthorized configuration changes;
- unauthorized antivirus exclusions;
- compromised administrative access;
- malicious processes and persistence mechanisms;
- endpoint management policy inconsistencies;
- Tamper Protection configuration;
- real-time protection state;
- security intelligence update status.

Where Tamper Protection prevents an authorized administrative change, follow Microsoft's documented troubleshooting or management procedures. Do not attempt to bypass Tamper Protection through unauthorized configuration changes.

After restoration, verify:

- Microsoft Defender Antivirus is operational;
- real-time protection is enabled according to policy;
- Tamper Protection matches the approved baseline;
- security intelligence is current;
- unauthorized exclusions have been removed;
- EDR telemetry is reporting correctly;
- no identified malicious activity remains active.

Do not return the endpoint to normal operation until required containment and recovery checks are complete.

**Expected outcome:** Defender protection is restored to the approved security baseline and its operational status is verified.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, recovery, and follow-up actions.

## Evidence to Collect

| Evidence                | Description                                                              |
| ----------------------- | ------------------------------------------------------------------------ |
| Alert                   | Detection source, alert identifier, severity, and timestamp              |
| Endpoint                | Hostname, device identifier, operating system, and device status         |
| Defender Status         | Antivirus, real-time protection, and Tamper Protection state             |
| Configuration           | Previous and current Defender configuration values                       |
| Operational Events      | Relevant Windows Defender event records                                  |
| Process Activity        | Process execution, parent-child relationships, and script activity       |
| Services                | Relevant service status and configuration changes                        |
| Scheduled Tasks         | Relevant task creation or modification records                           |
| Exclusions              | Antivirus exclusion changes and authorization records                    |
| Administrative Activity | Account, privilege, and configuration management events                  |
| Management Policies     | Group Policy, Intune, Configuration Manager, or other management records |
| EDR Telemetry           | Endpoint alerts, detection events, and reporting status                  |
| Timeline                | Sequence of protection changes and related endpoint activity             |
| Scope                   | Other affected endpoints, accounts, and security controls                |
| Response Actions        | Containment, remediation, and recovery records                           |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the configuration change is linked to an approved administrative action;
- the responsible account and management mechanism are authorized;
- the change matches an approved maintenance, troubleshooting, or migration activity;
- the endpoint remains compliant with the organization's security requirements;
- no evidence of associated malicious activity is identified.

Document the change authorization and operational justification before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- Defender protection changes unexpectedly;
- the responsible account or process cannot be identified;
- the change lacks an available authorization record;
- suspicious process or script activity is observed;
- additional investigation is required to establish intent.

Continue investigation and maintain appropriate containment controls.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized disabling or modification of Defender protections;
- malicious attempts to modify security configuration;
- unauthorized changes to antivirus exclusions;
- Defender impairment associated with malware or suspicious administrative activity;
- attempts to impair endpoint visibility as part of a broader intrusion.

Escalate to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether the protection change was authorized or malicious.

Document:

- evidence collected;
- evidence unavailable;
- telemetry limitations;
- affected endpoints;
- additional investigation requirements;
- current protection and containment status.

## Escalation

Escalate the incident when:

- unauthorized Defender impairment is confirmed;
- multiple endpoints are affected;
- privileged or administrative accounts are involved;
- Defender impairment is associated with malware or ransomware;
- persistence or lateral movement is identified;
- multiple security controls are impaired;
- endpoint visibility remains unavailable;
- protection cannot be restored through authorized procedures.

## Response Guidance

For confirmed malicious Defender impairment:

1. Preserve relevant Defender, EDR, process, and administrative telemetry.
2. Identify affected endpoints and accounts.
3. Determine whether the impairment is part of a broader compromise.
4. Contain affected endpoints and accounts according to approved procedures.
5. Investigate and remove identified malicious processes and persistence mechanisms.
6. Review unauthorized exclusions and configuration changes.
7. Restore Defender protection through authorized management mechanisms.
8. Verify endpoint protection and EDR reporting.
9. Review other endpoints for similar activity.
10. Document the incident timeline, evidence, containment, and recovery state.

Do not treat successful restoration of Defender settings as proof that the endpoint is clean. Complete the required malware and persistence investigation before returning the system to normal operation.

## Related Playbooks

- `playbooks/defense-impairment/credential-security-tool-disabling.md`
- `playbooks/defense-impairment/event-log-clearing.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/ransomware-response.md`
- `playbooks/response/isolate-host-response.md`

## Validation

Validate this playbook against controlled endpoint security scenarios and authorized Microsoft Defender management environments.

Validation should confirm that:

- Defender protection-state changes can be identified;
- relevant operational events can be collected and interpreted;
- authorized administrative changes can be distinguished from suspicious activity;
- related endpoint activity can be correlated;
- affected endpoints can be scoped;
- containment actions are documented;
- Defender protection can be restored through authorized procedures;
- endpoint protection and EDR reporting can be verified.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security validation, and authorized endpoint administration.

Do not disable Microsoft Defender protections or bypass Tamper Protection as part of routine investigation. Administrative changes must follow approved organizational procedures and preserve endpoint security wherever possible.
