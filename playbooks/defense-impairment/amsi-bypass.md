---
id: "amsi-bypass"
name: "AMSI Bypass and Impairment Response"
category: "defense-impairment"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-24T14:40:00Z"
updated_at: "2026-12-24T14:40:00Z"
description: "Detects and investigates suspected attempts to bypass, patch, or impair the Windows Antimalware Scan Interface and coordinates containment and recovery of affected endpoints."
objective: "Determine whether AMSI inspection was bypassed or impaired, identify the responsible activity and affected systems, investigate associated script execution, and restore trusted endpoint inspection and monitoring."
severity: "high"
mitre_attack:
  - "T1685"
triggers:
  - "EDR detects suspicious modification of AMSI-related components or memory."
  - "PowerShell or another AMSI-integrated scripting host exhibits unexpected inspection behavior."
  - "Endpoint telemetry identifies suspicious script execution associated with AMSI impairment."
  - "Security monitoring reports an attempt to interfere with antimalware scanning."
  - "Unexpected changes to endpoint security components or related process memory are detected."
  - "Threat hunting identifies activity associated with known AMSI bypass behavior."
prerequisites:
  - "Access to Microsoft Defender Antivirus operational logs."
  - "Access to PowerShell and endpoint process telemetry."
  - "Access to endpoint detection and response alerts."
  - "Access to identity and administrative activity logs."
  - "Authorized endpoint isolation and remediation capabilities."
tags:
  - "defense-impairment"
  - "amsi"
  - "antimalware"
  - "powershell"
  - "script-execution"
  - "defense-evasion"
  - "endpoint-security"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1685/"
  - "https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal"
  - "https://learn.microsoft.com/en-us/defender-endpoint/amsi-on-mdav"
  - "https://learn.microsoft.com/en-us/powershell/scripting/learn/security-features"
steps:
  - id: "identify-amsi-alert"
    order: 1
    name: "Identify AMSI Impairment Alert"
    action: "investigate"
    description: "Identify the detection source, affected endpoint, alert timestamp, reported AMSI-related activity, and initial security context."
    expected_result: "The suspected AMSI impairment event and affected endpoint are identified."
  - id: "preserve-initial-evidence"
    order: 2
    name: "Preserve Initial Evidence"
    action: "collect"
    description: "Preserve relevant Defender alerts, script execution records, process telemetry, endpoint security events, and administrative activity before performing remediation."
    expected_result: "Available evidence and its collection context are preserved."
  - id: "verify-amsi-and-protection-state"
    order: 3
    name: "Verify AMSI and Protection State"
    action: "analyze"
    description: "Review the affected scripting hosts, antimalware provider state, Defender protection status, and available inspection telemetry to determine whether AMSI inspection is operating as expected."
    expected_result: "The affected components and available evidence of AMSI inspection status are established."
  - id: "investigate-amsi-related-changes"
    order: 4
    name: "Investigate AMSI-Related Changes"
    action: "investigate"
    description: "Review suspicious process activity, memory modification alerts, script execution records, security configuration changes, and administrative activity associated with the suspected impairment."
    expected_result: "The origin, timeline, and authorization status of the suspected AMSI impairment are assessed."
  - id: "correlate-script-and-endpoint-activity"
    order: 5
    name: "Correlate Script and Endpoint Activity"
    action: "analyze"
    description: "Correlate AMSI-related alerts with PowerShell execution, script block logging, process ancestry, suspicious payloads, persistence mechanisms, and other endpoint activity."
    expected_result: "Related malicious activity and the likely cause of the suspected AMSI impairment are identified."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify other affected endpoints, accounts, and scripting environments. Apply approved containment measures when unauthorized activity or an active threat is identified."
    expected_result: "The incident scope is established and identified ongoing threats are contained."
  - id: "restore-and-validate-inspection"
    order: 7
    name: "Restore and Validate Inspection"
    action: "recover"
    description: "Restore approved endpoint security configuration and verify antimalware provider health, Defender protection, scripting host inspection, and endpoint telemetry through authorized procedures."
    expected_result: "Endpoint inspection and security monitoring are restored and verified."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document the evidence, affected endpoints, identified cause, containment and recovery actions, and remaining risks."
    expected_result: "The AMSI impairment investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "amsi-bypass"
---

# AMSI Bypass and Impairment Response

## Purpose

This playbook provides a structured response procedure for suspected or confirmed attempts to bypass, patch, or impair the Windows Antimalware Scan Interface (AMSI).

AMSI enables applications and scripting environments to submit content to installed antimalware products for inspection. It is integrated with components including PowerShell, Windows Script Host, and other supported scripting environments.

An attacker may attempt to interfere with AMSI inspection to execute malicious scripts while reducing the likelihood of detection.

Not every AMSI-related alert indicates a successful bypass. Security testing, application compatibility issues, antimalware provider problems, and suspicious but unsuccessful attempts may produce related telemetry.

The objective is to establish whether AMSI inspection was impaired, identify the responsible activity and affected systems, investigate associated script execution, and restore trusted endpoint inspection.

## MITRE ATT&CK

| Technique | Name                    | Relevance                                                                                                                             |
| --------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| T1685     | Disable or Modify Tools | Relevant when an adversary patches, disables, or otherwise interferes with AMSI to reduce antimalware inspection and avoid detection. |

MITRE ATT&CK documents AMSI impairment as an example of security tool interference. This mapping is a parent technique; it does not imply that every AMSI-related alert represents a confirmed bypass.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- EDR detects suspicious modification of AMSI-related components or process memory.
- PowerShell or another supported scripting host exhibits unexpected inspection behavior.
- Defender reports suspicious script activity associated with AMSI.
- Security monitoring identifies attempts to interfere with antimalware scanning.
- Suspicious script execution occurs alongside endpoint protection anomalies.
- Threat hunting identifies behavior associated with known AMSI impairment activity.
- Endpoint security telemetry becomes inconsistent during suspicious script execution.

## Scope

The investigation should consider:

- affected hostname and device identifier;
- Windows version and PowerShell version;
- affected scripting host;
- Microsoft Defender Antivirus status;
- registered antimalware provider status;
- AMSI-related alerts and detections;
- PowerShell script block logging;
- process creation and parent-child relationships;
- suspicious process memory activity;
- script and payload execution;
- administrative accounts and sessions;
- endpoint security configuration;
- EDR reporting status;
- related malware and persistence indicators;
- other potentially affected endpoints.

## Investigation Procedure

### Step 1 - Identify AMSI Impairment Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- affected hostname;
- device identifier;
- affected scripting host;
- reported AMSI-related behavior;
- associated process and account, where available;
- initial detection context.

Determine whether the alert indicates an attempted modification, a suspected successful impairment, or suspicious script execution without confirmed AMSI interference.

Record the original alert details before performing remediation.

### Step 2 - Preserve Initial Evidence

Preserve available evidence before changing the affected endpoint.

Collect:

- Microsoft Defender Antivirus alerts;
- EDR process and memory telemetry;
- PowerShell script block logs;
- relevant process execution records;
- suspicious script or payload files;
- endpoint security configuration;
- administrative activity;
- relevant authentication records;
- available incident and threat intelligence context.

Record evidence collection timestamps and the systems from which the evidence was obtained.

Avoid terminating suspicious processes or deleting files before required evidence has been preserved, unless immediate containment is necessary to prevent further harm.

### Step 3 - Verify AMSI and Protection State

Determine whether the affected scripting environments and antimalware components are operating as expected.

Review:

- Microsoft Defender Antivirus operational status;
- antimalware provider availability;
- real-time protection status;
- PowerShell version and execution environment;
- relevant application and scripting host behavior;
- available AMSI-related detection telemetry;
- endpoint security policy;
- EDR connectivity and reporting status.

Where authorized, inspect Defender protection status using:

```powershell
Get-MpComputerStatus | Select-Object `
    AMServiceEnabled, `
    AntivirusEnabled, `
    RealTimeProtectionEnabled, `
    BehaviorMonitorEnabled, `
    IsTamperProtected, `
    AntivirusSignatureLastUpdated
```

Review relevant PowerShell logging configuration and confirm whether script block logging is enabled according to organizational policy.

Do not interpret the absence of an AMSI alert as proof that AMSI inspection was bypassed or that the endpoint is clean. AMSI inspection and security event generation depend on the application, antimalware provider, configuration, and available telemetry.

**Expected outcome:** The affected scripting environments, endpoint protection state, and available evidence of AMSI inspection are documented.

### Step 4 - Investigate AMSI-Related Changes

Investigate suspicious activity associated with the reported AMSI impairment.

Review:

- EDR alerts involving process memory modification;
- suspicious modifications to security-related components;
- unexpected module or library loading;
- unusual PowerShell process behavior;
- suspicious script execution;
- administrative activity preceding the alert;
- endpoint security configuration changes;
- related antimalware detections.

Review relevant Windows event sources, including:

| Event Source                                   | Event ID / Data | Investigation Relevance                                                                   |
| ---------------------------------------------- | --------------- | ----------------------------------------------------------------------------------------- |
| Microsoft-Windows-Windows Defender/Operational | 1116            | Malware or potentially unwanted software detection; inspect detection source and details. |
| Microsoft-Windows-Windows Defender/Operational | 1117            | Antimalware action taken in response to a detection.                                      |
| Microsoft-Windows-PowerShell/Operational       | 4104            | Script block logging; provides script content when the relevant logging is enabled.       |
| Microsoft-Windows-PowerShell/Operational       | 4103            | Module logging; provides module and command pipeline details when configured.             |
| Microsoft-Windows-PowerShell/Operational       | 400, 403        | PowerShell engine lifecycle events that may help establish execution context.             |

Event availability depends on operating system version, provider configuration, and logging policy. These events are investigation sources, not standalone proof of AMSI bypass.

For relevant records, capture:

- event timestamp;
- event identifier;
- process name and identifier;
- account and logon context;
- script or command details, where available;
- related detection information;
- associated endpoint activity.

Do not attempt to reproduce bypass behavior on production endpoints.

**Expected outcome:** The suspected AMSI impairment timeline and associated endpoint activity are documented.

### Step 5 - Correlate Script and Endpoint Activity

Investigate script execution and related endpoint behavior around the suspected impairment period.

Review:

- PowerShell process creation and parent-child relationships;
- script block and module logging;
- encoded or obfuscated script activity;
- suspicious in-memory execution indicators;
- unusual application or scripting host behavior;
- downloaded or newly created script files;
- administrative and privileged account activity;
- scheduled task creation or modification;
- service and persistence changes;
- related malware detections;
- attempts to impair other security controls.

Correlate available script content and process telemetry with EDR detections and threat intelligence.

Determine whether the suspected AMSI impairment was isolated or associated with a broader intrusion.

**Expected outcome:** Related malicious script execution, potential persistence, and the likely cause of AMSI impairment are documented.

### Step 6 - Determine Scope and Contain the Threat

Determine whether the incident affects additional endpoints, accounts, or scripting environments.

Investigate:

- other endpoints with similar AMSI-related alerts;
- accounts used to execute suspicious scripts;
- shared administrative credentials;
- endpoints running similar payloads;
- related PowerShell or scripting activity;
- other impaired security components;
- evidence of lateral movement or persistence.

When unauthorized activity or an active threat is identified, apply approved containment measures.

Depending on the incident, consider:

- isolating affected endpoints through the organization's EDR platform;
- restricting compromised administrative accounts;
- blocking identified malicious indicators;
- preventing further execution of identified malicious scripts;
- coordinating containment with endpoint and identity administrators.

Do not disable legitimate scripting or security services indiscriminately. Consider operational impact and follow the organization's incident-response authorization process.

Document systems that could not be examined and any limitations affecting the investigation.

**Expected outcome:** The incident scope is established and identified ongoing threats are contained.

### Step 7 - Restore and Validate Inspection

Restore the approved endpoint security configuration through authorized management mechanisms.

Review and address:

- unauthorized modifications to security-related components;
- compromised administrative access;
- malicious scripts and payloads;
- identified persistence mechanisms;
- antimalware provider health;
- Defender protection configuration;
- PowerShell and scripting host security policy;
- EDR connectivity and reporting.

After restoration, verify:

- Microsoft Defender Antivirus is operational;
- real-time protection matches the approved baseline;
- the registered antimalware provider is available;
- supported scripting environments operate under approved security policy;
- relevant PowerShell logging is enabled;
- endpoint telemetry is reporting correctly;
- identified malicious activity is no longer active.

Where AMSI inspection cannot be independently verified through available telemetry, document that limitation rather than claiming successful validation.

Do not attempt to bypass Tamper Protection or modify AMSI internals as a recovery method.

Do not return the endpoint to normal operation until required containment and recovery checks are complete.

**Expected outcome:** Endpoint protection and available script inspection telemetry are restored to the approved operational state.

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
| Endpoint                | Hostname, device identifier, Windows version, and device status          |
| Scripting Host          | PowerShell version and affected application or scripting environment     |
| Defender Status         | Antivirus, real-time protection, and antimalware provider state          |
| AMSI Telemetry          | Available AMSI-related alerts and inspection evidence                    |
| PowerShell Logs         | Script block, module, and engine lifecycle records                       |
| Process Activity        | Process execution, parent-child relationships, and memory-related alerts |
| Script Content          | Relevant scripts, command lines, and suspicious payloads                 |
| Administrative Activity | Account, privilege, and configuration management events                  |
| Persistence             | Relevant scheduled tasks, services, and startup changes                  |
| EDR Telemetry           | Endpoint alerts, detection events, and reporting status                  |
| Timeline                | Sequence of suspected impairment and related script execution            |
| Scope                   | Other affected endpoints, accounts, and security components              |
| Response Actions        | Containment, recovery, and validation records                            |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the activity is linked to an approved security test or administrative action;
- the responsible account and process are authorized;
- the activity matches documented change or testing procedures;
- endpoint protection remains compliant with organizational requirements;
- no evidence of associated malicious activity is identified.

Document the authorization and operational justification before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- AMSI-related components exhibit unexpected behavior;
- the responsible process or account cannot be identified;
- suspicious script execution is observed;
- endpoint inspection telemetry is incomplete or inconsistent;
- additional investigation is required to establish whether inspection was impaired.

Continue investigation and maintain appropriate containment controls.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized modification or impairment of AMSI;
- malicious interference with antimalware inspection;
- AMSI impairment associated with suspicious script execution;
- malicious payload execution intended to avoid antimalware inspection;
- AMSI impairment associated with malware, persistence, or a broader intrusion.

Escalate to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether AMSI inspection was intentionally impaired or whether suspicious activity was malicious.

Document:

- evidence collected;
- evidence unavailable;
- telemetry limitations;
- affected endpoints;
- additional investigation requirements;
- current protection and containment status.

## Escalation

Escalate the incident when:

- unauthorized AMSI impairment is confirmed;
- malicious scripts or payloads are identified;
- privileged or administrative accounts are involved;
- multiple endpoints are affected;
- AMSI impairment is associated with malware or ransomware;
- persistence or lateral movement is identified;
- endpoint inspection cannot be restored or verified;
- multiple security controls are impaired.

## Response Guidance

For confirmed malicious AMSI impairment:

1. Preserve Defender, EDR, PowerShell, and process telemetry.
2. Identify affected endpoints, accounts, and scripting environments.
3. Determine whether the activity is part of a broader compromise.
4. Contain affected endpoints and accounts according to approved procedures.
5. Investigate and remove identified malicious scripts and payloads.
6. Identify and address persistence mechanisms.
7. Restore approved endpoint security configuration through authorized management mechanisms.
8. Verify Defender protection and available script inspection telemetry.
9. Review other endpoints for similar activity.
10. Document the incident timeline, evidence, containment, and recovery state.

Do not treat restored endpoint protection as proof that the endpoint is clean. Complete the required malware and persistence investigation before returning the system to normal operation.

## Related Playbooks

- `playbooks/defense-impairment/disable-defender.md`
- `playbooks/defense-impairment/credential-security-tool-disabling.md`
- `playbooks/defense-impairment/event-log-clearing.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`

## Validation

Validate this playbook against controlled Windows endpoint security scenarios and authorized Microsoft Defender environments.

Validation should confirm that:

- AMSI-related alerts can be identified;
- relevant Defender and PowerShell telemetry can be collected;
- suspicious process and script activity can be correlated;
- authorized testing can be distinguished from unauthorized activity;
- affected endpoints and accounts can be scoped;
- containment actions are documented;
- endpoint protection can be restored through authorized procedures;
- available inspection and EDR telemetry can be verified.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security validation, and authorized endpoint administration.

Do not provide or execute AMSI bypass code as part of routine investigation. Do not patch AMSI components, disable antimalware inspection, or bypass endpoint protection controls on production systems.
