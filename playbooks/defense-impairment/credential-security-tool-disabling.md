---
id: "credential-security-tool-disabling"
name: "Credential Security Tool Disabling Response"
category: "defense-impairment"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-22T11:00:00Z"
updated_at: "2026-12-22T11:00:00Z"
description: "Detects and investigates unauthorized disabling or modification of credential protection mechanisms, including Windows Credential Guard, LSA protection, and endpoint credential protection controls."
objective: "Determine whether credential protection mechanisms were intentionally impaired, identify the responsible activity and affected systems, contain associated threats, and restore approved credential security controls."
severity: "high"
mitre_attack:
  - "T1685"
triggers:
  - "Windows Credential Guard is unexpectedly disabled or no longer running."
  - "LSA protection configuration changes without an approved change record."
  - "Endpoint security telemetry identifies suspicious activity targeting credential protection controls."
  - "Credential protection services or components stop unexpectedly."
  - "Unauthorized changes to security policies protecting LSASS or credential storage are detected."
  - "Credential dumping alerts occur alongside changes to credential protection settings."
  - "Threat hunting identifies suspicious activity targeting credential protection mechanisms."
prerequisites:
  - "Access to endpoint security and configuration telemetry."
  - "Access to Windows security and system event logs."
  - "Access to endpoint detection and response telemetry."
  - "Access to identity and administrative activity records."
  - "Access to approved endpoint security baselines."
  - "Authorized endpoint containment and recovery capabilities."
tags:
  - "defense-impairment"
  - "credential-protection"
  - "credential-guard"
  - "lsa-protection"
  - "lsass"
  - "credential-security"
  - "endpoint-security"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1685/"
  - "https://attack.mitre.org/mitigations/M1043/"
  - "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/"
  - "https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection"
steps:
  - id: "identify-credential-protection-alert"
    order: 1
    name: "Identify Credential Protection Alert"
    action: "investigate"
    description: "Identify the detection source, affected endpoint, alert timestamp, reported credential protection component, and initial security context."
    expected_result: "The suspected credential protection impairment event and affected endpoint are identified."
  - id: "preserve-initial-evidence"
    order: 2
    name: "Preserve Initial Evidence"
    action: "collect"
    description: "Preserve relevant alerts, endpoint telemetry, credential protection configuration, security events, and available administrative change records before performing remediation."
    expected_result: "The initial credential protection state and investigation evidence are preserved."
  - id: "verify-credential-protection-state"
    order: 3
    name: "Verify Credential Protection State"
    action: "analyze"
    description: "Determine the current state of Credential Guard, LSA protection, virtualization-based security, and relevant endpoint credential protection controls. Compare the observed state with the approved security baseline."
    expected_result: "The affected credential protection components and deviations from the approved configuration are identified."
  - id: "investigate-protection-changes"
    order: 4
    name: "Investigate Credential Protection Changes"
    action: "investigate"
    description: "Review security configuration changes, administrative activity, policy deployments, service events, and relevant endpoint telemetry to establish when and how credential protection was impaired."
    expected_result: "The protection-change timeline, responsible activity, and authorization status are assessed."
  - id: "correlate-credential-access-activity"
    order: 5
    name: "Correlate Related Credential Access Activity"
    action: "analyze"
    description: "Correlate credential protection changes with LSASS access, credential dumping alerts, suspicious process execution, authentication activity, privilege changes, and other endpoint events."
    expected_result: "Potential credential access activity and related malicious behavior are identified."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify other affected endpoints, accounts, and credential protection components. Apply approved containment measures when unauthorized impairment or associated credential theft activity is identified."
    expected_result: "The incident scope is established and ongoing unauthorized activity is contained where necessary."
  - id: "restore-credential-protection"
    order: 7
    name: "Restore and Validate Credential Protection"
    action: "recover"
    description: "Restore approved credential protection settings through authorized management mechanisms. Verify Credential Guard, LSA protection, virtualization-based security, endpoint security controls, and relevant endpoint reporting."
    expected_result: "Credential protection mechanisms are restored to the approved security baseline and their operational status is verified."
  - id: "document-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation, document the evidence, affected endpoints, identified cause, containment and recovery actions, and any remaining risks or follow-up requirements."
    expected_result: "The credential protection impairment investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "credential-security-tool-disabling"
---

# Credential Security Tool Disabling Response

## Purpose

This playbook provides a structured response procedure for suspected or confirmed unauthorized disabling or modification of credential protection mechanisms.

Credential protection mechanisms help prevent unauthorized access to passwords, authentication secrets, hashes, and other sensitive credential material.

An attacker may attempt to impair these protections before performing credential dumping or other credential access activity.

The objective is to establish whether credential protection was improperly impaired, identify the responsible activity and affected systems, investigate potential credential theft, contain associated threats, and restore the approved security configuration.

## MITRE ATT&CK

| Technique | Name                    | Relevance                                                                                                                                         |
| --------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| T1685     | Disable or Modify Tools | Relevant when an adversary disables, degrades, or tampers with security tools and defensive mechanisms, including credential protection controls. |

Credential dumping techniques such as T1003 may be investigated as related activity. They should not automatically be mapped as direct evidence of credential protection impairment.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Credential Guard is unexpectedly disabled or no longer operational.
- LSA protection settings change without an approved administrative action.
- Endpoint security controls protecting credential access are unexpectedly disabled.
- Security configuration changes affect LSASS protection.
- Suspicious administrative activity targets credential protection mechanisms.
- Credential dumping alerts occur alongside unexpected protection changes.
- Threat hunting identifies attempts to weaken credential security controls.

## Scope

The investigation should consider:

- affected endpoint;
- hostname and device identifier;
- operating system and version;
- Credential Guard configuration and runtime state;
- virtualization-based security state;
- LSA protection configuration;
- LSASS access activity;
- endpoint credential protection controls;
- relevant security policies;
- administrative accounts and sessions;
- process and command execution;
- credential dumping alerts;
- authentication activity;
- related endpoints and accounts;
- endpoint security reporting status.

## Investigation Procedure

### Step 1 - Identify Credential Protection Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- affected hostname;
- device identifier;
- reported protection component;
- reported configuration change;
- initial detection reason.

Establish whether the alert indicates an actual protection change, a failed protection initialization, or an attempted change blocked by a security control.

Preserve the original alert context before performing remediation.

### Step 2 - Preserve Initial Evidence

Collect available evidence before changing credential protection settings.

Preserve:

- endpoint security alerts;
- credential protection configuration;
- relevant Windows security and system events;
- endpoint process and command execution telemetry;
- administrative activity;
- endpoint management policy records;
- related credential dumping detections;
- relevant timestamps and event identifiers.

Record the evidence collection time and the systems from which the evidence was obtained.

Avoid restarting affected systems or changing security configuration before required evidence has been preserved, unless immediate containment is necessary.

### Step 3 - Verify Credential Protection State

Determine the current state of credential protection mechanisms.

For Windows endpoints, review:

- Credential Guard configuration;
- Credential Guard runtime status;
- virtualization-based security status;
- LSA protection configuration;
- relevant endpoint security policies;
- endpoint detection and response status.

Where authorized, the following PowerShell command can provide information about virtualization-based security:

```powershell
Get-CimInstance -ClassName Win32_DeviceGuard `
    -Namespace root\Microsoft\Windows\DeviceGuard |
    Select-Object `
        VirtualizationBasedSecurityStatus, `
        SecurityServicesConfigured, `
        SecurityServicesRunning
```

Interpret the results according to the operating system version, hardware capabilities, and organization's security baseline.

A configured protection feature is not necessarily proof that it is currently running. Distinguish configuration state from runtime state.

**Expected outcome:** The affected credential protection components, their current state, and deviations from the approved security baseline are documented.

### Step 4 - Investigate Credential Protection Changes

Review relevant security configuration changes, administrative actions, and endpoint telemetry.

Investigate:

- Credential Guard policy changes;
- LSA protection configuration changes;
- virtualization-based security changes;
- endpoint security policy modifications;
- relevant registry configuration changes;
- service or component failures;
- administrative account usage;
- Group Policy or endpoint management deployments;
- system updates and configuration changes.

Correlate the observed activity with approved maintenance, troubleshooting, operating system updates, and security management activity.

Determine:

- when the protection state changed;
- which component was affected;
- whether the change was authorized;
- which account or management mechanism initiated the change, if available;
- whether the protection change was successful or blocked.

Do not assume that a configuration change or protection initialization failure is malicious without supporting evidence.

**Expected outcome:** The protection-change timeline and authorization status are established.

### Step 5 - Correlate Related Credential Access Activity

Investigate endpoint activity around the credential protection change.

Review:

- suspicious access to LSASS;
- credential dumping alerts;
- suspicious process execution;
- unexpected privileged process activity;
- unauthorized administrative tools;
- abnormal authentication activity;
- suspicious access to credential stores;
- related account and privilege changes;
- endpoint security detections;
- evidence of lateral movement.

Determine whether credential protection impairment occurred independently or as part of an attempt to obtain credentials.

Correlate relevant findings with credential access detections and associated investigation records.

Do not classify a protection change as successful credential theft unless evidence supports that conclusion.

**Expected outcome:** Related credential access activity, potential credential exposure, and the likely cause of protection impairment are documented.

### Step 6 - Determine Scope and Contain the Threat

Determine whether the incident affects additional endpoints, accounts, or credential protection components.

Investigate:

- other endpoints with similar protection changes;
- accounts used to modify security settings;
- shared administrative credentials;
- systems with similar security policy configurations;
- related credential dumping alerts;
- accounts potentially exposed to unauthorized access;
- suspicious authentication activity;
- evidence of lateral movement or persistence.

When unauthorized activity or an active threat is identified, apply approved containment measures.

Depending on the incident, consider:

- isolating affected endpoints through the organization's EDR platform;
- restricting compromised administrative accounts;
- preventing further unauthorized configuration changes;
- revoking exposed sessions or credentials where applicable;
- initiating credential rotation when credential exposure is supported by evidence;
- coordinating containment with identity and endpoint security administrators.

Do not reset every account associated with an affected endpoint without assessing evidence of credential exposure and operational impact.

Document affected systems, containment actions, and investigation limitations.

**Expected outcome:** The incident scope is established and identified ongoing threats are contained.

### Step 7 - Restore and Validate Credential Protection

Restore the approved credential protection configuration through authorized management mechanisms.

Review and address:

- unauthorized Credential Guard changes;
- unauthorized LSA protection changes;
- disabled virtualization-based security features;
- endpoint security policy inconsistencies;
- compromised administrative access;
- identified malicious processes and persistence mechanisms;
- potential credential exposure.

Restore the required protection settings according to the organization's approved endpoint security baseline.

Verify:

- Credential Guard is configured as required;
- Credential Guard is operational where supported;
- LSA protection matches the approved baseline;
- virtualization-based security is functioning as expected;
- endpoint credential protection controls are operational;
- endpoint security telemetry is reporting correctly;
- exposed credentials have been addressed where compromise is confirmed.

Consider hardware, firmware, operating system, and compatibility requirements before restoring virtualization-based protections.

Do not treat successful restoration of protection settings as proof that credentials were not exposed.

**Expected outcome:** Credential protection mechanisms are restored to the approved security baseline and their operational status is verified.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, recovery, and follow-up actions.

## Evidence to Collect

| Evidence                      | Description                                                      |
| ----------------------------- | ---------------------------------------------------------------- |
| Alert                         | Detection source, identifier, severity, and timestamp            |
| Endpoint                      | Hostname, device identifier, operating system, and status        |
| Credential Guard              | Configuration and runtime status                                 |
| LSA Protection                | Configuration state and relevant changes                         |
| Virtualization-Based Security | Configured and running security services                         |
| Security Policies             | Group Policy and endpoint management configuration               |
| Process Activity              | Process execution, command lines, and parent-child relationships |
| LSASS Activity                | Relevant access attempts and security detections                 |
| Credential Access             | Credential dumping alerts and related evidence                   |
| Administrative Activity       | Accounts, sessions, and configuration changes                    |
| Authentication                | Related authentication events and potentially exposed accounts   |
| EDR Telemetry                 | Endpoint alerts, detection events, and reporting status          |
| Timeline                      | Sequence of protection changes and related credential activity   |
| Scope                         | Other affected endpoints, accounts, and security controls        |
| Response Actions              | Containment, recovery, and validation records                    |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the protection change is linked to an approved administrative action;
- the responsible account and management mechanism are authorized;
- the change is explained by documented maintenance or troubleshooting;
- the resulting configuration complies with the organization's security baseline;
- no evidence of related malicious credential access is identified.

Document the change authorization and operational justification before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- credential protection changes unexpectedly;
- the responsible account or process cannot be identified;
- the change lacks an available authorization record;
- suspicious LSASS or credential-store access is observed;
- related credential access activity requires further investigation.

Continue investigation and maintain appropriate containment controls.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized disabling or modification of credential protection mechanisms;
- deliberate impairment of Credential Guard or LSA protection;
- unauthorized modification of endpoint credential security controls;
- credential protection impairment associated with malicious process execution;
- attempts to impair credential protections as part of credential theft or broader intrusion activity.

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

- unauthorized credential protection impairment is confirmed;
- privileged or administrative accounts are involved;
- credential dumping activity is identified;
- multiple endpoints are affected;
- credential exposure is suspected or confirmed;
- lateral movement or persistence is identified;
- credential protection cannot be restored;
- endpoint security visibility remains unavailable.

## Response Guidance

For confirmed malicious credential protection impairment:

1. Preserve endpoint, security configuration, and administrative telemetry.
2. Identify affected endpoints and credential protection components.
3. Determine whether credential theft or exposure occurred.
4. Contain affected endpoints and accounts according to approved procedures.
5. Investigate suspicious LSASS access and related credential dumping activity.
6. Address compromised administrative access and identified malicious mechanisms.
7. Restore approved credential protection settings.
8. Rotate or revoke credentials and sessions when exposure is confirmed or reasonably suspected.
9. Verify Credential Guard, LSA protection, and endpoint security reporting.
10. Review other endpoints for similar protection changes.
11. Document the incident timeline, evidence, containment, and recovery state.

Do not assume that restoring Credential Guard or LSA protection invalidates credentials that may already have been exposed. Address potential credential compromise separately.

## Related Playbooks

- `playbooks/credential-access/credential-dumping.md`
- `playbooks/credential-access/lsass-dump.md`
- `playbooks/credential-access/credential-access.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/defense-impairment/disable-defender.md`

## Validation

Validate this playbook against controlled endpoint security scenarios and authorized Windows environments.

Validation should confirm that:

- Credential Guard configuration and runtime state can be identified;
- LSA protection configuration can be reviewed;
- unauthorized protection changes can be distinguished from approved administrative activity;
- relevant endpoint and administrative telemetry can be collected;
- related credential access activity can be correlated;
- potentially exposed accounts and endpoints can be scoped;
- containment actions are documented;
- credential protection can be restored and verified.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security validation, and authorized endpoint administration.

Do not disable Credential Guard, LSA protection, or endpoint credential security controls during routine investigation. Avoid accessing or extracting credential material as part of validation. Recovery actions must follow approved organizational procedures and preserve required forensic evidence.
