---
id: "disable-or-modify-system-firewall"
name: "Disable or Modify System Firewall Response"
category: "defense-impairment"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-22T12:00:00Z"
updated_at: "2026-12-22T12:00:00Z"
description: "Detects and investigates unauthorized disabling or modification of host-based firewall services, profiles, policies, and rules across Windows, Linux, and macOS endpoints."
objective: "Determine whether host firewall protections were disabled or improperly modified, identify the responsible activity and affected endpoints, contain associated threats, and restore approved firewall protections."
severity: "high"
mitre_attack:
  - "T1686"
  - "T1686.003"
triggers:
  - "A host-based firewall is unexpectedly disabled or stopped."
  - "Firewall profiles or policies change without an approved change record."
  - "Unexpected inbound or outbound firewall rules are created or modified."
  - "Firewall rules are removed or weakened without authorization."
  - "Endpoint telemetry identifies suspicious firewall configuration commands."
  - "Security monitoring detects unexpected changes to firewall services or configuration."
  - "Threat hunting identifies activity associated with firewall impairment."
prerequisites:
  - "Access to endpoint firewall status and configuration."
  - "Access to operating system security and system logs."
  - "Access to endpoint detection and response telemetry."
  - "Access to firewall management and configuration records."
  - "Authorized endpoint isolation and firewall recovery capabilities."
tags:
  - "defense-impairment"
  - "system-firewall"
  - "windows-firewall"
  - "linux-firewall"
  - "macos-firewall"
  - "firewall-rules"
  - "network-security"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1686/"
  - "https://attack.mitre.org/techniques/T1686/003/"
  - "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration"
  - "https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging"
steps:
  - id: "identify-firewall-alert"
    order: 1
    name: "Identify Firewall Impairment Alert"
    action: "investigate"
    description: "Identify the detection source, affected endpoint, alert timestamp, firewall component, reported configuration change, and initial security context."
    expected_result: "The suspected firewall impairment event and affected endpoint are identified."
  - id: "preserve-firewall-evidence"
    order: 2
    name: "Preserve Initial Evidence"
    action: "collect"
    description: "Preserve relevant alerts, firewall configuration, operating system events, command execution telemetry, and available administrative change records before performing remediation."
    expected_result: "The initial firewall state and relevant investigation evidence are preserved."
  - id: "verify-firewall-state"
    order: 3
    name: "Verify Firewall Protection State"
    action: "analyze"
    description: "Determine the current state of host firewall services, profiles, policies, and active rules. Compare the observed configuration with the approved endpoint security baseline."
    expected_result: "The affected firewall components and deviations from the approved configuration are identified."
  - id: "investigate-firewall-changes"
    order: 4
    name: "Investigate Firewall Configuration Changes"
    action: "investigate"
    description: "Review firewall rule and policy changes, service state changes, relevant system events, administrative activity, and approved configuration records to establish when and how the firewall was modified."
    expected_result: "The firewall modification timeline, responsible activity, and authorization status are assessed."
  - id: "correlate-related-activity"
    order: 5
    name: "Correlate Related Endpoint and Network Activity"
    action: "analyze"
    description: "Correlate firewall changes with process execution, remote access, network connections, suspicious services, account activity, and other endpoint events to identify related malicious behavior."
    expected_result: "Potentially related intrusion activity and the purpose of the firewall modification are identified."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify other affected endpoints, firewall profiles, accounts, and network segments. Apply approved containment measures when unauthorized firewall impairment or associated malicious activity is identified."
    expected_result: "The incident scope is established and ongoing unauthorized activity is contained where necessary."
  - id: "restore-firewall-protection"
    order: 7
    name: "Restore and Validate Firewall Protection"
    action: "recover"
    description: "Restore the approved firewall configuration through authorized management mechanisms. Verify firewall services, profiles, policies, rules, and endpoint reporting before returning the system to normal operation."
    expected_result: "The host firewall is restored to the approved security baseline and its operational status is verified."
  - id: "document-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation, document the evidence, affected endpoints, identified cause, containment and recovery actions, and any remaining risks or follow-up requirements."
    expected_result: "The firewall impairment investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "disable-or-modify-system-firewall"
---

# Disable or Modify System Firewall Response

## Purpose

This playbook provides a structured response procedure for suspected or confirmed unauthorized disabling or modification of host-based firewall protections.

Host firewalls enforce inbound and outbound network access policies. Unauthorized changes may allow previously blocked communication, expose services, facilitate lateral movement, or create network paths for command-and-control and data exfiltration.

MITRE ATT&CK identifies this behavior under **T1686 - Disable or Modify System Firewall**. The Windows-specific sub-technique is **T1686.003 - Windows Host Firewall**.

The objective is to establish whether firewall protections were improperly impaired, identify the responsible activity and affected systems, contain associated threats, and restore the approved firewall configuration.

This playbook covers host-based firewalls on Windows, Linux, and macOS. Cloud and network-device firewall administration are outside its scope.

## MITRE ATT&CK

| Technique | Name                              | Relevance                                                                                            |
| --------- | --------------------------------- | ---------------------------------------------------------------------------------------------------- |
| T1686     | Disable or Modify System Firewall | Relevant when an adversary disables or modifies host-based or network firewall protections.          |
| T1686.003 | Windows Host Firewall             | Relevant when Windows host firewall services, profiles, policies, or rules are disabled or modified. |

Technique applicability must be established from observed behavior. An authorized firewall policy change is not, by itself, evidence of malicious activity.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- A host firewall service is unexpectedly stopped.
- A firewall profile is disabled without an approved change.
- Unexpected inbound or outbound firewall rules are created.
- Existing firewall rules are modified to permit previously restricted traffic.
- Firewall rules are deleted without authorization.
- Firewall configuration changes originate from unusual accounts, processes, or endpoints.
- EDR, SIEM, or threat hunting identifies suspicious firewall modification activity.

## Scope

The investigation should consider:

- affected endpoint;
- hostname and device identifier;
- operating system and version;
- firewall product and service;
- firewall profiles;
- active firewall policies;
- inbound and outbound rules;
- rule names and identifiers;
- allowed ports and protocols;
- remote and local addresses;
- firewall service state;
- configuration management policies;
- administrative accounts and sessions;
- process and command execution;
- network connections;
- related endpoints and network segments;
- relevant alerts and security events.

## Investigation Procedure

### Step 1 - Identify Firewall Impairment Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- affected hostname;
- device identifier;
- operating system;
- firewall product;
- reported configuration or service change;
- initial detection reason.

Establish whether the alert indicates a disabled firewall, a modified rule, a policy change, or an attempted change that was blocked.

Preserve the original alert context before performing remediation.

### Step 2 - Preserve Initial Evidence

Collect available evidence before changing firewall configuration.

Preserve:

- firewall status and active configuration;
- current firewall rules and profiles;
- relevant operating system events;
- command execution and process telemetry;
- EDR alerts;
- administrative activity;
- configuration management records;
- relevant timestamps and event identifiers.

Record the evidence collection time and the systems from which the evidence was obtained.

Avoid restoring default firewall settings or deleting suspicious rules before the original configuration has been preserved.

### Step 3 - Verify Firewall Protection State

Determine the current firewall state on the affected endpoint.

For Windows, review firewall profiles, active rules, and the firewall service.

The following PowerShell commands provide read-only configuration information:

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction

Get-NetFirewallRule -PolicyStore ActiveStore |
    Select-Object DisplayName, Enabled, Direction, Action, Profile

Get-Service -Name mpssvc
```

For Linux, identify the active firewall framework and inspect its current configuration.

Examples of read-only inspection commands include:

```bash
sudo nft list ruleset
sudo iptables-save
sudo ufw status verbose
sudo firewall-cmd --state
sudo firewall-cmd --list-all
```

Use only the commands relevant to the firewall framework installed on the endpoint.

For macOS, inspect the application firewall and Packet Filter state where applicable:

```bash
sudo pfctl -s info
sudo pfctl -sr
```

Compare the observed configuration with the approved endpoint security baseline and management policies.

Do not assume that an empty rule set, inactive service, or unavailable command has the same meaning across different firewall implementations.

**Expected outcome:** The active firewall components, current protection state, and deviations from the approved configuration are documented.

### Step 4 - Investigate Firewall Configuration Changes

Review operating system security events, firewall logs, command execution telemetry, and configuration management records.

For Windows, examine the Security event log for relevant firewall policy changes:

| Event ID | Event Description                                  | Investigation Relevance                                    |
| -------- | -------------------------------------------------- | ---------------------------------------------------------- |
| 4946     | A firewall rule was added.                         | Identifies new local firewall rules.                       |
| 4947     | A firewall rule was modified.                      | Identifies changes to existing rules.                      |
| 4948     | A firewall rule was deleted.                       | Identifies removal of firewall rules.                      |
| 4949     | Firewall settings were restored to default values. | May indicate an unexpected configuration reset.            |
| 4950     | A firewall setting changed.                        | Helps identify changes to firewall settings.               |
| 4954     | Windows Firewall Group Policy settings changed.    | Helps correlate policy deployment and management activity. |
| 4956     | Windows Firewall active profile changed.           | Identifies firewall profile transitions.                   |
| 5024     | Windows Firewall service started successfully.     | Provides service-state context.                            |
| 5025     | Windows Firewall service stopped.                  | Indicates a firewall service stop event.                   |
| 5033     | Windows Firewall driver started successfully.      | Provides driver-state context.                             |
| 5034     | Windows Firewall driver stopped.                   | Indicates a firewall driver stop event.                    |

These events depend on the relevant Windows auditing configuration. Absence of an event does not prove that no firewall change occurred.

For Linux and macOS, review available:

- firewall service logs;
- system journal or unified logs;
- audit records;
- firewall configuration file changes;
- package and configuration management activity;
- administrative command execution records.

Correlate the observed changes with approved maintenance, policy deployment, and authorized administrative activity.

**Expected outcome:** The firewall modification timeline and authorization status are established.

### Step 5 - Correlate Related Endpoint and Network Activity

Investigate endpoint and network activity around the firewall modification period.

Review:

- process creation and parent-child relationships;
- command and script execution;
- administrative account usage;
- remote access activity;
- newly exposed listening services;
- unexpected inbound connections;
- unexpected outbound connections;
- suspicious changes to network services;
- related malware or endpoint alerts;
- evidence of lateral movement;
- command-and-control or data exfiltration indicators.

Determine whether the firewall modification was an isolated configuration change or part of a broader intrusion.

Correlate suspicious network activity with the newly added, modified, or removed firewall rules.

**Expected outcome:** Related malicious activity and the potential impact of the firewall modification are documented.

### Step 6 - Determine Scope and Contain the Threat

Determine whether the incident affects additional endpoints or network segments.

Investigate:

- other endpoints with similar firewall changes;
- accounts used to modify firewall settings;
- shared administrative credentials;
- configuration policies affecting multiple endpoints;
- related remote access activity;
- services exposed by the firewall changes;
- suspicious network connections;
- evidence of lateral movement or persistence.

When unauthorized activity or an active threat is identified, apply approved containment measures.

Depending on the incident, consider:

- isolating affected endpoints through the organization's EDR platform;
- restricting compromised administrative accounts;
- blocking identified malicious network indicators;
- restricting unauthorized remote access;
- coordinating with network and endpoint administrators;
- preserving the current firewall configuration for forensic review.

Do not apply broad network restrictions without assessing operational impact, particularly on servers and systems providing critical services.

Document affected systems, containment actions, and investigation limitations.

**Expected outcome:** The incident scope is established and identified ongoing threats are contained.

### Step 7 - Restore and Validate Firewall Protection

Restore the approved firewall configuration through authorized management mechanisms.

Review and address:

- unauthorized firewall rule additions;
- unauthorized rule modifications;
- deleted or weakened security rules;
- disabled firewall profiles;
- stopped firewall services;
- unauthorized administrative changes;
- configuration management inconsistencies.

Restore the required firewall profiles, policies, and rules according to the organization's approved baseline.

Verify:

- the firewall service is operational;
- required firewall profiles are enabled;
- inbound and outbound policies match the approved baseline;
- unauthorized rules have been removed;
- required business services remain functional;
- endpoint security telemetry is reporting correctly;
- no identified malicious activity remains active.

Validate the effective firewall policy rather than relying only on the presence of configured rules.

Do not return the endpoint to normal operation until required containment and recovery checks are complete.

**Expected outcome:** The host firewall is restored to the approved security baseline and its operational status is verified.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, recovery, and follow-up actions.

## Evidence to Collect

| Evidence                 | Description                                                      |
| ------------------------ | ---------------------------------------------------------------- |
| Alert                    | Detection source, identifier, severity, and timestamp            |
| Endpoint                 | Hostname, device identifier, operating system, and status        |
| Firewall State           | Service state, profiles, policies, and active configuration      |
| Firewall Rules           | Added, modified, or deleted rules and their properties           |
| Windows Events           | Relevant Security and firewall operational events                |
| Linux Logs               | Relevant firewall, system journal, and audit records             |
| macOS Logs               | Relevant firewall and unified logging records                    |
| Process Activity         | Process execution, command lines, and parent-child relationships |
| Administrative Activity  | Accounts, sessions, and configuration changes                    |
| Network Activity         | Relevant inbound and outbound connections                        |
| Configuration Management | Group Policy, endpoint management, and approved change records   |
| Timeline                 | Sequence of firewall changes and related activity                |
| Scope                    | Other affected endpoints, accounts, and network segments         |
| Response Actions         | Containment, recovery, and validation records                    |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the firewall change is linked to an approved administrative action;
- the responsible account and management mechanism are authorized;
- the change matches an approved maintenance or configuration deployment;
- the resulting firewall configuration complies with the organization's security baseline;
- no evidence of associated malicious activity is identified.

Document the change authorization and operational justification before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- firewall settings change unexpectedly;
- the responsible account or process cannot be identified;
- the change lacks an available authorization record;
- unexpected inbound or outbound access is permitted;
- related endpoint or network activity requires further investigation.

Continue investigation and maintain appropriate containment controls.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized disabling of host firewall protections;
- unauthorized creation or modification of firewall rules;
- deliberate weakening of inbound or outbound network restrictions;
- firewall impairment associated with malware or suspicious administrative activity;
- firewall changes used to facilitate unauthorized access, lateral movement, command-and-control, or data exfiltration.

Escalate to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether the firewall change was authorized or malicious.

Document:

- evidence collected;
- evidence unavailable;
- telemetry limitations;
- affected endpoints;
- additional investigation requirements;
- current firewall and containment status.

## Escalation

Escalate the incident when:

- unauthorized firewall impairment is confirmed;
- multiple endpoints are affected;
- privileged or administrative accounts are involved;
- exposed services create significant security risk;
- lateral movement or persistence is identified;
- command-and-control or data exfiltration activity is detected;
- firewall protection cannot be restored;
- critical production systems are affected.

## Response Guidance

For confirmed malicious firewall impairment:

1. Preserve firewall configuration, operating system events, and endpoint telemetry.
2. Identify affected endpoints, accounts, and exposed services.
3. Determine whether the modification is part of a broader compromise.
4. Contain affected endpoints and accounts according to approved procedures.
5. Investigate suspicious processes, administrative activity, and network connections.
6. Remove unauthorized firewall changes and address the underlying compromise.
7. Restore the approved firewall configuration.
8. Verify firewall service status, profiles, policies, and effective rules.
9. Confirm that required business services remain operational.
10. Review other endpoints for similar firewall modifications.
11. Document the incident timeline, evidence, containment, and recovery state.

Do not treat restoration of firewall rules as proof that the endpoint is clean. Complete the required investigation for associated malware, persistence, and unauthorized access before returning the system to normal operation.

## Related Playbooks

- `playbooks/defense-impairment/disable-defender.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/lateral-movement-response.md`
- `playbooks/response/data-exfiltration-response.md`

## Validation

Validate this playbook against controlled endpoint firewall scenarios and authorized Windows, Linux, and macOS environments.

Validation should confirm that:

- disabled firewall services and profiles can be identified;
- firewall rule additions, modifications, and deletions can be investigated;
- relevant operating system events and logs can be collected;
- authorized configuration changes can be distinguished from suspicious activity;
- related endpoint and network activity can be correlated;
- affected endpoints and exposed services can be scoped;
- containment actions are documented;
- firewall protections can be restored and verified.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security validation, and authorized endpoint administration.

Firewall changes can affect remote access, business applications, and critical production services. Perform containment and recovery actions only through authorized procedures and coordinate potentially disruptive changes with responsible system owners.
