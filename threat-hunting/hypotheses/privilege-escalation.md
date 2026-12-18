# Privilege Escalation - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Privilege Escalation  
**Tactic ID:** TA0004  
**Objective:** Identify suspicious activities that may indicate an attacker is attempting to obtain higher-level permissions or privileges within organizational systems.

Privilege escalation techniques allow attackers to gain elevated permissions beyond those initially available. This activity may involve abusing vulnerable services, manipulating access tokens, exploiting weak service permissions, bypassing User Account Control (UAC), or abusing scheduled tasks.

Hunting should focus on unexpected privilege changes, suspicious service configurations, unauthorized token manipulation, unusual process elevation, weak service permissions, and attempts to bypass security controls.

## 2. Hunting Hypothesis

An attacker who has gained access to an organizational system may attempt to elevate privileges to obtain administrative or SYSTEM-level access, execute privileged operations, or gain control over additional system resources.

This activity may involve abusing improperly configured Windows services, modifying service permissions, manipulating access tokens, exploiting unquoted service paths, abusing scheduled tasks, or bypassing UAC.

**Primary hypothesis:**

> An attacker is attempting to obtain elevated privileges on organizational systems by exploiting weak service permissions, abusing privileged services or scheduled tasks, manipulating access tokens, or bypassing Windows security controls.

## 3. Investigation Objectives

- Identify suspicious attempts to obtain elevated privileges.
- Detect unauthorized modifications to Windows service configurations and permissions.
- Investigate services with weak or excessive access permissions.
- Identify suspicious scheduled tasks configured to execute with elevated privileges.
- Detect unusual access token manipulation and privilege assignment.
- Investigate potential User Account Control (UAC) bypass activity.
- Identify services configured with unquoted executable paths.
- Determine processes and accounts responsible for privilege-related changes.
- Correlate privilege escalation activity with suspicious process execution and persistence mechanisms.
- Determine affected systems, accounts, and privilege levels.
- Assess whether observed activity represents unauthorized privilege escalation.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                                            | Technique ID | Description                                                                       |
| ---------------------------------------------------- | ------------ | --------------------------------------------------------------------------------- |
| Abuse Elevation Control Mechanism                    | T1548        | Abusing mechanisms designed to control elevated privileges.                       |
| Bypass User Account Control                          | T1548.002    | Bypassing Windows UAC to execute processes with elevated privileges.              |
| Scheduled Task/Job                                   | T1053        | Abusing scheduled tasks or jobs to execute code with elevated privileges.         |
| Scheduled Task                                       | T1053.005    | Using Windows scheduled tasks to execute processes under privileged accounts.     |
| Access Token Manipulation                            | T1134        | Manipulating access tokens to obtain or use different privileges.                 |
| Token Impersonation/Theft                            | T1134.001    | Impersonating or stealing access tokens to obtain another security context.       |
| Create or Modify System Process                      | T1543        | Creating or modifying system processes to execute code with elevated privileges.  |
| Windows Service                                      | T1543.003    | Creating or modifying Windows services to execute code under privileged accounts. |
| Process Injection                                    | T1055        | Injecting code into another process to execute within its security context.       |
| Exploitation for Privilege Escalation                | T1068        | Exploiting software vulnerabilities to obtain higher privileges.                  |
| Access Token Manipulation: Create Process with Token | T1134.002    | Creating processes using manipulated or stolen access tokens.                     |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Windows Security Event Logs.
- Windows System Event Logs.
- Windows Sysmon telemetry.
- Endpoint Detection and Response (EDR) telemetry.
- Process creation and command-line telemetry.
- Windows service installation and configuration events.
- Service Control Manager logs.
- Windows Task Scheduler operational logs.
- Windows access control and permission change records.
- Windows security token and privilege assignment telemetry.
- User Account Control (UAC) related events.
- PowerShell operational logs.
- Windows Registry modification events.
- Active Directory authentication logs.
- Privileged account activity logs.
- Endpoint configuration and management records.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Processes unexpectedly executing with elevated privileges.
- Unusual transitions from standard user to administrator or SYSTEM contexts.
- Unauthorized modifications to Windows service configurations.
- Services with weak or excessive modification permissions.
- Service executable paths referencing suspicious or unexpected locations.
- Unquoted service paths that may permit unintended executable resolution.
- Scheduled tasks configured to execute under privileged accounts.
- Unexpected changes to scheduled task permissions or execution settings.
- Suspicious access token duplication, impersonation, or manipulation.
- Processes created using unexpected security tokens.
- UAC bypass-related registry or process activity.
- Unexpected assignment or use of sensitive privileges.
- Privilege escalation activity followed by persistence or lateral movement.
- Multiple privilege escalation indicators originating from the same account or endpoint.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving privilege escalation, suspicious process elevation, service modifications, or token manipulation.
- Identify affected endpoints, users, processes, and relevant time windows.
- Record suspicious service names, task names, executable paths, and process identifiers.
- Identify the original and resulting security contexts where available.
- Determine the suspected privilege escalation mechanism.
- Identify whether the affected endpoint was previously associated with suspicious activity.

### Step 2 - Establish the Baseline

- Identify approved administrative accounts and expected privilege levels.
- Determine normal Windows service configurations and permissions.
- Identify authorized scheduled tasks and their execution accounts.
- Review approved service installation and modification procedures.
- Establish expected UAC configurations and security policies.
- Compare observed permission changes with historical endpoint configurations.
- Identify legitimate administrative tools and software deployment activities.

### Step 3 - Analyze Privilege Escalation Mechanisms

- Examine Windows services for unexpected configuration or permission changes.
- Review service executable paths and identify potential unquoted service path weaknesses.
- Investigate service permissions that allow unauthorized users to modify service configurations or executable files.
- Review scheduled task definitions, triggers, actions, and execution accounts.
- Examine suspicious access token duplication, impersonation, or manipulation.
- Investigate processes potentially associated with UAC bypass techniques.
- Determine which processes and accounts initiated the identified changes.

### Step 4 - Investigate Potential Compromise

- Analyze executable files and scripts associated with suspicious services or scheduled tasks.
- Review file paths, signatures, hashes, and associated process execution.
- Determine whether suspicious processes executed with elevated privileges.
- Investigate unexpected access to privileged security contexts.
- Review process ancestry and command-line arguments.
- Identify whether privileged operations were performed outside approved administrative procedures.
- Determine whether the activity is associated with known malicious behavior or unauthorized system changes.

### Step 5 - Correlate Related Activity

- Correlate privilege escalation attempts with preceding initial access and execution events.
- Review related credential access and persistence activity.
- Investigate suspicious service creation or scheduled task modifications following privilege escalation.
- Examine subsequent lateral movement and account manipulation.
- Review command-and-control activity associated with elevated processes.
- Identify additional endpoints or accounts potentially affected.
- Determine whether elevated privileges were used to maintain access, disable security controls, or execute further malicious activity.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized administrative operations, approved software installation, legitimate service configuration, or expected privilege usage.
- **Suspicious:** Unexpected privilege-related activity exists, but unauthorized privilege escalation or malicious intent is not established.
- **Malicious:** Evidence supports unauthorized privilege escalation, exploitation of weak permissions, token manipulation, or execution with elevated privileges.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent or outcome.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble privilege escalation include:

- Authorized software installations and updates.
- Approved Windows service configuration changes.
- Legitimate scheduled tasks running under SYSTEM or administrator accounts.
- Authorized system administration and maintenance.
- Endpoint management and configuration management tools.
- Software deployment and patch management.
- Approved security testing and vulnerability assessments.
- Legitimate use of administrative utilities.
- Authorized service account configuration changes.
- Enterprise monitoring and security agent updates.
- Approved privilege management solutions.

Validate the process, account, executable path, service configuration, task definition, software publisher, and administrative authorization before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Suspicious process execution with elevated privileges.
- Unauthorized Windows service creation or modification.
- Weak or unexpected service permissions.
- Suspicious unquoted service paths.
- Scheduled tasks configured with elevated privileges.
- Unauthorized scheduled task modifications.
- Suspicious access token manipulation.
- Unexpected token impersonation or duplication.
- UAC bypass-related activity.
- Privilege escalation followed by persistence or lateral movement.
- Processes performing privileged operations from unusual locations.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/persistence-removal-response.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/lateral-movement-response.md`
- `playbooks/response/account-compromise-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious privilege escalation activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Suspicious process execution with elevated privileges.
- Windows service creation and modification.
- Service permission changes.
- Unquoted service path identification.
- Scheduled task creation and modification.
- Scheduled tasks executing under privileged accounts.
- Suspicious access token manipulation.
- Token impersonation and duplication.
- UAC bypass-related process and registry activity.
- Privilege escalation followed by persistence.
- Privilege escalation associated with lateral movement.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized privilege escalation, such as exploitation of weak service permissions, unauthorized modification of privileged services or scheduled tasks, suspicious token manipulation, or UAC bypass activity resulting in elevated execution.

The hypothesis is not supported when observed privilege-related activity is consistent with authorized administrative operations, approved software deployment, legitimate service configuration, or expected system behavior and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish whether unauthorized privilege escalation occurred, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected endpoints and user accounts.
- Original and resulting privilege levels, where available.
- Identified privilege escalation mechanisms.
- Windows service names and configuration changes.
- Service executable paths and permission details.
- Scheduled task names, triggers, actions, and execution accounts.
- Access token manipulation indicators.
- UAC bypass-related evidence.
- Relevant process identifiers, command lines, and parent processes.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Evidence of unauthorized privilege changes or elevated execution.
- Related persistence, credential access, and lateral movement activity.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
