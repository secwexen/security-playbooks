# Credential Access - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Credential Access  
**Tactic ID:** TA0006  
**Objective:** Identify suspicious activities involving credential theft, credential dumping, password attacks, authentication material collection, and unauthorized access to stored credentials.

Credential access activities may target operating system credentials, browser-stored passwords, password managers, authentication tokens, and domain credential stores. Hunting should focus on unusual access to credential material, suspicious authentication patterns, unexpected credential extraction, and activity inconsistent with established administrative or user behavior.

## 2. Hunting Hypothesis

An attacker may attempt to obtain valid credentials or authentication material to gain unauthorized access, escalate privileges, move laterally, or maintain access to organizational systems.

This activity may involve dumping credentials from memory, accessing credential stores, extracting browser passwords, abusing Kerberos authentication, performing password spraying, or accessing domain credential databases.

**Primary hypothesis:**

> An account or process is accessing, extracting, or attempting to obtain authentication material in an unusual manner, potentially enabling unauthorized access to organizational resources.

## 3. Investigation Objectives

- Identify suspicious access to credential stores and authentication material.
- Detect credential dumping and extraction activity.
- Identify password spraying, brute-force, and Kerberos-related attacks.
- Investigate unusual access to LSASS, SAM, NTDS, and DPAPI-related resources.
- Identify suspicious access to browser credential stores and password managers.
- Correlate credential access activity with privilege escalation, lateral movement, and unusual authentication.
- Determine whether the observed activity is consistent with authorized administrative or security operations.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                        | Technique ID | Description                                                                                  |
| -------------------------------- | ------------ | -------------------------------------------------------------------------------------------- |
| OS Credential Dumping            | T1003        | Extracting credentials from operating system components and stores.                          |
| LSASS Memory                     | T1003.001    | Accessing or dumping credentials from LSASS memory.                                          |
| SAM                              | T1003.002    | Extracting credentials from the Security Account Manager database.                           |
| NTDS                             | T1003.003    | Extracting credentials from Active Directory database files.                                 |
| Kerberoasting                    | T1558.003    | Requesting service tickets and attempting to recover service account passwords.              |
| AS-REP Roasting                  | T1558.004    | Requesting authentication data for accounts that do not require Kerberos pre-authentication. |
| Credentials from Web Browsers    | T1555.003    | Extracting credentials stored in web browsers.                                               |
| Windows Credential Manager       | T1555.004    | Accessing credentials stored in Windows Credential Manager.                                  |
| Password Managers                | T1555.005    | Obtaining credentials from password management applications.                                 |
| Password Spraying                | T1110.003    | Attempting a small number of common passwords against multiple accounts.                     |
| Input Capture                    | T1056        | Capturing user input, potentially including credentials.                                     |
| Keylogging                       | T1056.001    | Recording user keystrokes to capture sensitive information.                                  |
| Credentials from Password Stores | T1555        | Obtaining credentials from password storage locations.                                       |
| Credentials from Files           | T1552.001    | Searching files for exposed credentials.                                                     |
| Unsecured Credentials            | T1552        | Obtaining credentials from insecurely stored locations.                                      |
| Steal Web Session Cookie         | T1539        | Obtaining web session cookies to impersonate authenticated users.                            |
| Steal Application Access Token   | T1528        | Obtaining application access tokens for unauthorized access.                                 |
| Steal or Forge Kerberos Tickets  | T1558        | Obtaining or forging Kerberos tickets.                                                       |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Endpoint Detection and Response (EDR) process and memory access telemetry.
- Windows Security Event Logs.
- Windows Sysmon process creation and process access events.
- Active Directory authentication and directory service logs.
- Kerberos authentication logs.
- Identity provider authentication logs.
- Linux authentication and audit logs.
- Endpoint file access and registry telemetry.
- Browser and password manager security telemetry where available.
- Privileged access management (PAM) logs.
- Cloud identity and application audit logs.
- Network and proxy logs.

Record telemetry coverage and retention limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unexpected access to LSASS memory.
- Suspicious execution of credential dumping utilities.
- Access to SAM or NTDS database files outside authorized administrative activity.
- Unusual access to browser credential databases.
- Access to Windows Credential Manager or password manager storage.
- Unusual Kerberos service ticket requests.
- Authentication attempts against multiple accounts from a single source.
- Repeated authentication failures followed by successful authentication.
- Unexpected access to credential files or configuration files containing secrets.
- Suspicious collection of authentication tokens or session cookies.
- Credential access activity followed by unusual privilege changes or lateral movement.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving credential dumping, suspicious authentication, or credential store access.
- Identify the affected endpoint, account, process, source address, and relevant time window.
- Determine which credential type or authentication mechanism may be involved.
- Preserve relevant endpoint and identity telemetry.

### Step 2 - Establish the Baseline

- Determine the user's normal authentication patterns.
- Identify expected administrative tools and privileged accounts.
- Compare observed activity with historical authentication behavior.
- Check whether the endpoint or account normally performs credential management operations.
- Identify unusual access outside normal working patterns.

### Step 3 - Investigate Credential Access

- Review process execution and command-line telemetry.
- Examine suspicious access to LSASS and other credential storage locations.
- Investigate access to SAM, NTDS, browser databases, and password manager storage.
- Review file and registry access events where available.
- Determine whether credential extraction or collection may have occurred.

### Step 4 - Analyze Authentication Activity

- Review authentication successes and failures.
- Identify password spraying or brute-force patterns.
- Investigate unusual Kerberos ticket requests.
- Correlate authentication events across endpoints and identity providers.
- Identify accounts accessed from unusual source systems or locations.

### Step 5 - Correlate Related Activity

- Review potential privilege escalation following credential access.
- Investigate lateral movement involving potentially compromised accounts.
- Check for suspicious remote access and service creation.
- Identify unusual access to cloud applications and enterprise resources.
- Determine whether authentication tokens or session cookies may have been abused.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with an authorized administrative, security, or business process.
- **Suspicious:** Anomalous credential access or authentication behavior exists, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized credential access, extraction, or credential-based attack activity.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble credential access include:

- Authorized penetration testing and red team exercises.
- Endpoint security and EDR scanning operations.
- Identity and access management administration.
- Approved password auditing activities.
- Active Directory maintenance and backup operations.
- Authorized credential migration.
- Password manager synchronization.
- Approved vulnerability assessments.
- Administrative troubleshooting involving authentication components.

Validate the account, process, business justification, approved change records, and security testing schedules before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Suspicious LSASS access.
- Credential dumping behavior.
- SAM and NTDS database access.
- Kerberoasting and AS-REP roasting.
- Password spraying and brute-force activity.
- Browser and password manager credential access.
- Suspicious authentication token or session cookie access.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/account-compromise-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/token-theft-session-hijacking-response.md`
- `playbooks/response/lateral-movement-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that credential access activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Suspicious process access and credential dumping.
- LSASS access and memory manipulation.
- Authentication failures and password spraying.
- Kerberos ticket request anomalies.
- Suspicious access to credential stores.
- Unusual authentication and account usage.
- Credential access followed by privilege escalation or lateral movement.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates suspicious or unauthorized access to credentials, authentication material, or credential storage locations.

The hypothesis is not supported when the observed activity is consistent with an authorized administrative or security process and corroborating evidence does not indicate malicious behavior.

If telemetry is insufficient, retain the result as inconclusive rather than treating the absence of evidence as proof of benign activity.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected accounts and endpoints.
- Relevant credential types and authentication mechanisms.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Observed credential access and authentication activity.
- Supporting evidence and event references.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
