# Persistence - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Persistence  
**Tactic ID:** TA0003  
**Objective:** Identify suspicious activities that may indicate an attacker is attempting to maintain unauthorized access to organizational systems across reboots, credential changes, or interrupted sessions.

Persistence techniques allow attackers to retain access to compromised systems. This activity may involve registry modifications, scheduled tasks, malicious services, startup folder entries, or Windows Management Instrumentation (WMI) event subscriptions.

Hunting should focus on unexpected configuration changes, suspicious autorun entries, unauthorized service creation, unusual scheduled tasks, and persistent WMI event subscriptions.

## 2. Hunting Hypothesis

An attacker who has gained access to an organizational system may attempt to establish persistence mechanisms to maintain access and execute malicious code automatically or under specific conditions.

This activity may involve modifying Windows registry run keys, creating scheduled tasks, installing unauthorized services, placing malicious files in startup folders, or registering WMI event subscriptions.

**Primary hypothesis:**

> An attacker is attempting to maintain unauthorized access to organizational systems by creating or modifying registry autorun entries, scheduled tasks, services, startup folder items, or WMI event subscriptions.

## 3. Investigation Objectives

- Identify suspicious modifications to Windows registry autorun locations.
- Detect unauthorized scheduled task creation or modification.
- Investigate unexpected Windows service installations and configuration changes.
- Identify suspicious files placed in startup folders.
- Detect unauthorized WMI event subscriptions.
- Investigate unusual automatic execution mechanisms.
- Identify processes and accounts responsible for persistence-related changes.
- Correlate persistence activity with suspicious process execution and privilege escalation.
- Determine affected systems and persistence mechanisms.
- Assess whether observed configuration changes represent unauthorized attempts to maintain access.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                                              | Technique ID | Description                                                                           |
| ------------------------------------------------------ | ------------ | ------------------------------------------------------------------------------------- |
| Boot or Logon Autostart Execution                      | T1547        | Using system startup or logon mechanisms to execute code automatically.               |
| Registry Run Keys / Startup Folder                     | T1547.001    | Using registry run keys or startup folders to execute programs automatically.         |
| Boot or Logon Autostart Execution: Winlogon Helper DLL | T1547.004    | Abusing Winlogon helper DLL mechanisms for automatic execution.                       |
| Scheduled Task/Job                                     | T1053        | Creating or modifying scheduled tasks or jobs to execute code.                        |
| Scheduled Task                                         | T1053.005    | Using Windows scheduled tasks for persistence or execution.                           |
| Create or Modify System Process                        | T1543        | Creating or modifying system processes to maintain persistence.                       |
| Windows Service                                        | T1543.003    | Creating or modifying Windows services for persistent execution.                      |
| Event Triggered Execution                              | T1546        | Abusing event-triggered execution mechanisms to execute code.                         |
| Windows Management Instrumentation Event Subscription  | T1546.003    | Using WMI event subscriptions to trigger persistent execution.                        |
| Boot or Logon Initialization Scripts                   | T1037        | Using initialization scripts to execute code during system startup or user logon.     |
| Shortcut Modification                                  | T1547.009    | Modifying shortcuts to execute malicious programs during user interaction or startup. |
| Account Manipulation                                   | T1098        | Modifying accounts or account-related settings to maintain access.                    |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Windows Security Event Logs.
- Windows System Event Logs.
- Windows Sysmon telemetry.
- Endpoint Detection and Response (EDR) telemetry.
- Windows Registry modification events.
- Process creation and command-line telemetry.
- Windows Task Scheduler operational logs.
- Windows Service Control Manager events.
- WMI operational and activity logs.
- PowerShell operational logs.
- File system monitoring and audit records.
- Antivirus and endpoint security alerts.
- Active Directory authentication logs.
- Privileged account activity logs.
- Configuration management and endpoint management records.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unexpected modifications to registry run keys.
- New or modified startup-related registry entries.
- Registry values referencing suspicious executable paths.
- Scheduled tasks created by unexpected users or processes.
- Tasks configured to execute suspicious scripts or binaries.
- Services installed outside approved software deployment procedures.
- Services referencing unusual executable paths or command-line arguments.
- Executables or scripts placed in user or system startup folders.
- WMI event filters, consumers, or bindings created unexpectedly.
- WMI subscriptions referencing suspicious commands or scripts.
- Persistence mechanisms created shortly after suspicious process execution.
- Automatic execution entries associated with unusual accounts or privilege levels.
- Multiple persistence mechanisms established on the same endpoint.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving registry modifications, scheduled tasks, service creation, startup folder changes, or WMI activity.
- Identify affected endpoints, users, processes, and relevant time windows.
- Record suspicious registry paths, task names, service names, file paths, and WMI subscription details.
- Determine the suspected persistence mechanism.
- Identify whether the affected endpoint was previously associated with suspicious activity.

### Step 2 - Establish the Baseline

- Determine normal registry autorun configurations.
- Identify approved scheduled tasks and their expected execution behavior.
- Review legitimate Windows services and authorized service installations.
- Establish expected startup folder contents.
- Identify approved WMI event subscriptions and management activities.
- Compare observed changes with historical endpoint configurations and authorized administrative operations.

### Step 3 - Analyze Persistence Mechanisms

- Examine registry run keys and related autorun locations for unexpected entries.
- Review scheduled task definitions, triggers, actions, and execution accounts.
- Investigate newly created or modified Windows services.
- Examine startup folder files, shortcuts, and their referenced executables.
- Review WMI event filters, event consumers, and filter-to-consumer bindings.
- Determine which processes and accounts created or modified the identified persistence mechanisms.

### Step 4 - Investigate Potential Compromise

- Analyze executable files and scripts referenced by suspicious persistence entries.
- Review file paths, signatures, hashes, and associated process execution.
- Determine whether scheduled tasks or services execute unauthorized commands.
- Investigate suspicious WMI consumers and their execution behavior.
- Identify whether persistence mechanisms execute with elevated privileges.
- Determine whether the identified mechanisms are associated with known malicious activity or unauthorized system changes.

### Step 5 - Correlate Related Activity

- Correlate persistence creation with preceding initial access and process execution events.
- Review related credential access and privilege escalation activity.
- Investigate suspicious remote access and lateral movement.
- Examine subsequent command-and-control activity.
- Identify additional persistence mechanisms on the same or other endpoints.
- Determine whether the persistence mechanisms were used to maintain unauthorized access or execute further malicious activity.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized software installation, system configuration, scheduled maintenance, or legitimate administrative operations.
- **Suspicious:** Unexpected persistence-related changes exist, but malicious intent or unauthorized access is not established.
- **Malicious:** Evidence supports unauthorized persistence mechanisms or attacker-controlled automatic execution.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent or outcome.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble persistence include:

- Authorized software installations and updates.
- Approved Windows service creation.
- Legitimate scheduled maintenance tasks.
- Endpoint management and configuration management tools.
- Antivirus and endpoint security agent updates.
- Authorized registry configuration changes.
- Legitimate startup applications.
- Enterprise monitoring and management software.
- Approved WMI-based administration.
- Software deployment and patch management.
- System recovery and maintenance operations.

Validate the process, account, executable path, software publisher, configuration change, and administrative authorization before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Registry autorun and run key modifications.
- Suspicious scheduled task creation or modification.
- Unauthorized Windows service installation.
- Suspicious startup folder changes.
- WMI event subscription creation.
- Automatic execution of suspicious scripts or binaries.
- Persistence mechanisms created by unusual processes.
- Persistence activity associated with privilege escalation.
- Multiple persistence mechanisms established on a single endpoint.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/persistence-removal-response.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/lateral-movement-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious persistence activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Registry run key modifications.
- Suspicious autorun entries.
- Scheduled task creation and modification.
- Unexpected Windows service installation.
- Suspicious service executable paths.
- Startup folder modifications.
- WMI event filter and consumer creation.
- Suspicious WMI-triggered execution.
- Persistence-related process creation.
- Persistence activity followed by privilege escalation or lateral movement.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unauthorized registry autorun modifications, suspicious scheduled tasks, malicious service configurations, unauthorized startup folder entries, or WMI event subscriptions used to maintain access or execute malicious code.

The hypothesis is not supported when observed configuration changes are consistent with authorized software installation, approved administrative operations, legitimate scheduled maintenance, or expected system behavior and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish whether unauthorized persistence was created or used, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected endpoints and user accounts.
- Identified persistence mechanisms.
- Registry paths and modified values.
- Scheduled task names, triggers, actions, and execution accounts.
- Windows service names and executable paths.
- Startup folder file paths and associated metadata.
- WMI event filters, consumers, and bindings.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Evidence of unauthorized configuration changes or execution.
- Related process execution and privilege escalation activity.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
