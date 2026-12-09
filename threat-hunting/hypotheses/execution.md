# Execution - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Execution  
**Tactic ID:** TA0002  
**Objective:** Identify suspicious activities involving the execution of commands, scripts, interpreters, scheduled tasks, and system utilities that may allow an attacker to execute malicious code or unauthorized operations.

Execution activities may occur during legitimate system administration, software deployment, automation, and routine business operations. Hunting should therefore focus on unusual execution patterns, suspicious parent-child process relationships, unexpected interpreter usage, abnormal command-line arguments, and activity inconsistent with established baselines.

## 2. Hunting Hypothesis

An attacker may execute commands, scripts, or malicious code through command interpreters, scripting engines, system utilities, scheduled tasks, or user-initiated applications to perform unauthorized operations on an endpoint or within an environment.

This activity may involve PowerShell, Windows Command Shell, Python, MSHTA, Windows Management Instrumentation (WMI), scheduled tasks, or execution triggered by user interaction.

**Primary hypothesis:**

> An account, process, or user interaction is initiating unusual command or script execution that may indicate unauthorized code execution or an attempt to execute malicious operations within the environment.

## 3. Investigation Objectives

- Identify suspicious command and script execution.
- Detect unusual use of command interpreters and scripting engines.
- Investigate suspicious PowerShell, Python, and MSHTA execution.
- Identify abnormal scheduled task creation or execution.
- Detect suspicious WMI-based process execution.
- Investigate execution initiated through user interaction.
- Analyze unusual parent-child process relationships and command-line arguments.
- Correlate execution activity with persistence, privilege escalation, defense evasion, and network communication.
- Determine whether the observed execution is consistent with authorized administrative or business activity.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                            | Technique ID | Description                                                    |
| ------------------------------------ | ------------ | -------------------------------------------------------------- |
| Command and Scripting Interpreter    | T1059        | Executing commands or scripts through interpreters.            |
| PowerShell                           | T1059.001    | Executing commands and scripts using PowerShell.               |
| Windows Command Shell                | T1059.003    | Executing commands through the Windows command shell.          |
| Python                               | T1059.006    | Executing commands or scripts using Python.                    |
| Scheduled Task/Job                   | T1053        | Executing commands through scheduled tasks or jobs.            |
| Scheduled Task                       | T1053.005    | Using Windows scheduled tasks to execute commands or programs. |
| Windows Management Instrumentation   | T1047        | Executing commands or processes through WMI.                   |
| System Binary Proxy Execution: Mshta | T1218.005    | Using mshta.exe to execute malicious files or scripts.         |
| User Execution                       | T1204        | Relying on users to execute malicious content.                 |
| Malicious File                       | T1204.002    | Relying on users to execute a malicious file.                  |
| Malicious Link                       | T1204.001    | Relying on users to interact with a malicious link.            |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Endpoint Detection and Response (EDR) process execution telemetry.
- Windows Security Event Logs.
- Windows Sysmon process creation and process access events.
- PowerShell operational and script block logs.
- Windows Task Scheduler operational logs.
- WMI activity logs.
- Command-line and parent-child process telemetry.
- Linux audit logs and process execution records.
- Application control and script execution logs.
- Antivirus and endpoint security alerts.
- DNS, proxy, and network connection logs.
- Identity provider authentication and access logs.

Record telemetry coverage and retention limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unexpected execution of command interpreters or scripting engines.
- PowerShell execution with unusual or obfuscated command-line arguments.
- Unexpected use of `mshta.exe` to execute remote or local content.
- Python execution from unusual directories or unexpected user contexts.
- Suspicious parent-child process relationships.
- Scheduled task creation or modification by unexpected accounts.
- WMI activity initiating unusual process execution.
- Execution of scripts from temporary, user-writable, or unusual directories.
- Command execution shortly after suspicious user interaction.
- Execution activity followed by unusual network connections or file modifications.
- Repeated execution failures or unusual interpreter behavior.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving suspicious process or script execution.
- Identify the affected endpoint, user account, process, and relevant time window.
- Record process names, executable paths, command-line arguments, and parent processes.
- Determine whether the activity involves an interpreter, scheduled task, WMI, or user interaction.

### Step 2 - Establish the Baseline

- Determine which applications and scripts normally execute on the endpoint.
- Identify authorized administrative and automation tools.
- Compare observed process activity with historical execution patterns.
- Check whether the account normally performs the observed operations.
- Review approved software deployment and maintenance activities.

### Step 3 - Analyze Process and Command Execution

- Review process creation events and command-line arguments.
- Examine parent-child process relationships.
- Investigate suspicious PowerShell, command shell, Python, and MSHTA execution.
- Identify obfuscated commands, unexpected script locations, and unusual execution contexts.
- Determine whether the executed content is known, authorized, and expected.

### Step 4 - Investigate Scheduled Tasks and WMI

- Review scheduled task creation, modification, and execution events.
- Identify unexpected task names, triggers, actions, and execution accounts.
- Examine WMI activity and associated process creation events.
- Correlate task or WMI activity with other suspicious execution events.
- Determine whether the activity is part of authorized administration or automation.

### Step 5 - Investigate User-Initiated Execution

- Identify whether execution followed user interaction with a file, link, document, or application.
- Review relevant email, browser, download, and endpoint telemetry.
- Determine the origin and reputation of the executed content.
- Correlate user activity with subsequent process execution.
- Investigate whether the execution resulted in additional suspicious activity.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized administration, automation, or business operations.
- **Suspicious:** Anomalous execution behavior exists, but malicious intent is not established.
- **Malicious:** Evidence supports unauthorized or malicious command, script, or code execution.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble suspicious execution include:

- Authorized PowerShell administration.
- Software deployment and update processes.
- Scheduled maintenance tasks.
- Approved Python automation scripts.
- System administration through WMI.
- Enterprise endpoint management tools.
- Software installation and configuration.
- User-initiated business applications.
- Approved scripts executed through command interpreters.
- Security testing and penetration testing activities.

Validate the account, executable path, command-line arguments, parent process, business justification, and approved change records before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Suspicious command interpreter execution.
- PowerShell script execution anomalies.
- Obfuscated or encoded command execution.
- Suspicious MSHTA activity.
- Unexpected Python execution.
- Scheduled task creation and execution anomalies.
- WMI-based process execution.
- Suspicious user-initiated execution.
- Abnormal parent-child process relationships.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/persistence-removal-response.md`
- `playbooks/response/credential-compromise-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious execution is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Suspicious process creation and command-line activity.
- PowerShell execution anomalies.
- Command shell and scripting interpreter usage.
- MSHTA execution.
- Python process execution.
- Scheduled task creation and execution.
- WMI-based process execution.
- Suspicious parent-child process relationships.
- Execution activity followed by persistence or network communication.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates unusual or unauthorized command, script, or code execution that cannot be adequately explained by legitimate administrative or business activity.

The hypothesis is not supported when the observed execution is consistent with an authorized process and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient, retain the result as inconclusive rather than treating the absence of evidence as proof of benign activity.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected accounts and endpoints.
- Relevant processes, executable paths, and command-line arguments.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Observed execution and process relationships.
- Supporting evidence and event references.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
