# Initial Access - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Initial Access  
**Tactic ID:** TA0001  
**Objective:** Identify suspicious activities that may indicate an attacker is attempting to gain initial access to organizational systems, applications, or user accounts.

Initial access may involve phishing, malicious attachments, drive-by downloads, exploitation of public-facing applications, abuse of application consent, or compromised valid accounts.

Hunting should focus on suspicious inbound activity, unusual authentication patterns, malicious content delivery, unexpected application permissions, and exploitation attempts targeting externally accessible services.

## 2. Hunting Hypothesis

An attacker may attempt to gain unauthorized access to the organization's environment by exploiting exposed applications, delivering malicious content, abusing legitimate application integrations, or compromising user accounts.

This activity may involve phishing messages, malicious attachments, drive-by downloads, exploitation of public-facing applications, OAuth application consent abuse, or the use of stolen credentials.

**Primary hypothesis:**

> An external threat actor is attempting to establish initial access through suspicious user interactions, exploitation activity, malicious content delivery, application consent abuse, or unauthorized account access.

## 3. Investigation Objectives

- Identify phishing messages and suspicious email activity.
- Detect malicious attachments and links delivered to users.
- Investigate suspicious downloads and browser-based execution.
- Identify exploitation attempts against public-facing applications.
- Detect unauthorized OAuth application consent and permission grants.
- Investigate suspicious authentication using valid accounts.
- Identify unusual access patterns involving external services.
- Correlate initial access activity with subsequent execution and persistence.
- Determine affected users, systems, applications, and access paths.
- Assess whether observed activity represents an attempted or successful compromise.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                         | Technique ID | Description                                                                                |
| --------------------------------- | ------------ | ------------------------------------------------------------------------------------------ |
| Phishing                          | T1566        | Using phishing techniques to gain initial access.                                          |
| Spearphishing Attachment          | T1566.001    | Delivering malicious attachments through targeted phishing messages.                       |
| Spearphishing Link                | T1566.002    | Delivering malicious links through phishing messages.                                      |
| Spearphishing via Service         | T1566.003    | Using third-party services to deliver phishing content.                                    |
| Drive-by Compromise               | T1189        | Compromising systems through interaction with attacker-controlled or compromised websites. |
| Exploit Public-Facing Application | T1190        | Exploiting vulnerabilities in externally accessible applications.                          |
| Malicious File                    | T1204.002    | Relying on users to execute malicious files.                                               |
| Malicious Link                    | T1204.001    | Relying on users to interact with malicious links.                                         |
| User Execution                    | T1204        | Relying on user interaction to execute malicious content.                                  |
| Valid Accounts                    | T1078        | Using legitimate accounts to gain unauthorized access.                                     |
| Cloud Accounts                    | T1078.004    | Abusing valid cloud accounts.                                                              |
| Additional Cloud Roles            | T1098.003    | Manipulating cloud account roles or permissions to maintain access.                        |
| Steal Application Access Token    | T1528        | Obtaining application access tokens to access protected resources.                         |
| Additional Cloud Credentials      | T1098.001    | Adding or modifying cloud credentials to gain or maintain access.                          |
| External Remote Services          | T1133        | Using externally accessible remote services to gain access.                                |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- Email gateway and mail security logs.
- Email message trace and audit records.
- Endpoint Detection and Response (EDR) telemetry.
- Antivirus and endpoint security alerts.
- Web proxy and secure web gateway logs.
- DNS query logs.
- Firewall and network traffic logs.
- Browser download and navigation telemetry.
- Identity provider authentication logs.
- Multi-factor authentication (MFA) events.
- Cloud application and SaaS audit logs.
- OAuth application consent and permission audit events.
- Web application firewall (WAF) logs.
- Public-facing application access and error logs.
- Vulnerability management and exploitation detection records.
- VPN and remote access logs.

Record telemetry coverage, retention periods, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Phishing messages containing suspicious links or attachments.
- Unexpected email attachments from external senders.
- Users accessing known malicious or suspicious URLs.
- Downloads originating from untrusted or unexpected websites.
- Browser activity followed by suspicious process execution.
- Repeated requests targeting vulnerable public-facing applications.
- Unusual application errors or suspicious web requests.
- Unexpected OAuth application consent grants.
- Applications requesting excessive or unusual permissions.
- Authentication from unfamiliar locations, devices, or network addresses.
- Successful authentication following suspicious login attempts.
- Unusual access to cloud resources using valid accounts.
- Initial access activity followed by suspicious execution, persistence, or credential access.

No single indicator should independently establish malicious intent.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts involving phishing, suspicious downloads, exploitation, application consent, or unusual authentication.
- Identify affected users, endpoints, applications, and relevant time windows.
- Record suspicious email senders, URLs, file names, source addresses, and authentication details.
- Determine the suspected initial access method.

### Step 2 - Establish the Baseline

- Determine normal authentication and application access patterns.
- Identify approved external applications and OAuth integrations.
- Review expected email communication and file delivery patterns.
- Identify externally accessible applications and their normal request behavior.
- Compare observed activity with historical user, endpoint, and network behavior.

### Step 3 - Analyze the Initial Access Vector

- Review suspicious email messages, attachments, and URLs.
- Examine available browser, download, and endpoint telemetry.
- Investigate unusual requests targeting public-facing applications.
- Review application consent events and granted permissions.
- Analyze suspicious authentication events and account access patterns.
- Determine whether the observed activity resulted in user interaction, application access, or successful authentication.

### Step 4 - Investigate Potential Compromise

- Identify whether malicious files were downloaded or executed.
- Determine whether suspicious links resulted in access to malicious infrastructure.
- Review public-facing application activity for evidence of successful exploitation.
- Examine OAuth application permissions and subsequent resource access.
- Investigate suspicious sessions and authentication activity involving valid accounts.
- Determine whether unauthorized access to organizational resources occurred.

### Step 5 - Correlate Related Activity

- Correlate initial access events with subsequent process execution.
- Review credential access and account-related activity.
- Investigate suspicious persistence and privilege escalation events.
- Examine lateral movement and command-and-control indicators.
- Identify other users, endpoints, and applications potentially affected by the same activity.
- Determine whether the initial access attempt led to further unauthorized operations.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with legitimate communication, authorized application usage, or expected authentication behavior.
- **Suspicious:** Anomalous initial access indicators exist, but unauthorized access is not established.
- **Malicious:** Evidence supports a malicious initial access attempt or successful unauthorized access.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent or outcome.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble initial access attempts include:

- Authorized vulnerability scanning and penetration testing.
- Legitimate external email attachments and links.
- Approved OAuth application integrations.
- Normal cloud application consent workflows.
- Authorized remote access.
- Software downloads from trusted vendors.
- Automated application health checks.
- Approved web application testing.
- Legitimate authentication from new devices or locations.
- Authorized account recovery and password reset activities.

Validate the sender, destination, user, application permissions, authentication context, and business justification before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Suspicious phishing messages and malicious attachments.
- Access to known malicious URLs.
- Suspicious browser downloads.
- Exploitation attempts against public-facing applications.
- Unusual web application requests.
- Unexpected OAuth application consent.
- Applications requesting excessive permissions.
- Suspicious authentication and account access.
- Unusual cloud application activity.
- Initial access followed by suspicious process execution.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/phishing-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/malicious-oauth-app-consent-response.md`
- `playbooks/response/vulnerability-exploitation-response.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that suspicious initial access activity is itself a confirmed incident.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Suspicious email and phishing activity.
- Malicious attachment and URL investigation.
- Browser downloads and suspicious execution.
- Public-facing application exploitation attempts.
- Unusual web application requests.
- OAuth application consent and permission changes.
- Suspicious authentication and account access.
- Cloud application access anomalies.
- Initial access followed by execution or persistence.
- Suspicious external network connections.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates a malicious initial access attempt or successful unauthorized access involving phishing, malicious content, application exploitation, application consent abuse, or compromised accounts.

The hypothesis is not supported when the observed activity is consistent with legitimate business operations, authorized application usage, or expected authentication behavior and corroborating evidence does not indicate malicious activity.

If telemetry is insufficient to establish whether initial access occurred or whether the attempt was successful, retain the result as inconclusive.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Affected users, endpoints, and applications.
- Suspected initial access method.
- Relevant email messages, URLs, files, and source addresses.
- Authentication and application consent events.
- Relevant MITRE ATT&CK techniques.
- Data sources and telemetry limitations.
- Evidence of attempted or successful unauthorized access.
- Related execution, persistence, and credential access activity.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
