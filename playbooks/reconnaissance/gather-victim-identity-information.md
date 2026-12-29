---
id: "gather-victim-identity-information"
name: "Gather Victim Identity Information Investigation and Response"
category: "reconnaissance"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-29T14:47:00Z"
updated_at: "2026-12-29T14:47:00Z"
description: "Detects and investigates suspected collection of organizational identity information, including employee names, email addresses, and credentials, and assesses potential targeting and follow-on threats."
objective: "Determine whether organizational identity information is being collected for unauthorized targeting, identify the exposed information and affected individuals, assess potential misuse, and coordinate appropriate protective measures."
severity: "medium"
mitre_attack:
  - "T1589"
  - "T1589.001"
  - "T1589.002"
  - "T1589.003"
triggers:
  - "Monitoring identifies unusual or repeated attempts to enumerate valid organizational usernames or email addresses."
  - "Credential exposure monitoring identifies organizational credentials in an unauthorized public source."
  - "External threat intelligence reports collection or publication of employee identity information."
  - "Unusual authentication requests indicate systematic probing for valid user accounts."
  - "Targeted phishing activity references employee names, roles, or organizational email addresses."
  - "Multiple employees report suspicious requests for credentials or identity information."
  - "Publicly exposed organizational information is observed being used in suspicious targeting activity."
prerequisites:
  - "Access to identity provider and authentication logs."
  - "Access to email security and phishing reports."
  - "Access to approved external threat intelligence and credential exposure monitoring."
  - "Access to public-facing organizational information and asset ownership records."
  - "Access to identity inventory and employee directory information."
  - "Established procedures for credential resets, session revocation, and account protection."
  - "Authorized procedures for handling personal and credential-related information."
tags:
  - "reconnaissance"
  - "victim-identity-information"
  - "employee-identities"
  - "email-addresses"
  - "credential-exposure"
  - "identity-protection"
  - "osint"
  - "phishing"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1589/"
  - "https://attack.mitre.org/techniques/T1589/001/"
  - "https://attack.mitre.org/techniques/T1589/002/"
  - "https://attack.mitre.org/techniques/T1589/003/"
  - "https://attack.mitre.org/detectionstrategies/DET0841/"
  - "https://attack.mitre.org/detectionstrategies/DET0813/"
  - "https://attack.mitre.org/detectionstrategies/DET0814/"
  - "https://attack.mitre.org/detectionstrategies/DET0857/"
  - "https://attack.mitre.org/mitigations/M1056/"
steps:
  - id: "identify-identity-collection-alert"
    order: 1
    name: "Identify Identity Collection Alert"
    action: "investigate"
    description: "Identify the detection source, alert timestamp, suspected collection activity, affected individuals, exposed identity information, and initial targeting context."
    expected_result: "The suspected identity collection activity and its initial scope are identified."
  - id: "preserve-identity-exposure-evidence"
    order: 2
    name: "Preserve Identity Exposure Evidence"
    action: "collect"
    description: "Preserve relevant authentication records, email security alerts, exposure notifications, reported messages, and available external intelligence while minimizing collection of sensitive personal information."
    expected_result: "Relevant evidence and its collection context are preserved without unnecessary exposure of personal or credential data."
  - id: "verify-identity-information-exposure"
    order: 3
    name: "Verify Identity Information Exposure"
    action: "analyze"
    description: "Determine which employee names, email addresses, usernames, credentials, or authentication-related information may have been exposed and verify the information against authorized organizational records."
    expected_result: "The exposed information types, affected individuals, and confidence of the exposure findings are established."
  - id: "investigate-collection-activity"
    order: 4
    name: "Investigate Collection Activity"
    action: "investigate"
    description: "Review authentication enumeration, suspicious information requests, external exposure reports, phishing activity, and other available indicators associated with the suspected collection."
    expected_result: "The likely collection method, timeline, source context, and authorization status are assessed."
  - id: "correlate-targeting-and-follow-on-activity"
    order: 5
    name: "Correlate Targeting and Follow-on Activity"
    action: "analyze"
    description: "Correlate exposed identities with phishing attempts, suspicious authentication activity, password reset requests, account alerts, and other activity that may indicate preparation for account compromise."
    expected_result: "Potential targeted individuals and related follow-on threats are identified."
  - id: "determine-scope-and-protect-identities"
    order: 6
    name: "Determine Scope and Protect Identities"
    action: "contain"
    description: "Identify affected individuals and accounts, assess credential and session exposure, and apply approved protective measures when evidence indicates an actionable risk."
    expected_result: "The exposure scope is established and justified identity protection measures are initiated."
  - id: "validate-protective-measures"
    order: 7
    name: "Validate Protective Measures"
    action: "validate"
    description: "Verify applicable credential resets, session revocations, authentication protections, exposure remediation, and monitoring actions without assuming that removal of publicly exposed information eliminates all copies."
    expected_result: "Required protective measures are verified and remaining exposure risks are documented."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document the exposed information types, affected individuals, supporting evidence, protective actions, and remaining risks."
    expected_result: "The identity information investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "gather-victim-identity-information"
---

# Gather Victim Identity Information Investigation and Response

## Purpose

This playbook provides a structured procedure for investigating suspected collection of organizational identity information.

Threat actors may collect employee names, email addresses, usernames, credentials, and other identity-related information to identify potential targets and prepare subsequent attacks.

Information may be obtained from publicly accessible websites, social media, exposed datasets, previous data breaches, phishing activity, or authentication services that reveal valid account information.

The collection of publicly available employee information is not inherently malicious. Organizations routinely publish employee names, professional contact details, and other business information for legitimate purposes.

The investigation must establish whether the observed activity represents unauthorized targeting, identify the information potentially exposed, and determine whether additional threats such as phishing or account compromise are present.

The objective is to assess identity exposure and coordinate proportionate protective measures.

## MITRE ATT&CK

| Technique | Name                               | Relevance                                                                                       |
| --------- | ---------------------------------- | ----------------------------------------------------------------------------------------------- |
| T1589     | Gather Victim Identity Information | Collecting information about organizational identities for targeting.                           |
| T1589.001 | Credentials                        | Collecting credentials or authentication-related information associated with potential victims. |
| T1589.002 | Email Addresses                    | Collecting organizational email addresses for targeting and subsequent activity.                |
| T1589.003 | Employee Names                     | Collecting employee names to identify individuals and support targeted reconnaissance.          |

These techniques belong to the Reconnaissance tactic.

The sub-techniques should be applied according to the type of information involved. Do not classify ordinary publication of employee information or routine credential exposure monitoring as malicious activity without supporting context.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Repeated authentication requests appear to enumerate valid organizational usernames.
- External monitoring identifies organizational credentials in an unauthorized source.
- Threat intelligence reports collection or publication of employee identity information.
- Targeted phishing messages reference specific employees or their organizational roles.
- Employees report suspicious requests for passwords, MFA codes, or other sensitive information.
- Unusual authentication behavior suggests that exposed identity information is being tested.
- Previously exposed employee information appears in a new suspicious targeting campaign.
- Multiple identity-related alerts indicate coordinated activity against the organization.

## Scope

The investigation should consider:

- affected employee names and organizational identities;
- organizational email addresses and usernames;
- exposed credentials and authentication-related information;
- affected identity provider and authentication services;
- public-facing organizational information;
- external exposure and threat intelligence reports;
- suspicious authentication requests;
- phishing and social engineering reports;
- password reset and account recovery activity;
- MFA-related alerts;
- affected accounts and privilege levels;
- related account compromise indicators;
- potential follow-on targeting activity.

Collect only the personal and credential information necessary to establish the incident scope.

## Investigation Procedure

### Step 1 - Identify Identity Collection Alert

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- suspected collection method;
- affected individuals or accounts;
- type of identity information involved;
- reported source or publication location;
- associated authentication or phishing activity;
- initial detection context.

Establish whether the alert concerns employee names, email addresses, credentials, or multiple identity information types.

Determine whether the information was collected through public sources, suspicious requests, authentication probing, or reported exposure.

Record the original alert details before initiating protective actions.

### Step 2 - Preserve Identity Exposure Evidence

Preserve available evidence before changing accounts or security configurations.

Collect:

- relevant identity provider alerts;
- authentication and sign-in records;
- suspicious email messages and headers;
- employee-reported phishing messages;
- external exposure notifications;
- relevant threat intelligence reports;
- available public-source references;
- password reset and account recovery alerts;
- related security monitoring records.

Record evidence collection timestamps, source systems, and the context in which the information was identified.

For exposed credentials, avoid copying or distributing plaintext passwords, session tokens, or other authentication secrets into incident tickets or general evidence repositories.

Where credential exposure must be documented, record the affected account, exposure source, detection time, and credential type using approved secure evidence-handling procedures.

Preserve relevant evidence before removing or modifying exposed organizational content, unless immediate action is required to reduce ongoing risk.

**Expected outcome:** Relevant evidence and its collection context are preserved while unnecessary exposure of personal and credential information is avoided.

### Step 3 - Verify Identity Information Exposure

Determine which identity information may have been exposed and whether it is associated with legitimate organizational identities.

Review:

- employee names and organizational roles;
- public-facing email addresses;
- usernames and account identifiers;
- organizational contact information;
- exposed credentials or authentication secrets;
- available MFA-related information;
- identity provider records;
- employee directory information;
- relevant external exposure reports.

Where authorized, compare reported identities against the organization's identity inventory.

For credential exposure, establish:

- affected account;
- credential type;
- whether the credential is still valid, where this can be safely established;
- whether the account is privileged;
- whether MFA is enabled;
- whether related sessions or tokens may be exposed.

Do not attempt to authenticate using exposed credentials as an investigation method. Use approved identity security and credential exposure procedures.

Distinguish between:

- publicly available business contact information;
- information exposed through an unauthorized source;
- suspected credential exposure;
- confirmed credential exposure;
- information that cannot be reliably attributed to the organization.

**Expected outcome:** The exposed information types, affected individuals, and confidence of the exposure findings are established.

### Step 4 - Investigate Collection Activity

Investigate the activity associated with the suspected identity collection.

Review:

- repeated authentication requests from the same source;
- unusual username or email enumeration patterns;
- suspicious authentication service responses;
- unusual web request metadata;
- reported phishing or information elicitation attempts;
- external exposure monitoring records;
- suspicious requests involving employee identity details;
- available source infrastructure and reputation context;
- previous related alerts.

Where network or application telemetry is available, review:

- source IP address;
- request timestamps;
- request frequency;
- targeted authentication service;
- HTTP method and response behavior;
- user-agent and referer information;
- related security alerts.

MITRE ATT&CK identifies suspicious and repeated authentication requests and relevant web metadata as potential detection opportunities. However, identity collection frequently occurs outside the organization's direct visibility.

Do not interpret the absence of internal network alerts as proof that no external identity collection occurred.

**Expected outcome:** The likely collection method, timeline, source context, and authorization status are assessed.

### Step 5 - Correlate Targeting and Follow-on Activity

Determine whether the collected identity information is being used in additional suspicious activity.

Correlate the findings with:

- targeted phishing messages;
- suspicious password reset requests;
- unusual authentication attempts;
- repeated failed sign-in activity;
- successful sign-ins from unusual locations or devices;
- MFA-related alerts;
- suspicious help desk requests;
- account recovery activity;
- reports of impersonation;
- suspicious activity involving privileged employees;
- known account compromise incidents.

Assess whether the affected individuals have received messages or requests referencing their actual names, roles, teams, or organizational responsibilities.

Determine whether exposed credentials or identity information may have enabled attempts to access organizational accounts.

Do not treat the presence of an employee's name or email address in a public source as evidence of account compromise.

**Expected outcome:** Potentially targeted individuals and related follow-on threats are identified.

### Step 6 - Determine Scope and Protect Identities

Determine the full scope of the exposure and identify accounts or individuals requiring protective measures.

Investigate:

- all affected employee identities;
- exposed organizational email addresses;
- affected accounts and privilege levels;
- exposed credentials and authentication secrets;
- potentially affected MFA configurations;
- related authentication activity;
- accounts showing evidence of unauthorized access;
- additional employees targeted by the same activity.

When actionable exposure or associated malicious activity is identified, apply approved protective measures.

Depending on the incident, consider:

- resetting exposed credentials;
- revoking affected sessions and refresh tokens;
- requiring reauthentication;
- reviewing MFA configuration;
- strengthening authentication requirements for affected accounts;
- restricting compromised accounts where justified;
- notifying affected employees through approved communication channels;
- escalating suspected account compromise;
- reviewing privileged account exposure with identity administrators.

For suspected account compromise, follow the relevant account compromise or credential compromise response procedure.

Do not reset every employee password solely because employee names or email addresses were publicly available.

Apply measures according to the sensitivity of the exposed information and the evidence of potential misuse.

**Expected outcome:** The exposure scope is established and justified identity protection measures are initiated.

### Step 7 - Validate Protective Measures

Verify that required protective measures have been completed.

Review:

- credential reset status;
- affected session and token revocation;
- MFA configuration;
- authentication policy compliance;
- account status and access restrictions;
- suspicious sign-in activity after remediation;
- affected employee notifications;
- external exposure remediation requests;
- continued monitoring for related targeting activity.

Where exposed organizational information is hosted on a website or service under organizational control, coordinate its removal or restriction with the responsible owner.

For information hosted by third parties, document the relevant reporting or removal request and its status.

Do not assume that removing information from one public source removes all copies, cached versions, or previously collected datasets.

Continue monitoring affected accounts and individuals for phishing, suspicious authentication attempts, and account recovery abuse.

**Expected outcome:** Required protective measures are verified and remaining exposure risks are documented.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all protective, containment, and follow-up actions.

## Evidence to Collect

| Evidence             | Description                                                                     |
| -------------------- | ------------------------------------------------------------------------------- |
| Alert                | Detection source, alert identifier, severity, and timestamp.                    |
| Affected Identities  | Relevant employee or account identifiers.                                       |
| Exposed Information  | Information type and exposure context, without unnecessary sensitive data.      |
| Exposure Source      | Public source, external report, or other identified location.                   |
| Authentication Logs  | Relevant sign-in attempts, failures, and successful authentication records.     |
| Enumeration Activity | Repeated or unusual requests involving identity discovery.                      |
| Email Evidence       | Suspicious messages, headers, and employee reports.                             |
| Credential Exposure  | Affected account, credential type, source, and exposure timestamp.              |
| MFA Context          | Relevant authentication configuration and security alerts.                      |
| Threat Intelligence  | Relevant external reports and indicators.                                       |
| Follow-on Activity   | Phishing, password reset, account recovery, and suspicious sign-in activity.    |
| Timeline             | Sequence of exposure, collection, targeting, and related activity.              |
| Response Actions     | Credential resets, session revocation, account restrictions, and notifications. |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the information was published through an approved organizational process;
- the source is legitimate and the activity has an authorized business purpose;
- no evidence of unauthorized collection or targeting is identified;
- reported exposure is explained by an approved publication or documented activity;
- no related suspicious authentication or phishing activity is identified.

Document the source and authorization context before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- identity information appears in an unexpected or unauthorized source;
- repeated authentication requests suggest account enumeration;
- external reports indicate possible credential exposure;
- targeted messages reference employee-specific information;
- the collection source or purpose cannot be established;
- additional evidence is required to determine whether the information is being used maliciously.

Continue investigation and apply proportionate protective measures where justified.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized collection of organizational identity information for targeting;
- credential exposure associated with a malicious operation;
- systematic identity enumeration associated with suspicious targeting;
- employee information used in targeted phishing or impersonation;
- exposed credentials or identity information used in attempts to compromise accounts;
- identity collection associated with a confirmed intrusion or broader malicious campaign.

Escalate confirmed account compromise to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether identity information was collected for malicious targeting.

Document:

- evidence collected;
- affected identities;
- exposure sources examined;
- unavailable evidence;
- attribution limitations;
- potential follow-on risks;
- protective measures already applied;
- additional investigation requirements.

## Escalation

Escalate the investigation when:

- organizational credentials are confirmed exposed;
- privileged or executive identities are targeted;
- multiple employees are affected;
- identity information is used in targeted phishing or impersonation;
- suspicious authentication activity follows the exposure;
- unauthorized account access is suspected or confirmed;
- MFA or account recovery information may be compromised;
- identity collection is associated with a broader intrusion.

## Response Guidance

For confirmed malicious identity information collection:

1. Preserve relevant identity, authentication, email, and exposure evidence.
2. Identify affected individuals and account types.
3. Determine whether credentials or authentication-related information were exposed.
4. Correlate the exposure with phishing and suspicious authentication activity.
5. Reset exposed credentials and revoke affected sessions when justified.
6. Review MFA configuration and account security.
7. Notify affected employees through approved communication channels.
8. Coordinate removal or restriction of exposed organizational information where possible.
9. Monitor affected accounts for follow-on activity.
10. Document the exposure, protective measures, and remaining risks.

Do not treat exposure of employee names or email addresses as proof of account compromise. Escalate based on evidence of credential exposure, suspicious targeting, or unauthorized access.

## Related Playbooks

- `playbooks/response/phishing-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/business-email-compromise-response.md`

## Validation

Validate this playbook using authorized identity security monitoring, controlled exposure scenarios, and approved phishing simulation exercises.

Validation should confirm that:

- suspicious identity enumeration can be identified where telemetry is available;
- exposed organizational identities can be verified against authorized records;
- credential exposure can be handled without unnecessary disclosure of secrets;
- phishing and authentication activity can be correlated with exposed identities;
- affected individuals and accounts can be scoped;
- credential resets and session revocation can be verified;
- appropriate employee notification and escalation procedures are followed;
- remaining exposure risks are documented.

Validation must use approved test identities and controlled environments. Do not use real employee credentials or collect unnecessary personal information during testing.

## Safety

This playbook is intended for defensive security operations, identity protection, threat intelligence, and incident response. Handle employee identity information and credentials as sensitive data, applying data minimization, access controls, and approved evidence-handling procedures throughout the investigation.

Do not obtain, test, or use exposed credentials outside authorized security procedures, conduct unauthorized account enumeration, or collect unnecessary personal information. Protect affected individuals from unnecessary disclosure of their personal and authentication information.
