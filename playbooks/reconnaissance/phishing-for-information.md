---
id: "phishing-for-information"
name: "Phishing for Information Investigation and Response"
category: "reconnaissance"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2027-01-02T15:00:00Z"
updated_at: "2027-01-02T15:00:00Z"
description: "Investigates suspected phishing attempts intended to collect organizational information, employee details, credentials, or other sensitive data."
objective: "Determine whether phishing activity is intended to collect information, identify affected recipients and exposed data, assess related targeting, and coordinate appropriate protective measures."
severity: "medium"
mitre_attack:
  - "T1598"
  - "T1598.001"
  - "T1598.002"
  - "T1598.003"
  - "T1598.004"
triggers:
  - "Email security monitoring identifies suspicious messages requesting sensitive information."
  - "Employees report messages impersonating trusted organizations or business contacts."
  - "Suspicious messages contain links to forms or websites requesting organizational information."
  - "Attachments request confidential information or completed business documents."
  - "Third-party messaging platforms are used to solicit sensitive information."
  - "Suspicious phone calls attempt to obtain employee, business, or authentication information."
  - "Multiple recipients receive similar information-request messages from an unusual sender."
prerequisites:
  - "Access to email security and message trace logs."
  - "Access to email headers and message content."
  - "Access to URL analysis and attachment security results."
  - "Access to relevant identity and authentication logs."
  - "Access to reported phishing messages and user submissions."
  - "Access to approved threat intelligence and incident records."
  - "Approved procedures for preserving and handling sensitive information."
tags:
  - "reconnaissance"
  - "phishing-for-information"
  - "spearphishing"
  - "social-engineering"
  - "credential-harvesting"
  - "information-collection"
  - "email-security"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1598/"
  - "https://attack.mitre.org/techniques/T1598/001/"
  - "https://attack.mitre.org/techniques/T1598/002/"
  - "https://attack.mitre.org/techniques/T1598/003/"
  - "https://attack.mitre.org/techniques/T1598/004/"
  - "https://attack.mitre.org/detectionstrategies/DET0823/"
  - "https://attack.mitre.org/detectionstrategies/DET0821/"
  - "https://attack.mitre.org/detectionstrategies/DET0865/"
  - "https://attack.mitre.org/detectionstrategies/DET0878/"
  - "https://attack.mitre.org/detectionstrategies/DET0886/"
  - "https://attack.mitre.org/mitigations/M1054/"
  - "https://attack.mitre.org/mitigations/M1017/"
steps:
  - id: "identify-information-phishing-alert"
    order: 1
    name: "Identify Phishing Activity"
    action: "investigate"
    description: "Identify the detection source, alert timestamp, suspected sender, affected recipients, communication channel, and information requested."
    expected_result: "The suspected phishing activity and its initial scope are identified."
  - id: "preserve-phishing-evidence"
    order: 2
    name: "Preserve Phishing Evidence"
    action: "collect"
    description: "Preserve relevant messages, email headers, URLs, attachment metadata, security alerts, and available communication records."
    expected_result: "Relevant evidence and its collection context are preserved."
  - id: "verify-message-and-request-context"
    order: 3
    name: "Verify Message and Request Context"
    action: "analyze"
    description: "Determine whether the sender, communication channel, requested information, links, and attachments are legitimate and authorized."
    expected_result: "The message context, requested information, and potential impersonation are assessed."
  - id: "investigate-phishing-characteristics"
    order: 4
    name: "Investigate Phishing Characteristics"
    action: "investigate"
    description: "Review sender identity, message content, email authentication results, URLs, attachments, and reported communication behavior."
    expected_result: "The phishing characteristics and likely information collection method are identified."
  - id: "correlate-related-targeting"
    order: 5
    name: "Correlate Related Targeting Activity"
    action: "analyze"
    description: "Correlate messages with other recipients, suspicious communications, authentication events, reported disclosures, and related reconnaissance activity."
    expected_result: "Affected recipients, potential information exposure, and related targeting activity are assessed."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify affected recipients and apply approved measures such as message removal, sender blocking, URL restrictions, and targeted notifications."
    expected_result: "The investigation scope is established and justified containment actions are documented."
  - id: "validate-protective-measures"
    order: 7
    name: "Validate Protective Measures"
    action: "validate"
    description: "Verify message containment, recipient notifications, relevant authentication reviews, and monitoring for repeated or related phishing activity."
    expected_result: "Protective measures are verified and remaining exposure risks are documented."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document affected recipients, requested information, supporting evidence, exposure, response actions, and remaining risks."
    expected_result: "The phishing investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "phishing-for-information"
---

# Phishing for Information Investigation and Response

## Purpose

This playbook provides guidance for investigating phishing attempts designed to obtain sensitive information from employees or other organizational contacts, including credentials, personal details, internal business information, and other data that could be used to facilitate further malicious activity.

The objective is to identify suspicious information requests, assess potential exposure, correlate related targeting activity, evaluate the potential impact on organizational security, and coordinate appropriate protective measures to prevent further information disclosure and reduce the risk of subsequent compromise.

It also helps determine whether collected information may support subsequent phishing, impersonation, or unauthorized access attempts.

## MITRE ATT&CK

| Technique | Name                     | Relevance                                                         |
| --------- | ------------------------ | ----------------------------------------------------------------- |
| T1598     | Phishing for Information | Sending phishing messages to elicit information for targeting.    |
| T1598.001 | Spearphishing Service    | Using third-party services to solicit sensitive information.      |
| T1598.002 | Spearphishing Attachment | Using attachments to request or collect information.              |
| T1598.003 | Spearphishing Link       | Using links to direct recipients to information collection pages. |
| T1598.004 | Spearphishing Voice      | Using phone calls to obtain sensitive information.                |

Apply sub-technique mappings according to the observed communication method. Use the parent technique when the specific method cannot be established.

T1598 focuses on obtaining information from recipients rather than executing malicious code. Do not automatically classify every phishing message as T1598; distinguish information collection from phishing intended to deliver malware or gain initial access.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Suspicious messages request employee, business, or authentication information.
- Senders impersonate executives, suppliers, service providers, or trusted organizations.
- Messages direct recipients to suspicious information-request forms.
- Attachments request confidential business or personal information.
- Third-party messaging services are used for suspicious information requests.
- Phone calls attempt to obtain sensitive organizational details.
- Similar messages are reported by multiple employees.
- Threat intelligence identifies a targeted information collection campaign.

## Scope

The investigation should consider:

- sender identity and communication channel;
- affected recipients;
- message content and requested information;
- email headers and authentication results;
- URLs and external forms;
- attachments and associated metadata;
- third-party messaging services;
- suspicious phone calls;
- exposed employee or organizational information;
- authentication events where credentials may have been requested;
- related phishing and social engineering activity.

Collect only the information necessary to establish the incident and assess its impact.

## Investigation Procedure

### Step 1 - Identify Phishing Activity

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- suspected sender or caller;
- affected recipients;
- communication channel;
- requested information;
- reported links or attachments;
- initial detection context.

Establish whether the communication originated through email, a third-party service, an attachment, a link, or a voice call.

Determine whether the request concerns employee details, organizational information, credentials, or other sensitive data.

**Expected outcome:** The suspected phishing activity and its initial scope are identified.

### Step 2 - Preserve Phishing Evidence

Preserve available evidence before modifying or removing the suspicious communication.

Collect:

- original email or message;
- complete email headers;
- sender and recipient information;
- message timestamps;
- URLs and redirect information;
- attachment names, hashes, and metadata;
- email security alerts;
- relevant message trace records;
- reported phone numbers and call records, where available;
- user-submitted phishing reports.

Record evidence collection timestamps, source systems, and relevant retention limitations.

Do not open suspicious attachments or submit information to suspicious websites as part of evidence collection.

**Expected outcome:** Relevant evidence and its collection context are preserved.

### Step 3 - Verify Message and Request Context

Determine whether the communication and information request are legitimate.

Review:

- sender identity and domain;
- sender address and reply-to address;
- email authentication results;
- message subject and content;
- requested information;
- stated business purpose;
- expected communication context;
- known supplier or business relationships;
- reported phone numbers or third-party accounts.

Verify unusual requests through an independent, established communication channel.

Assess whether the sender is impersonating an employee, executive, supplier, service provider, or other trusted entity.

**Expected outcome:** The message context, requested information, and potential impersonation are assessed.

### Step 4 - Investigate Phishing Characteristics

Analyze the communication to identify indicators of information collection.

Review:

**Sender and message**

- unexpected or spoofed sender identities;
- unusual reply-to addresses;
- inconsistent sender domains;
- urgent or unusual information requests;
- requests that do not match established business procedures.

**Links and websites**

- destination domains;
- URL reputation and categorization;
- redirects and shortened URLs;
- suspicious login or information-request pages;
- pages requesting information unrelated to the stated purpose.

**Attachments**

- unexpected information-request documents;
- forms requesting sensitive business or personal details;
- attachment metadata;
- security analysis results.

**Voice and third-party services**

- unexpected requests from unknown callers;
- impersonation of trusted personnel;
- suspicious requests through collaboration or messaging platforms;
- attempts to move conversations to unrelated communication channels.

Use approved security tools to inspect URLs and attachments without submitting real credentials or sensitive organizational information.

**Expected outcome:** The phishing characteristics and likely information collection method are identified.

### Step 5 - Correlate Related Targeting Activity

Determine whether the communication is isolated or part of a broader targeting campaign.

Correlate the activity with:

- messages sent to other employees;
- similar sender addresses or domains;
- repeated requests for the same information;
- suspicious authentication attempts;
- reported credential disclosure;
- unusual account activity;
- related phishing reports;
- suspicious contact with suppliers or business partners;
- other reconnaissance activity involving the organization.

Determine whether recipients responded or disclosed information.

If credentials may have been disclosed, review relevant identity and authentication telemetry and escalate to the appropriate credential-compromise workflow.

**Expected outcome:** Affected recipients, potential information exposure, and related targeting activity are assessed.

### Step 6 - Determine Scope and Contain the Threat

Determine the full scope of the phishing activity.

Investigate:

- all affected recipients;
- related sender addresses and domains;
- associated URLs and attachments;
- communication channels involved;
- information requested;
- recipients who responded;
- information potentially disclosed;
- authentication activity involving affected accounts;
- related incidents or campaigns.

Depending on the incident, consider:

- removing confirmed malicious messages from mailboxes;
- blocking confirmed malicious sender addresses and domains;
- restricting access to confirmed malicious URLs;
- notifying affected recipients;
- requesting removal of unauthorized information collection pages through approved channels;
- reviewing affected accounts if credentials may have been disclosed;
- escalating confirmed account compromise;
- notifying relevant business owners where organizational information was exposed.

Avoid broad blocking based only on an unverified sender or isolated report.

Document containment decisions, affected recipients, business impact, and unresolved exposure.

**Expected outcome:** The investigation scope is established and justified containment actions are documented.

### Step 7 - Validate Protective Measures

Verify that required protective measures have been completed.

Review:

- removal or quarantine of malicious messages;
- sender and URL blocking decisions;
- notifications to affected recipients;
- reported information disclosure;
- relevant authentication and account activity;
- required credential protection actions;
- monitoring for related messages;
- outstanding exposure remediation.

Confirm that:

- affected recipients have received appropriate guidance;
- confirmed malicious communication has been handled;
- exposed information has been assessed;
- potentially affected accounts have been referred for appropriate review;
- remaining risks have assigned owners.

Continue monitoring for repeated or related phishing activity.

**Expected outcome:** Protective measures are verified and remaining exposure risks are documented.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, remediation, notification, and follow-up actions.

## Evidence to Collect

| Evidence              | Description                                                            |
| --------------------- | ---------------------------------------------------------------------- |
| Alert                 | Detection source, alert identifier, severity, and timestamp.           |
| Message               | Original message, content, sender, and recipient information.          |
| Email Headers         | Authentication results, routing information, and relevant metadata.    |
| URLs                  | Reported links, destination domains, and available reputation results. |
| Attachments           | File names, hashes, metadata, and security analysis results.           |
| Voice Records         | Reported phone numbers and relevant call records, where available.     |
| Recipients            | Affected organizational accounts and reported interactions.            |
| Requested Information | Categories of information requested or potentially disclosed.          |
| Authentication        | Relevant sign-in and account activity.                                 |
| Related Activity      | Similar messages, suspicious communications, and threat intelligence.  |
| Timeline              | Sequence of message delivery, recipient interaction, and response.     |
| Response Actions      | Message removal, blocking, notifications, and escalation records.      |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the sender and communication are verified as legitimate;
- the information request has an established business purpose;
- the communication follows approved organizational procedures;
- no evidence of impersonation or unauthorized information collection is identified.

Document the verification context before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- the sender or communication channel cannot be verified;
- sensitive information is requested without a clear business purpose;
- links or attachments are associated with suspicious information requests;
- multiple employees receive similar unexpected messages;
- potential impersonation or unauthorized information collection is suspected;
- additional investigation is required to establish whether information was disclosed.

Continue investigation and apply proportionate protective measures.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- deliberate phishing to obtain sensitive organizational information;
- impersonation used to solicit confidential information;
- confirmed unauthorized collection of employee or business information;
- phishing associated with credential disclosure;
- targeted information collection associated with a broader malicious operation.

Escalate confirmed credential disclosure or account compromise to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether the communication was legitimate or intended for unauthorized information collection.

Document:

- evidence collected;
- affected recipients;
- information requested;
- unavailable evidence;
- verification limitations;
- potential information exposure;
- protective measures already applied;
- additional investigation requirements.

## Escalation

Escalate the investigation when:

- credentials or authentication information may have been disclosed;
- sensitive employee or organizational information was provided;
- multiple employees are targeted;
- executive impersonation or supplier impersonation is suspected;
- suspicious communication is associated with account compromise;
- a broader phishing campaign is identified;
- exposed information creates additional targeting risks.

## Response Guidance

For confirmed malicious phishing for information:

1. Preserve the original messages and relevant communication evidence.
2. Identify affected recipients and requested information.
3. Determine whether any information was disclosed.
4. Remove or quarantine confirmed malicious messages.
5. Restrict confirmed malicious senders and URLs through approved controls.
6. Notify affected recipients through approved channels.
7. Review account activity if authentication information may have been disclosed.
8. Escalate account compromise or related incidents to the appropriate response playbook.
9. Monitor for repeated messages and related targeting activity.
10. Document the investigation timeline, evidence, actions, and remaining risks.

Do not treat message delivery or recipient interaction alone as proof of information disclosure or account compromise.

## Related Playbooks

- `playbooks/response/phishing-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/business-email-compromise-response.md`

## Validation

Validate this playbook using approved phishing simulations, email security monitoring, and controlled investigation scenarios.

Validation should confirm that:

- suspicious information requests can be identified;
- sender and message authenticity can be assessed;
- links and attachments can be reviewed using approved tools;
- affected recipients can be identified;
- information disclosure can be assessed;
- relevant authentication activity can be correlated;
- containment and notification actions can be documented;
- remaining exposure risks can be assigned for follow-up.

Validation must use approved test accounts, simulated messages, and authorized procedures.

## Safety

This playbook is intended for defensive security operations, threat intelligence, identity protection, and incident response. Handle employee information and credentials as sensitive data, applying data minimization, access controls, and approved evidence-handling procedures.

Do not obtain, test, or use exposed credentials outside authorized procedures, collect unnecessary personal information, or disclose sensitive information beyond authorized investigation channels.
