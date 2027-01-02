---
id: "gather-victim-org-information"
name: "Gather Victim Org Information Investigation and Response"
category: "reconnaissance"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2027-01-02T11:00:00Z"
updated_at: "2027-01-02T11:00:00Z"
description: "Detects and investigates suspected collection or exposure of organizational information, including physical locations, business relationships, operational schedules, and employee roles."
objective: "Determine what organizational information has been collected or exposed, assess its potential use in targeting, identify affected business functions and relationships, and coordinate appropriate protective measures."
severity: "medium"
mitre_attack:
  - "T1591"
  - "T1591.001"
  - "T1591.002"
  - "T1591.003"
  - "T1591.004"
triggers:
  - "External threat intelligence identifies targeted collection of organizational information."
  - "Internal organizational charts, departmental structures, or employee responsibilities are discovered in unauthorized public sources."
  - "Information about organizational facilities, offices, or operational locations is exposed unexpectedly."
  - "Business relationships, suppliers, contractors, or service providers are identified in suspicious targeting activity."
  - "Organizational operating schedules or business-critical periods appear in unexpected external sources."
  - "Information about key personnel, decision-makers, or privileged business roles is collected in suspicious circumstances."
  - "Organizational information gathering is followed by targeted phishing, impersonation, or suspicious access attempts."
prerequisites:
  - "Access to approved external threat intelligence and exposure monitoring."
  - "Access to organizational structure and departmental information."
  - "Access to approved facility and location inventories."
  - "Access to supplier, contractor, and business relationship records."
  - "Access to relevant business operating schedules."
  - "Access to authorized employee role and responsibility records."
  - "Access to relevant identity, email, and security monitoring alerts."
  - "Approved procedures for handling employee and business-sensitive information."
tags:
  - "reconnaissance"
  - "victim-org-information"
  - "organizational-reconnaissance"
  - "physical-locations"
  - "business-relationships"
  - "business-tempo"
  - "employee-roles"
  - "threat-intelligence"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1591/"
  - "https://attack.mitre.org/techniques/T1591/001/"
  - "https://attack.mitre.org/techniques/T1591/002/"
  - "https://attack.mitre.org/techniques/T1591/003/"
  - "https://attack.mitre.org/techniques/T1591/004/"
  - "https://attack.mitre.org/detectionstrategies/DET0890/"
  - "https://attack.mitre.org/mitigations/M1056/"
steps:
  - id: "identify-organizational-information-alert"
    order: 1
    name: "Identify Organizational Information Exposure"
    action: "investigate"
    description: "Identify the detection source, alert timestamp, suspected information collection, affected business functions, and initial targeting context."
    expected_result: "The suspected organizational information collection or exposure and its initial scope are identified."
  - id: "preserve-organizational-evidence"
    order: 2
    name: "Preserve Organizational Evidence"
    action: "collect"
    description: "Preserve relevant threat intelligence reports, exposure notifications, public source references, security alerts, and available organizational records."
    expected_result: "Relevant evidence and its collection context are preserved."
  - id: "verify-organizational-information"
    order: 3
    name: "Verify Organizational Information"
    action: "analyze"
    description: "Determine which physical location, business relationship, operational schedule, or employee role information may have been collected or exposed."
    expected_result: "The affected information categories, business functions, and confidence of the findings are established."
  - id: "investigate-information-collection"
    order: 4
    name: "Investigate Organizational Information Collection"
    action: "investigate"
    description: "Review available external exposure reports, public sources, unauthorized access to organizational records, and suspicious requests for business or employee information."
    expected_result: "The likely collection method, timeline, source context, and authorization status are assessed."
  - id: "correlate-targeting-activity"
    order: 5
    name: "Correlate Related Targeting Activity"
    action: "analyze"
    description: "Correlate collected information with targeted phishing, impersonation, suspicious communications, identity alerts, and activity involving business partners or key personnel."
    expected_result: "Potential targeting activity and related follow-on threats are identified."
  - id: "determine-scope-and-protect-organization"
    order: 6
    name: "Determine Scope and Protect the Organization"
    action: "contain"
    description: "Identify affected personnel, facilities, business functions, and third-party relationships. Coordinate proportionate protective measures with relevant business and security owners."
    expected_result: "The exposure scope is established and justified protective measures are initiated."
  - id: "validate-protective-measures"
    order: 7
    name: "Validate Protective Measures"
    action: "validate"
    description: "Verify applicable information exposure remediation, access restrictions, third-party reviews, employee notifications, and monitoring improvements."
    expected_result: "Required protective measures are verified and remaining exposure risks are documented."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document exposed information, affected business functions, supporting evidence, protective actions, and remaining risks."
    expected_result: "The organizational information investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "gather-victim-org-information"
---

# Gather Victim Org Information Investigation and Response

## Purpose

This playbook provides guidance for investigating suspected collection or exposure of organizational information, including physical locations, business relationships, operational schedules, and employee roles.

The objective is to assess exposed information, identify potential targeting risks, correlate related activity, and coordinate appropriate protective measures.

## MITRE ATT&CK

| Technique | Name                          | Relevance                                                                                  |
| --------- | ----------------------------- | ------------------------------------------------------------------------------------------ |
| T1591     | Gather Victim Org Information | Collecting organizational information for targeting.                                       |
| T1591.001 | Determine Physical Locations  | Identifying organizational facilities, offices, and other physical locations.              |
| T1591.002 | Business Relationships        | Identifying suppliers, contractors, partners, and other business relationships.            |
| T1591.003 | Identify Business Tempo       | Identifying operational schedules, business cycles, and significant organizational events. |
| T1591.004 | Identify Roles                | Identifying employee roles, responsibilities, and organizational positions.                |

Apply sub-technique mappings according to the actual information collected. Do not assign all four sub-techniques to every organizational information exposure incident.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- External threat intelligence identifies targeted collection of organizational information.
- Organizational charts or departmental structures appear in unauthorized public sources.
- Information about offices, facilities, or operational locations is exposed unexpectedly.
- Business relationships or supplier dependencies appear in suspicious targeting activity.
- Operational schedules or business-critical periods are collected in suspicious circumstances.
- Information about key personnel or privileged business roles is exposed.
- Organizational information gathering is followed by targeted phishing, impersonation, or suspicious access attempts.

## Scope

The investigation should consider:

- Organizational offices, facilities, branches, and operational locations.
- Publicly exposed information about facility locations and business operations.
- Suppliers, contractors, managed service providers, business partners, and other external relationships.
- Third-party dependencies and relevant business connections.
- Business operating hours, operational schedules, seasonal activities, and significant organizational events.
- Publicly exposed information about business-critical periods.
- Organizational charts, departmental responsibilities, key personnel, and business decision-makers.
- Publicly exposed information about employee responsibilities and access-related roles.

Collect only the information necessary to establish the exposure and assess its security impact.

## Investigation Procedure

### Step 1 - Identify Organizational Information Exposure

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- suspected collection or exposure method;
- affected organizational information;
- relevant business functions;
- reported public source or exposure location;
- associated targeting activity;
- initial detection context.

Establish whether the reported information concerns physical locations, business relationships, operational schedules, or employee roles.

Determine whether the information was identified through external monitoring, public sources, internal security alerts, or an employee report.

**Expected outcome:** The suspected organizational information collection or exposure and its initial scope are identified.

### Step 2 - Preserve Organizational Evidence

Preserve available evidence before modifying organizational information or removing exposed content.

Collect:

- relevant threat intelligence reports;
- external exposure notifications;
- public source references;
- organizational charts and relevant documentation;
- facility and location records;
- supplier and business relationship records;
- relevant operating schedules;
- security alerts and suspicious communications;
- available identity and access monitoring records.

Record evidence collection timestamps, source systems, and the context in which the information was identified.

Store sensitive organizational and employee information in approved evidence repositories with restricted access.

**Expected outcome:** Relevant evidence and its collection context are preserved.

### Step 3 - Verify Organizational Information

Determine which organizational information may have been collected or exposed.

Review the following categories:

**Physical locations**

- office and facility locations;
- operational sites and branches;
- publicly available facility information;
- locations associated with critical business operations.

**Business relationships**

- suppliers and contractors;
- business partners;
- managed service providers;
- third-party service dependencies;
- publicly disclosed commercial relationships.

**Business tempo**

- normal business operating hours;
- seasonal operational periods;
- important business events;
- publicly disclosed maintenance or operational schedules;
- business-critical periods.

**Employee roles**

- organizational charts;
- departmental responsibilities;
- key business decision-makers;
- IT and security responsibilities;
- publicly disclosed employee positions.

Distinguish between information intentionally published for business purposes and information that should remain restricted.

Do not collect additional employee personal information unless it is necessary and authorized for the investigation.

**Expected outcome:** The affected information categories, business functions, and confidence of the findings are established.

### Step 4 - Investigate Organizational Information Collection

Investigate the activity associated with the suspected collection or exposure.

Review:

- external threat intelligence reports;
- public websites and organizational publications;
- exposed organizational documents;
- unauthorized publication of internal records;
- suspicious requests for organizational information;
- unexpected access to internal documentation repositories;
- reports involving suppliers or business partners;
- relevant employee security reports.

Where internal telemetry is available, review:

- access to organizational document repositories;
- unusual downloads of organizational charts or business records;
- suspicious access to employee directories;
- relevant email and collaboration platform alerts;
- unusual access to supplier or contractor information;
- related identity and authentication events.

Determine whether the information was intentionally published, accidentally exposed, obtained through unauthorized access, or collected through suspicious direct requests.

Much of this reconnaissance may occur outside the organization's direct visibility. The absence of internal alerts does not establish that external information collection did not occur.

**Expected outcome:** The likely collection method, timeline, source context, and authorization status are assessed.

### Step 5 - Correlate Targeting Activity

Determine whether the exposed organizational information is associated with additional suspicious activity.

Correlate findings with:

- targeted phishing campaigns;
- business email compromise indicators;
- executive or employee impersonation;
- suspicious requests involving suppliers or contractors;
- unusual communications referencing internal business processes;
- suspicious access attempts against employee accounts;
- identity and authentication alerts;
- unusual activity involving business-critical personnel;
- suspicious activity targeting organizational facilities;
- related third-party security incidents.

Assess whether the collected information could have supported:

- targeted social engineering;
- executive impersonation;
- supplier or contractor impersonation;
- targeted credential theft;
- attacks against business-critical operations;
- abuse of trusted business relationships.

A publicly available employee role, business relationship, or operating schedule does not independently prove malicious targeting.

Look for corroborating evidence such as suspicious communications, unauthorized access attempts, or confirmed impersonation activity.

**Expected outcome:** Potential targeting activity and related follow-on threats are identified.

### Step 6 - Determine Scope and Protect the Organization

Determine the full scope of the exposure and identify affected organizational functions.

Investigate:

- exposed organizational information;
- affected facilities and operational locations;
- relevant departments and business functions;
- exposed supplier and contractor relationships;
- affected employee roles;
- exposed operational schedules;
- sensitive information available through external sources;
- related suspicious communications or access attempts.

When sensitive organizational information is exposed, coordinate protective measures with the relevant business and security owners.

Depending on the incident, consider:

- removing unauthorized public copies of internal organizational documents;
- restricting access to internal organizational charts;
- reviewing public disclosures containing sensitive operational details;
- notifying affected employees through approved procedures;
- reviewing supplier and contractor verification processes;
- strengthening verification procedures for sensitive business requests;
- reviewing access to organizational documentation repositories;
- escalating suspected phishing or impersonation to the appropriate response workflow.

Do not remove legitimate public business information without assessing its operational and legal implications.

Document protection decisions, affected business functions, operational impact, and remaining risks.

**Expected outcome:** The exposure scope is established and justified protective measures are initiated.

### Step 7 - Validate Protective Measures

Verify that required protective measures have been completed.

Review:

- removal or restriction of unauthorized organizational information;
- access controls for internal organizational documents;
- public exposure of sensitive facility information;
- third-party relationship verification;
- employee notifications, where required;
- business communication verification procedures;
- monitoring for targeted phishing and impersonation;
- access to relevant organizational information repositories.

Confirm that:

- unnecessary sensitive organizational information is no longer publicly exposed where remediation is possible;
- access to internal organizational records follows approved security requirements;
- affected business relationships have been reviewed;
- employees and relevant business owners have received appropriate guidance;
- suspicious targeting activity is monitored;
- remaining exposure risks have assigned owners.

Where information is hosted by a third party, document the removal or restriction request and its status.

Continue monitoring for targeted phishing, impersonation, suspicious supplier communications, and unauthorized access attempts.

**Expected outcome:** Required protective measures are verified and remaining exposure risks are documented.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all protective, containment, and follow-up actions.

## Evidence to Collect

| Evidence                   | Description                                                                         |
| -------------------------- | ----------------------------------------------------------------------------------- |
| Alert                      | Detection source, alert identifier, severity, and timestamp.                        |
| Organizational Information | Exposed organizational charts, departmental structures, and business documentation. |
| Physical Locations         | Relevant facility and operational location information.                             |
| Business Relationships     | Supplier, contractor, partner, and third-party relationship records.                |
| Business Tempo             | Relevant operating schedules and business-critical periods.                         |
| Employee Roles             | Relevant organizational roles and responsibilities.                                 |
| Exposure Source            | Public website, repository, external report, or other identified source.            |
| Access Records             | Relevant access to organizational documentation and information repositories.       |
| Communications             | Suspicious emails, requests, impersonation attempts, and business communications.   |
| Identity Activity          | Relevant authentication and access alerts.                                          |
| Related Activity           | Phishing, business email compromise, and third-party security alerts.               |
| Timeline                   | Sequence of exposure, collection, and related targeting activity.                   |
| Response Actions           | Information removal, access restrictions, notifications, and monitoring records.    |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the information is intentionally published for legitimate business purposes;
- the source is an authorized business, research, or security activity;
- the identified business relationships are legitimate and documented;
- the information exposure is expected and approved;
- no evidence of unauthorized targeting or related malicious activity is identified.

Document the source and authorization context before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- sensitive organizational information appears in an unexpected public source;
- internal organizational documentation is exposed without clear authorization;
- unusual requests target employee roles or business relationships;
- operational schedules or facility information are collected in suspicious circumstances;
- targeted communications reference non-public organizational information;
- the source or purpose of the collection cannot be established.

Continue investigation and apply proportionate protective measures where justified.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized collection of sensitive organizational information for targeting;
- unauthorized access to internal organizational documentation;
- organizational information used in confirmed phishing or impersonation attempts;
- business relationships exploited in a confirmed social engineering or intrusion attempt;
- exposed operational information associated with a confirmed malicious operation;
- reconnaissance associated with confirmed unauthorized access or broader intrusion activity.

Escalate suspected or confirmed compromise to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether organizational information was collected or exposed for malicious targeting.

Document:

- evidence collected;
- affected organizational information;
- exposure sources examined;
- unavailable evidence;
- attribution limitations;
- potential business risks;
- protective measures already applied;
- additional investigation requirements.

## Escalation

Escalate the investigation when:

- sensitive organizational charts or internal business documentation are exposed;
- information about critical facilities or business operations is disclosed unexpectedly;
- key personnel are targeted through suspicious communications;
- supplier or contractor relationships may be abused;
- business-critical schedules are exposed;
- targeted phishing or impersonation is identified;
- multiple departments or business functions are affected;
- unauthorized access or broader compromise is suspected.

## Response Guidance

For confirmed malicious organizational information collection or exposure:

1. Preserve relevant external exposure, organizational, and security evidence.
2. Identify affected personnel, business functions, facilities, and third-party relationships.
3. Determine whether sensitive operational information was exposed.
4. Correlate the exposure with phishing, impersonation, and suspicious access attempts.
5. Restrict unauthorized access to sensitive organizational documentation.
6. Review supplier verification and business communication procedures.
7. Notify affected personnel and business owners through approved channels.
8. Strengthen monitoring for targeted social engineering and identity attacks.
9. Escalate confirmed phishing, account compromise, or unauthorized access to the relevant incident-response playbook.
10. Document the investigation timeline, evidence, protective actions, and remaining risks.

Do not treat public organizational information as proof of compromise. Base escalation and response decisions on the sensitivity of the information and supporting evidence.

## Related Playbooks

- `playbooks/reconnaissance/gather-victim-identity-information.md`
- `playbooks/reconnaissance/gather-victim-network-information.md`
- `playbooks/response/business-email-compromise-response.md`
- `playbooks/response/phishing-response.md`
- `playbooks/response/supply-chain-incident-response.md`

## Validation

Validate this playbook using authorized external exposure monitoring and controlled organizational information exposure scenarios.

Validation should confirm that:

- exposed organizational information can be identified;
- physical location information can be assessed;
- supplier and business relationships can be reviewed;
- exposed operational schedules can be evaluated;
- relevant employee roles and responsibilities can be identified;
- suspicious communications can be correlated with exposed information;
- protective measures can be assigned to the appropriate business owners;
- remaining exposure risks can be documented.

Validation must use approved organizational information, test data, and authorized assessment procedures.

## Safety

This playbook is intended for defensive security operations, organizational protection, threat intelligence, and incident response. Treat organizational charts, employee roles, facility details, business relationships, and operational schedules as sensitive information, applying data minimization, access controls, and approved evidence-handling procedures.

Do not collect unnecessary personal information or access private organizational records without authorization. Protect affected employees and business partners from unnecessary disclosure throughout the investigation.
