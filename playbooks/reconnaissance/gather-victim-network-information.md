---
id: "gather-victim-network-information"
name: "Gather Victim Network Information Investigation and Response"
category: "reconnaissance"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-29T17:03:00Z"
updated_at: "2026-12-29T18:01:00Z"
description: "Detects and investigates suspected collection or exposure of organizational network information, including domains, DNS records, IP addresses, network topology, trust dependencies, and security appliances."
objective: "Determine what organizational network information has been collected or exposed, assess its potential use in targeting, identify affected infrastructure and dependencies, and coordinate appropriate protective measures."
severity: "medium"
mitre_attack:
  - "T1590"
  - "T1590.001"
  - "T1590.002"
  - "T1590.003"
  - "T1590.004"
  - "T1590.005"
  - "T1590.006"
triggers:
  - "External threat intelligence reports collection of organizational network information."
  - "Unexpected exposure of internal network diagrams, infrastructure documentation, or network configuration files is identified."
  - "Public sources reveal previously undocumented organizational domains, IP ranges, or network services."
  - "DNS or domain registration information exposes unexpected infrastructure or third-party dependencies."
  - "Network monitoring identifies reconnaissance activity targeting organizational network infrastructure."
  - "Configuration files or public documentation reveal details about network security appliances."
  - "Information about trusted network connections or third-party access is discovered in an unauthorized public source."
prerequisites:
  - "Access to approved external threat intelligence and exposure monitoring."
  - "Access to organizational domain and DNS inventories."
  - "Access to public IP address and network asset inventories."
  - "Access to network architecture and topology documentation."
  - "Access to firewall, proxy, and network security appliance inventories."
  - "Access to network flow, firewall, IDS, and DNS telemetry where available."
  - "Access to third-party and network trust relationship records."
  - "Authorized procedures for handling sensitive network configuration information."
tags:
  - "reconnaissance"
  - "victim-network-information"
  - "network-reconnaissance"
  - "domain-properties"
  - "dns"
  - "network-topology"
  - "ip-addresses"
  - "network-trust"
  - "network-security-appliances"
  - "infrastructure-security"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1590/"
  - "https://attack.mitre.org/techniques/T1590/001/"
  - "https://attack.mitre.org/techniques/T1590/002/"
  - "https://attack.mitre.org/techniques/T1590/003/"
  - "https://attack.mitre.org/techniques/T1590/004/"
  - "https://attack.mitre.org/techniques/T1590/005/"
  - "https://attack.mitre.org/techniques/T1590/006/"
  - "https://attack.mitre.org/detectionstrategies/DET0869/"
  - "https://attack.mitre.org/mitigations/M1056/"
steps:
  - id: "identify-network-information-alert"
    order: 1
    name: "Identify Network Information Exposure"
    action: "investigate"
    description: "Identify the detection source, alert timestamp, suspected information collection, affected domains, network assets, and initial targeting context."
    expected_result: "The suspected network information collection or exposure and its initial scope are identified."
  - id: "preserve-network-information-evidence"
    order: 2
    name: "Preserve Network Information Evidence"
    action: "collect"
    description: "Preserve relevant threat intelligence reports, exposure notifications, network monitoring records, configuration references, and available organizational documentation."
    expected_result: "Relevant evidence and its collection context are preserved."
  - id: "verify-exposed-network-information"
    order: 3
    name: "Verify Exposed Network Information"
    action: "analyze"
    description: "Determine which domain properties, DNS records, IP addresses, topology details, trust dependencies, or security appliance information may have been exposed."
    expected_result: "The exposed information types, affected infrastructure, and confidence of the findings are established."
  - id: "investigate-information-collection"
    order: 4
    name: "Investigate Network Information Collection"
    action: "investigate"
    description: "Review available external exposure reports, suspicious network activity, public technical records, and unauthorized access to network documentation or configuration information."
    expected_result: "The likely collection method, timeline, source context, and authorization status are assessed."
  - id: "correlate-reconnaissance-and-network-activity"
    order: 5
    name: "Correlate Reconnaissance and Network Activity"
    action: "analyze"
    description: "Correlate exposed network information with active scanning, suspicious DNS activity, access attempts, vulnerability probing, and activity involving trusted third parties."
    expected_result: "Potential targeting activity and related follow-on threats are identified."
  - id: "determine-scope-and-protect-infrastructure"
    order: 6
    name: "Determine Scope and Protect Infrastructure"
    action: "contain"
    description: "Identify affected network assets and dependencies, assess the sensitivity of exposed information, and coordinate proportionate protective measures with network and infrastructure owners."
    expected_result: "The exposure scope is established and justified infrastructure protection measures are initiated."
  - id: "validate-protective-measures"
    order: 7
    name: "Validate Protective Measures"
    action: "validate"
    description: "Verify applicable exposure remediation, network configuration reviews, access restrictions, third-party access reviews, and monitoring improvements."
    expected_result: "Required protective measures are verified and remaining exposure risks are documented."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document exposed information, affected infrastructure, supporting evidence, protective actions, and remaining risks."
    expected_result: "The network information investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "gather-victim-network-information"
---

# Gather Victim Network Information Investigation and Response

## Purpose

This playbook provides a structured procedure for investigating suspected collection or exposure of organizational network information.

Threat actors may collect information about an organization's network infrastructure to understand its external exposure, technical architecture, dependencies, and security controls.

This information may be obtained from public technical databases, organizational websites, DNS records, exposed configuration files, external documentation, active scanning, or unauthorized access to network information.

The collection of publicly available network information is not inherently malicious. Legitimate research, security assessments, service discovery, and internet-wide measurement activities may produce similar observations.

## MITRE ATT&CK

| Technique | Name                              | Relevance                                                                                                                      |
| --------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| T1590     | Gather Victim Network Information | Collecting information about organizational networks for targeting.                                                            |
| T1590.001 | Domain Properties                 | Identifying organizational domains, registration details, administrative contacts, and name server information.                |
| T1590.002 | DNS                               | Collecting DNS records, including records that reveal subdomains, mail infrastructure, and service providers.                  |
| T1590.003 | Network Trust Dependencies        | Identifying trusted third parties, service providers, contractors, and external organizations with network access.             |
| T1590.004 | Network Topology                  | Collecting information about the physical or logical arrangement of organizational networks and infrastructure.                |
| T1590.005 | IP Addresses                      | Identifying organizational public IP addresses, address ranges, and associated infrastructure.                                 |
| T1590.006 | Network Security Appliances       | Identifying deployed network security appliances, including firewalls, proxies, and network-based intrusion detection systems. |

Apply sub-technique mappings according to the actual information collected. Do not assign all six sub-techniques to every network information exposure incident.

The presence of publicly available network information does not independently establish malicious intent or compromise.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- External threat intelligence identifies collection of organizational network information.
- Internal network diagrams or configuration documentation are discovered in an unauthorized public location.
- Public records expose unexpected organizational domains, IP ranges, or infrastructure details.
- DNS records reveal infrastructure or service relationships that require exposure review.
- Network monitoring identifies suspicious reconnaissance against organizational assets.
- Network security appliance details appear in unexpected public sources.
- Information about trusted third-party network access is exposed.
- Active scanning or vulnerability probing follows the discovery of organizational infrastructure information.

## Scope

The investigation should consider:

- organizational domain names and registration details;
- DNS records and name server information;
- public IP addresses and address ranges;
- exposed subdomains and internet-facing services;
- network topology and infrastructure documentation;
- network trust relationships;
- third-party and managed service provider connections;
- firewall and proxy information;
- network-based intrusion detection and prevention systems;
- network configuration files;
- cloud and hosting provider dependencies;
- public technical databases and external exposure sources;
- active scanning and related network activity;
- potential follow-on targeting.

Collect only the network information necessary to establish the exposure and assess its security impact.

## Investigation Procedure

### Step 1 - Identify Network Information Exposure

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- suspected collection or exposure method;
- affected domains and network assets;
- type of information involved;
- reported public source or exposure location;
- associated reconnaissance activity;
- initial detection context.

Establish whether the reported information concerns domain properties, DNS, trust dependencies, topology, IP addresses, or network security appliances.

Determine whether the information was identified through external monitoring, public technical records, network telemetry, or an internal security report.

Record the original alert details before changing network configurations or removing exposed documentation.

### Step 2 - Preserve Network Information Evidence

Preserve available evidence before modifying infrastructure or removing exposed information.

Collect:

- relevant threat intelligence reports;
- external exposure notifications;
- public technical record references;
- DNS monitoring records;
- domain registration information;
- firewall and network monitoring alerts;
- relevant network flow records;
- exposed configuration or documentation references;
- internal network architecture records;
- third-party access and connectivity records.

Record evidence collection timestamps, source systems, and the context in which the information was identified.

For sensitive network documentation, use approved evidence repositories and restrict access to personnel involved in the investigation.

Avoid copying credentials, private keys, VPN secrets, or other authentication material into general incident tickets.

Preserve relevant evidence before removing or modifying exposed organizational content, unless immediate action is necessary to reduce ongoing risk.

**Expected outcome:** Relevant evidence and its collection context are preserved.

### Step 3 - Verify Exposed Network Information

Determine which network information may have been exposed and verify its relationship to organizational infrastructure.

Review the following information categories:

**Domain properties**

- registered organizational domains;
- domain registration and administrative information;
- name server records;
- domain ownership and management context;
- publicly exposed domain-related contacts.

**DNS information**

- A and AAAA records;
- MX records;
- NS records;
- TXT records;
- SPF and other email authentication records;
- publicly visible subdomains;
- DNS records associated with third-party services.

**Network trust dependencies**

- managed service providers;
- external contractors;
- trusted partner organizations;
- third-party network connections;
- external remote access relationships;
- shared infrastructure dependencies.

**Network topology**

- publicly exposed network diagrams;
- logical and physical network relationships;
- identified network segments;
- gateways and routing infrastructure;
- relationships between external and internal services.

**IP addresses**

- organizational public IP addresses;
- allocated address ranges;
- exposed infrastructure addresses;
- hosting and cloud provider associations;
- identified internet-facing services.

**Network security appliances**

- firewalls;
- proxies and secure web gateways;
- VPN gateways;
- network intrusion detection systems;
- network intrusion prevention systems;
- other publicly exposed security infrastructure details.

Compare findings with authorized asset inventories, network architecture documentation, and infrastructure ownership records.

Distinguish between information that is intentionally public, information that is operationally necessary, and information that should not be externally accessible.

**Expected outcome:** The exposed information types, affected infrastructure, and confidence of the findings are established.

### Step 4 - Investigate Network Information Collection

Investigate the activity associated with the suspected collection or exposure.

Review:

- external exposure monitoring reports;
- public technical database records;
- suspicious access to network documentation;
- unauthorized publication of configuration files;
- unusual access to infrastructure management systems;
- DNS-related security alerts;
- active scanning and network probing alerts;
- reports of exposed third-party connectivity information;
- relevant threat intelligence.

Where internal telemetry is available, review:

- firewall and proxy activity;
- DNS query and response records;
- network flow records;
- access to network management interfaces;
- administrative configuration changes;
- access to network architecture repositories;
- relevant identity and authentication events.

For exposed DNS information, assess whether the records reveal unexpected infrastructure, internal naming conventions, third-party services, or unnecessary technical details.

For network trust dependencies, establish whether the identified relationship is current, authorized, and appropriately restricted.

Do not perform intrusive discovery or attempt to access third-party infrastructure as part of this investigation.

MITRE ATT&CK notes that much of this reconnaissance may take place outside the organization's direct visibility. The absence of internal alerts does not establish that external information collection did not occur.

**Expected outcome:** The likely collection method, timeline, source context, and authorization status are assessed.

### Step 5 - Correlate Reconnaissance and Network Activity

Determine whether exposed network information is associated with additional reconnaissance or suspicious activity.

Correlate findings with:

- active scanning against organizational IP ranges;
- suspicious DNS queries or zone transfer attempts;
- vulnerability scanning alerts;
- unusual connections to exposed services;
- requests targeting identified network appliances;
- suspicious access to VPN or remote access services;
- authentication attempts against exposed infrastructure;
- exploitation-related network alerts;
- suspicious activity involving trusted third parties;
- changes to network infrastructure following the exposure.

Assess whether the information may have helped identify:

- internet-facing services;
- network entry points;
- third-party access paths;
- security appliance types;
- externally reachable management interfaces;
- relationships between organizational infrastructure and service providers.

A DNS query, public IP lookup, or infrastructure reference does not independently prove malicious reconnaissance.

Look for corroborating evidence such as repeated targeted probing, unauthorized access attempts, or exploitation-related activity.

**Expected outcome:** Potential targeting activity and related follow-on threats are identified.

### Step 6 - Determine Scope and Protect Infrastructure

Determine the full scope of the exposure and identify infrastructure requiring protective measures.

Investigate:

- all affected organizational domains;
- exposed public IP addresses and ranges;
- affected DNS records;
- exposed network documentation;
- affected network segments and services;
- identified trust relationships;
- third-party access dependencies;
- exposed network security appliance information;
- infrastructure showing evidence of suspicious access;
- related systems targeted by reconnaissance.

When sensitive or operationally useful information is exposed, coordinate protective measures with the relevant infrastructure owners.

Depending on the incident, consider:

- removing unauthorized public copies of internal network documentation;
- restricting access to exposed network management interfaces;
- reviewing publicly exposed DNS and domain configuration;
- restricting unnecessary external access to network services;
- reviewing firewall and proxy configurations;
- reviewing third-party network access permissions;
- rotating exposed credentials or secrets through approved procedures;
- strengthening monitoring for targeted infrastructure;
- escalating suspected exploitation to the appropriate incident-response workflow.

Do not remove legitimate public DNS records or interrupt necessary network dependencies without assessing the operational impact.

Do not assume that changing an IP address or removing a public document eliminates previously collected information.

Document containment decisions, affected services, business impact, and systems that could not be examined.

**Expected outcome:** The exposure scope is established and justified infrastructure protection measures are initiated.

### Step 7 - Validate Protective Measures

Verify that required protective measures have been completed.

Review:

- remediation of exposed internal documentation;
- domain and DNS configuration;
- public IP and service exposure;
- firewall and proxy configurations;
- network management interface accessibility;
- third-party network access permissions;
- network trust relationships;
- relevant administrative access;
- monitoring coverage for affected infrastructure;
- suspicious activity following remediation.

Confirm that:

- unnecessary technical information is no longer publicly exposed where remediation is possible;
- network access follows approved security requirements;
- third-party connectivity is authorized and appropriately restricted;
- exposed infrastructure is monitored;
- identified weaknesses have been assigned to the appropriate remediation owners.

Where information is hosted by a third party, document the removal or restriction request and its status.

Continue monitoring for repeated reconnaissance, active scanning, suspicious access attempts, and exploitation-related activity.

**Expected outcome:** Required protective measures are verified and remaining exposure risks are documented.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all protective, containment, and follow-up actions.

## Evidence to Collect

| Evidence                | Description                                                                                |
| ----------------------- | ------------------------------------------------------------------------------------------ |
| Alert                   | Detection source, alert identifier, severity, and timestamp.                               |
| Domain Information      | Organizational domains, registration context, and name server details.                     |
| DNS Records             | Relevant DNS records and associated infrastructure information.                            |
| IP Addresses            | Exposed public IP addresses, address ranges, and asset ownership.                          |
| Network Topology        | Exposed diagrams, network relationships, and infrastructure documentation.                 |
| Trust Dependencies      | Third-party organizations, service providers, and network access relationships.            |
| Security Appliances     | Exposed firewall, proxy, VPN, IDS, and IPS information.                                    |
| Exposure Source         | Public technical database, website, repository, or external report.                        |
| Network Telemetry       | Firewall, proxy, DNS, IDS, and network flow records.                                       |
| Administrative Activity | Relevant infrastructure access and configuration changes.                                  |
| Related Activity        | Active scanning, vulnerability probing, and suspicious access attempts.                    |
| Timeline                | Sequence of exposure, collection, and related reconnaissance activity.                     |
| Response Actions        | Documentation removal, access restrictions, configuration reviews, and monitoring records. |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the information is intentionally published for legitimate business purposes;
- the source is an authorized security assessment or monitoring activity;
- the observed information exposure is expected and approved;
- the identified network relationships are legitimate and documented;
- no evidence of unauthorized targeting or related malicious activity is identified.

Document the source and authorization context before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- internal network information appears in an unexpected public source;
- sensitive infrastructure details are exposed without clear authorization;
- unusual collection or probing activity targets organizational infrastructure;
- third-party network dependencies are identified in suspicious circumstances;
- the source or purpose of the collection cannot be established;
- additional investigation is required to assess potential targeting.

Continue investigation and apply proportionate protective measures where justified.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized collection of sensitive organizational network information for targeting;
- unauthorized access to network architecture or configuration documentation;
- network reconnaissance associated with a confirmed malicious operation;
- exposed infrastructure information used in targeted exploitation attempts;
- collection of network trust dependencies associated with attempts to compromise trusted relationships;
- reconnaissance associated with confirmed unauthorized access or broader intrusion activity.

Escalate suspected or confirmed exploitation to the appropriate incident-response workflow.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether network information was collected or exposed for malicious targeting.

Document:

- evidence collected;
- affected network information;
- exposure sources examined;
- unavailable evidence;
- attribution limitations;
- potential infrastructure risks;
- protective measures already applied;
- additional investigation requirements.

## Escalation

Escalate the investigation when:

- sensitive network architecture documentation is exposed;
- network security appliance details are disclosed unexpectedly;
- third-party trust dependencies may be abused;
- exposed information identifies critical infrastructure or management interfaces;
- reconnaissance is followed by vulnerability probing or suspicious access attempts;
- multiple organizational domains or network segments are affected;
- evidence indicates targeted exploitation;
- unauthorized access to network infrastructure is suspected or confirmed.

## Response Guidance

For confirmed malicious network information collection or exposure:

1. Preserve relevant external exposure, DNS, network, and infrastructure evidence.
2. Identify affected domains, IP addresses, network segments, and dependencies.
3. Determine whether sensitive topology or security appliance information was exposed.
4. Correlate the exposure with active scanning, vulnerability probing, and access attempts.
5. Restrict unnecessary exposure of internal network documentation and configuration information.
6. Review firewall, proxy, VPN, and third-party access configurations.
7. Coordinate remediation with network and infrastructure owners.
8. Strengthen monitoring for targeted assets and related activity.
9. Escalate confirmed exploitation or unauthorized access to the relevant incident-response playbook.
10. Document the investigation timeline, evidence, protective actions, and remaining risks.

Do not treat public availability of domain names, DNS records, or IP addresses as proof of compromise. Base escalation and containment decisions on the sensitivity of the information and supporting evidence.

## Related Playbooks

- `playbooks/reconnaissance/active-scanning.md`
- `playbooks/reconnaissance/gather-victim-identity-information.md`
- `playbooks/response/vulnerability-exploitation-response.md`
- `playbooks/response/isolate-host-response.md`

## Validation

Validate this playbook using authorized external exposure monitoring, network security monitoring, and controlled infrastructure documentation scenarios.

Validation should confirm that:

- exposed domain and DNS information can be identified;
- public IP addresses can be compared with authorized asset inventories;
- exposed network topology information can be assessed;
- third-party network trust dependencies can be reviewed;
- network security appliance information can be identified in exposure reports;
- relevant network telemetry can be correlated with reconnaissance activity;
- protective measures can be assigned to the appropriate infrastructure owners;
- remaining exposure risks can be documented.

Validation must use approved organizational assets, test data, and authorized assessment procedures.

## Safety

This playbook is intended for defensive security operations, infrastructure protection, threat intelligence, and incident response. Treat internal network diagrams, configuration files, trust relationships, and security appliance details as sensitive information, applying data minimization and approved evidence-handling procedures.

Do not access third-party infrastructure, conduct intrusive network discovery, bypass security controls without authorization, or disclose sensitive network information in reports, tickets, or public repositories.
