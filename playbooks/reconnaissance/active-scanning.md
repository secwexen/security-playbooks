---
id: "active-scanning"
name: "Active Scanning Investigation and Response"
category: "reconnaissance"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-29T11:00:00Z"
updated_at: "2026-12-29T11:00:00Z"
description: "Detects and investigates suspected unauthorized active scanning against organizational infrastructure and coordinates appropriate containment and response."
objective: "Determine whether observed scanning activity is authorized or suspicious, identify its source and targets, assess the information exposed, and coordinate an appropriate response."
severity: "medium"
mitre_attack:
  - "T1595"
  - "T1595.001"
  - "T1595.002"
  - "T1595.003"
triggers:
  - "Network monitoring identifies repeated connection attempts against multiple hosts or ports."
  - "Firewall or IDS telemetry identifies unusual probing activity from an external or internal source."
  - "An unfamiliar source systematically enumerates services or exposed infrastructure."
  - "Web server logs show repeated requests for paths, files, or directories consistent with wordlist scanning."
  - "Security monitoring identifies vulnerability probing against internet-facing applications."
  - "Scanning activity targets systems or network ranges outside an approved assessment scope."
prerequisites:
  - "Access to firewall, IDS, and network traffic telemetry."
  - "Access to relevant network flow records."
  - "Access to web server, reverse proxy, and WAF logs where applicable."
  - "Access to asset inventory and network ownership information."
  - "Access to authorized vulnerability scanning schedules and source addresses."
  - "Approved procedures for blocking or restricting network sources."
tags:
  - "reconnaissance"
  - "active-scanning"
  - "network-scanning"
  - "vulnerability-scanning"
  - "port-scanning"
  - "wordlist-scanning"
  - "network-security"
  - "incident-response"
  - "mitre-attack"
references:
  - "https://attack.mitre.org/techniques/T1595/"
  - "https://attack.mitre.org/techniques/T1595/001/"
  - "https://attack.mitre.org/techniques/T1595/002/"
  - "https://attack.mitre.org/techniques/T1595/003/"
  - "https://attack.mitre.org/detectionstrategies/DET0830/"
  - "https://attack.mitre.org/detectionstrategies/DET0817/"
  - "https://attack.mitre.org/detectionstrategies/DET0867/"
  - "https://attack.mitre.org/detectionstrategies/DET0868/"
steps:
  - id: "identify-scanning-alert"
    order: 1
    name: "Identify Scanning Activity"
    action: "investigate"
    description: "Identify the detection source, alert timestamp, suspected source addresses, targeted assets, observed protocols, and reported scanning behavior."
    expected_result: "The initial scanning activity, detection context, and potentially affected assets are identified."
  - id: "preserve-network-evidence"
    order: 2
    name: "Preserve Network Evidence"
    action: "collect"
    description: "Preserve relevant firewall, IDS, network flow, web server, WAF, and other available network telemetry before modifying security controls."
    expected_result: "Relevant network evidence and its collection context are preserved."
  - id: "verify-source-and-target-context"
    order: 3
    name: "Verify Source and Target Context"
    action: "analyze"
    description: "Determine whether the source belongs to an approved scanner, trusted partner, internal assessment system, or unknown infrastructure. Verify target ownership, exposure, and assessment scope."
    expected_result: "The source and target context, including known authorized scanning activity, is established."
  - id: "investigate-scanning-pattern"
    order: 4
    name: "Investigate Scanning Patterns"
    action: "investigate"
    description: "Analyze connection frequency, destination diversity, port distribution, protocol behavior, request paths, response patterns, and indicators of IP range, vulnerability, or wordlist scanning."
    expected_result: "The scanning pattern and likely reconnaissance activity are characterized."
  - id: "correlate-related-activity"
    order: 5
    name: "Correlate Related Network Activity"
    action: "analyze"
    description: "Correlate scanning events with authentication attempts, application errors, exploit-related alerts, successful connections, endpoint telemetry, and other activity involving the same source or targets."
    expected_result: "Potential follow-on activity and any relationship to exploitation or unauthorized access are assessed."
  - id: "determine-scope-and-contain"
    order: 6
    name: "Determine Scope and Contain the Threat"
    action: "contain"
    description: "Identify all affected assets and determine whether scanning is ongoing or associated with additional suspicious activity. Apply proportionate, approved network restrictions when justified."
    expected_result: "The investigation scope is established and any justified containment actions are documented."
  - id: "validate-exposure-and-monitor"
    order: 7
    name: "Validate Exposure and Monitor"
    action: "validate"
    description: "Review exposed services and application configurations, confirm that identified weaknesses are handled through the vulnerability management process, and monitor for renewed scanning or follow-on activity."
    expected_result: "Relevant exposure and follow-on risks are assessed, with monitoring or remediation actions assigned."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Classify the investigation and document the evidence, source and target context, scanning behavior, affected assets, containment decisions, and remaining risks."
    expected_result: "The active scanning investigation has a documented outcome and response record."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "active-scanning"
---

# Active Scanning Investigation and Response

## Purpose

This playbook provides a structured procedure for investigating suspected unauthorized active scanning against organizational infrastructure.

Active scanning involves directly probing systems or network services to collect information about reachable hosts, exposed ports, running services, application behavior, or potential vulnerabilities.

Scanning activity may be performed by external threat actors, authorized security teams, vulnerability management platforms, service providers, or internet-wide measurement systems.

The presence of scanning traffic alone does not establish malicious intent or successful compromise. The investigation must establish the source, target, authorization context, observed behavior, and any associated activity.

The objective is to identify suspicious reconnaissance, assess exposed infrastructure, and determine whether additional investigation or containment is necessary.

## MITRE ATT&CK

| Technique | Name                   | Relevance                                                                                                  |
| --------- | ---------------------- | ---------------------------------------------------------------------------------------------------------- |
| T1595     | Active Scanning        | Direct probing of victim infrastructure to gather information for targeting.                               |
| T1595.001 | Scanning IP Blocks     | Probing ranges of IP addresses to identify active hosts and exposed services.                              |
| T1595.002 | Vulnerability Scanning | Probing systems or applications to identify potentially exploitable software, versions, or configurations. |
| T1595.003 | Wordlist Scanning      | Iteratively requesting paths, files, directories, or resources using generic or target-specific wordlists. |

Use the parent technique when the available evidence establishes active scanning but does not support a specific sub-technique. Apply sub-technique mappings only when the observed behavior supports them.

These techniques belong to the Reconnaissance tactic. Their presence does not independently establish exploitation or initial access.

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- Repeated connection attempts against multiple destination addresses or ports.
- Systematic probing of externally exposed network services.
- Unusual ICMP, TCP, UDP, or application-layer request patterns.
- Repeated requests for common or unusual web paths and files.
- Requests that appear to identify software versions or known vulnerabilities.
- Scanning originating from an unknown source or outside an approved assessment scope.
- Similar probing activity targeting multiple organizational assets.
- Scanning followed by suspicious authentication attempts or application activity.

## Scope

The investigation should consider:

- source IP addresses and available source attribution;
- destination IP addresses and hostnames;
- affected network segments;
- targeted ports and protocols;
- exposed services and application endpoints;
- timestamps and scanning duration;
- connection frequency and request volume;
- HTTP methods, paths, and response codes where applicable;
- firewall, IDS, IPS, and WAF observations;
- network flow records;
- authorized scanning schedules and source addresses;
- asset ownership and exposure classification;
- related authentication and exploitation alerts;
- evidence of successful access or follow-on activity.

## Investigation Procedure

### Step 1 - Identify Scanning Activity

Determine:

- detection source;
- alert identifier;
- detection timestamp;
- suspected source IP address;
- destination IP addresses and hostnames;
- targeted ports and protocols;
- observed request patterns;
- affected network segment;
- initial detection context.

Establish whether the alert represents repeated probing, broad network discovery, vulnerability-oriented requests, or web content enumeration.

Record the original alert details before changing network controls.

**Expected outcome:** The initial scanning activity and affected assets are identified.

### Step 2 - Preserve Network Evidence

Preserve available network evidence before modifying security controls.

Collect:

- firewall connection and deny logs;
- IDS and IPS alerts;
- network flow records;
- relevant packet captures, if available;
- web server access logs;
- reverse proxy and WAF logs;
- DNS records relevant to the investigation;
- cloud network flow logs, where applicable;
- related security alerts.

Record evidence collection timestamps, time zones, source systems, and relevant retention limitations.

Preserve packet captures only where available and authorized. Full packet capture is not a prerequisite for investigating scanning activity.

Avoid deleting, suppressing, or broadly blocking traffic before the relevant evidence has been preserved, unless immediate containment is necessary.

**Expected outcome:** Relevant network evidence and its collection context are preserved.

### Step 3 - Verify Source and Target Context

Determine whether the scanning source is expected and authorized.

Review:

- approved vulnerability scanner addresses;
- scheduled penetration tests;
- authorized external security assessments;
- partner or service-provider scanning activity;
- internal security assessment systems;
- known monitoring and internet measurement services;
- source network ownership and available reputation information.

Verify that the targeted systems belong to the organization or are within the organization's authorized assessment scope.

Do not rely exclusively on IP reputation or geolocation to classify activity. Shared hosting, cloud infrastructure, VPNs, proxies, and compromised systems can affect attribution.

Determine whether the activity is:

- authorized and within scope;
- authorized but outside the approved schedule or scope;
- unexpected but not yet demonstrably malicious;
- suspicious and potentially unauthorized;
- of unknown origin or authorization status.

**Expected outcome:** The source and target context, including authorized scanning activity, is documented.

### Step 4 - Investigate Scanning Patterns

Analyze the network and application behavior to characterize the observed activity.

Review:

- number of unique destination addresses;
- number and distribution of targeted ports;
- connection attempts per time interval;
- repeated connection failures;
- protocol and service characteristics;
- TCP connection patterns;
- ICMP probing behavior;
- HTTP request methods and paths;
- unusual or repeated URL patterns;
- requests for common administrative or configuration paths;
- requests containing vulnerability-related patterns;
- response codes and response sizes;
- source address changes during the activity.

Consider the following behavioral categories:

| Pattern                  | Investigation Focus                                                                              |
| ------------------------ | ------------------------------------------------------------------------------------------------ |
| IP range scanning        | Repeated probes against multiple addresses within an address range.                              |
| Port and service probing | Attempts to identify reachable ports and exposed services.                                       |
| Vulnerability scanning   | Requests or probes associated with identifying vulnerable software, versions, or configurations. |
| Wordlist scanning        | Repeated requests for candidate directories, files, endpoints, or resource names.                |
| Distributed scanning     | Similar probing behavior originating from multiple source addresses.                             |

Do not classify an activity solely by the number of requests. Consider the organization's normal traffic, expected scanner behavior, service architecture, and available telemetry.

**Expected outcome:** The scanning pattern and likely reconnaissance activity are characterized.

### Step 5 - Correlate Related Network Activity

Determine whether scanning is isolated or associated with additional suspicious behavior.

Correlate the activity with:

- authentication attempts against exposed services;
- unusual login failures or successful logins;
- application errors and unexpected responses;
- exploit-related IDS or WAF alerts;
- suspicious HTTP requests;
- endpoint security alerts on targeted systems;
- unexpected process or service activity;
- changes to exposed applications;
- activity from related source addresses;
- subsequent connections to the same targets.

Pay particular attention to scanning followed by successful authentication, suspicious application behavior, or evidence of exploitation.

A vulnerability probe or unusual HTTP request does not prove that the targeted vulnerability was successfully exploited.

**Expected outcome:** Potential follow-on activity and any relationship to unauthorized access are assessed.

### Step 6 - Determine Scope and Contain the Threat

Determine the full scope of the activity.

Investigate:

- all targeted IP addresses and hostnames;
- affected external and internal services;
- additional source addresses showing similar behavior;
- other network segments receiving related traffic;
- services that returned potentially sensitive information;
- systems showing evidence of successful access;
- scanning activity that continued after initial detection.

When unauthorized scanning is ongoing and presents a material risk, apply approved and proportionate containment measures.

Depending on the incident, consider:

- blocking or rate-limiting confirmed malicious source addresses;
- applying temporary restrictions to targeted exposed services;
- enabling or tuning appropriate network detection controls;
- restricting access to unnecessarily exposed management interfaces;
- escalating suspected exploitation to the relevant incident-response workflow;
- coordinating with network, infrastructure, and application owners.

Avoid broad blocking based only on a single scanning alert. Shared infrastructure and legitimate security services may use the same source addresses.

Document containment decisions, affected services, business impact, and any systems that could not be examined.

**Expected outcome:** The investigation scope is established and justified containment actions are documented.

### Step 7 - Validate Exposure and Monitor

Assess whether the scanning activity revealed exposed or potentially vulnerable organizational assets.

Review:

- externally reachable services;
- service and software versions exposed through banners;
- unnecessary open ports;
- publicly accessible administrative interfaces;
- web application paths and resources exposed unintentionally;
- known vulnerabilities identified by authorized scanning;
- configuration weaknesses reported by security tools;
- relevant vulnerability management records.

Coordinate confirmed vulnerability findings with the vulnerability management and system ownership teams.

Continue monitoring for:

- repeated scanning from the same source;
- similar activity from new source addresses;
- authentication attempts against previously targeted services;
- exploit-related requests;
- suspicious application or endpoint activity.

Do not perform additional intrusive scans as part of this investigation unless explicitly authorized and within the approved assessment scope.

**Expected outcome:** Relevant exposure and follow-on risks are assessed, with monitoring or remediation actions assigned.

### Step 8 - Determine Response Outcome

Classify the investigation as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the evidence supporting the classification and record all containment, remediation, monitoring, and follow-up actions.

## Evidence to Collect

| Evidence         | Description                                                                |
| ---------------- | -------------------------------------------------------------------------- |
| Alert            | Detection source, alert identifier, severity, and timestamp.               |
| Source           | Source IP addresses and available network ownership context.               |
| Targets          | Destination IP addresses, hostnames, and asset identifiers.                |
| Network Traffic  | Firewall, IDS, IPS, and network flow records.                              |
| Packet Data      | Relevant packet captures, where available and authorized.                  |
| Web Requests     | HTTP methods, requested paths, response codes, and timestamps.             |
| WAF and Proxy    | Application-layer security alerts and request records.                     |
| Scan Pattern     | Connection frequency, targeted ports, protocols, and request distribution. |
| Authorization    | Approved scanner addresses, assessment schedules, and scope records.       |
| Asset Context    | Asset ownership, exposure, service inventory, and business criticality.    |
| Related Activity | Authentication attempts, exploit alerts, and endpoint telemetry.           |
| Timeline         | Sequence and duration of observed scanning and related activity.           |
| Response Actions | Blocking, rate limiting, escalation, and monitoring records.               |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- the source is associated with an authorized scanner or documented assessment;
- the activity is within the approved scope and schedule;
- the observed behavior is consistent with the authorized activity;
- no evidence of unauthorized access or related malicious activity is identified.

Document the authorization and assessment context before closing the investigation.

### Suspicious

Classify the activity as **suspicious** when:

- scanning originates from an unknown or unverified source;
- the activity targets unexpected assets or services;
- repeated probing or enumeration is observed;
- the scanning pattern is inconsistent with normal organizational activity;
- the source or purpose cannot be established;
- related activity requires additional investigation.

Continue monitoring and investigate potentially affected systems.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- unauthorized reconnaissance targeting organizational infrastructure;
- scanning associated with a broader malicious operation;
- vulnerability probing followed by evidence of exploitation;
- scanning followed by unauthorized authentication or access;
- coordinated probing associated with other confirmed malicious activity.

Escalate to the appropriate incident-response workflow when exploitation or compromise is suspected or confirmed.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish whether the scanning activity was authorized or malicious.

Document:

- evidence collected;
- source attribution limitations;
- missing network or application telemetry;
- affected assets;
- authorization checks performed;
- additional investigation requirements;
- current containment and monitoring status.

## Escalation

Escalate the investigation when:

- scanning targets critical or sensitive infrastructure;
- unauthorized vulnerability scanning is identified;
- exposed services appear vulnerable to known exploitation;
- scanning is followed by suspicious authentication activity;
- exploit-related alerts are observed;
- multiple organizational assets are targeted;
- evidence suggests a coordinated or distributed operation;
- successful unauthorized access or system compromise is suspected.

## Response Guidance

For confirmed malicious scanning or scanning associated with a broader intrusion:

1. Preserve relevant network and application telemetry.
2. Identify the source addresses and targeted organizational assets.
3. Establish whether the activity is ongoing and determine its scope.
4. Correlate scanning with authentication, exploitation, and endpoint activity.
5. Apply approved network restrictions where justified.
6. Coordinate vulnerability assessment and remediation with asset owners.
7. Monitor targeted services for repeated probing and follow-on activity.
8. Escalate confirmed exploitation or compromise to the relevant incident-response playbook.
9. Document the investigation timeline, evidence, decisions, and remaining risks.

Do not treat scanning activity alone as proof of compromise. Confirm exploitation or unauthorized access through supporting evidence.

## Related Playbooks

- `playbooks/response/vulnerability-exploitation-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/ddos-response.md`

## Validation

Validate this playbook using authorized network monitoring and controlled scanning scenarios.

Validation should confirm that:

- scanning alerts can be identified from available network telemetry;
- source and destination assets can be established;
- authorized scanners can be distinguished from unexpected sources using organizational records;
- IP range, vulnerability, and wordlist scanning patterns can be investigated where relevant;
- network and application evidence can be preserved;
- scanning activity can be correlated with authentication and exploitation alerts;
- containment decisions are proportionate and documented;
- exposure findings can be assigned to the appropriate remediation workflow.

Validation must remain within approved systems, test environments, and assessment scopes.

## Safety

This playbook is intended for defensive security operations, network monitoring, incident response, and authorized security assessments.

Do not scan systems outside the organization's authorized scope. Do not perform intrusive vulnerability testing or exploitation as part of routine investigation. Apply network restrictions only through approved operational procedures and consider the availability impact on legitimate services.
