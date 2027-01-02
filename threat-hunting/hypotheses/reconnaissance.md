# Reconnaissance - Threat Hunting Hypothesis

## 1. Overview

**MITRE ATT&CK Tactic:** Reconnaissance
**Tactic ID:** TA0043
**Objective:** Identify activities that may indicate an adversary is gathering information about the organization, its infrastructure, personnel, technology, or external-facing services before attempting an intrusion.

Reconnaissance involves collecting information about a target organization and its environment. This activity may include identifying public-facing systems, researching employees and business relationships, enumerating domains and network infrastructure, or gathering information through phishing and other external sources.

Hunting should focus on suspicious information-gathering activity visible in organizational telemetry, including unusual DNS queries, web access patterns, scanning activity, information collection from internal systems, and interactions that may indicate targeted reconnaissance. External activities performed entirely outside the organization's visibility may not be directly detectable.

## 2. Hunting Hypothesis

An adversary may be gathering information about the organization, its employees, network infrastructure, public-facing services, or technology environment to identify potential attack opportunities and prepare subsequent intrusion activity.

This activity may involve network scanning, domain and DNS enumeration, employee research, collection of organizational information, or attempts to obtain information through phishing and other social engineering techniques.

**Primary hypothesis:**

> An adversary is conducting reconnaissance against the organization by collecting information about its infrastructure, personnel, technology, or external-facing services to identify potential attack paths and prepare further malicious activity.

## 3. Investigation Objectives

- Identify suspicious activities associated with information gathering against organizational assets.
- Detect unusual network scanning and service enumeration activity.
- Investigate unexpected DNS queries and domain discovery patterns.
- Identify attempts to collect information about employees, departments, and organizational relationships.
- Review suspicious access to public-facing applications and services.
- Investigate potential phishing activity intended to collect organizational or user information.
- Identify unusual enumeration of internal systems, accounts, and network resources.
- Determine the source, scope, and context of observed reconnaissance-related activity.
- Correlate reconnaissance indicators with subsequent initial access or exploitation attempts.
- Identify potentially targeted endpoints, services, accounts, and business units.
- Assess whether observed activity is consistent with legitimate research, authorized testing, or adversarial reconnaissance.

## 4. MITRE ATT&CK Mapping

Relevant techniques include:

| Technique                          | Technique ID | Description                                                                                    |
| ---------------------------------- | ------------ | ---------------------------------------------------------------------------------------------- |
| Active Scanning                    | T1595        | Actively probing victim infrastructure to identify systems, services, or vulnerabilities.      |
| Scanning IP Blocks                 | T1595.001    | Scanning ranges of IP addresses associated with the target.                                    |
| Vulnerability Scanning             | T1595.002    | Searching for vulnerabilities in exposed systems and services.                                 |
| Wordlist Scanning                  | T1595.003    | Using wordlists to identify resources such as directories, files, or endpoints.                |
| Gather Victim Host Information     | T1592        | Collecting information about target systems and their configurations.                          |
| Software                           | T1592.002    | Identifying software used by target systems.                                                   |
| Client Configurations              | T1592.004    | Gathering information about client configurations.                                             |
| Gather Victim Identity Information | T1589        | Collecting information about employees, users, or other identities associated with the target. |
| Credentials                        | T1589.001    | Gathering information about usernames and other credential-related identifiers.                |
| Email Addresses                    | T1589.002    | Collecting email addresses associated with the target.                                         |
| Employee Names                     | T1589.003    | Identifying employees and their names.                                                         |
| Gather Victim Network Information  | T1590        | Collecting information about the target's network infrastructure.                              |
| Domain Properties                  | T1590.001    | Gathering information about organizational domain properties.                                  |
| DNS                                | T1590.002    | Collecting information from DNS records and related infrastructure.                            |
| IP Addresses                       | T1590.005    | Identifying IP addresses associated with the target.                                           |
| Gather Victim Org Information      | T1591        | Collecting information about the target organization and its operations.                       |
| Determine Physical Locations       | T1591.001    | Identifying physical locations associated with the organization.                               |
| Business Relationships             | T1591.002    | Identifying business relationships and third-party dependencies.                               |
| Identify Business Tempo            | T1591.003    | Gathering information about organizational schedules and operational patterns.                 |
| Identify Roles                     | T1591.004    | Identifying organizational roles and responsibilities.                                         |
| Phishing for Information           | T1598        | Attempting to obtain information from the target through phishing techniques.                  |
| Spearphishing Service              | T1598.001    | Using third-party services or platforms to obtain information from targeted users.             |
| Spearphishing Attachment           | T1598.002    | Using attachments in phishing attempts to obtain information.                                  |
| Spearphishing Link                 | T1598.003    | Using links in phishing attempts to collect information.                                       |
| Spearphishing Voice                | T1598.004    | Using voice-based social engineering to obtain information.                                    |
| Search Open Technical Databases    | T1596        | Searching public technical databases for information about the target.                         |
| Search Open Websites/Domains       | T1593        | Searching publicly accessible websites and domains for target information.                     |

Technique applicability must be established from observed behavior. These mappings are hunting references, not confirmation that every technique is present in the environment. Some reconnaissance activities occur entirely outside enterprise telemetry and may require external threat intelligence or other authorized sources.

## 5. Data Sources

Prioritize the following telemetry sources where available:

- DNS query and resolver logs.
- Firewall, proxy, and secure web gateway logs.
- Network detection and response (NDR) telemetry.
- Intrusion detection and prevention system (IDS/IPS) alerts.
- Web server and reverse proxy access logs.
- Web application firewall (WAF) logs.
- Endpoint Detection and Response (EDR) telemetry.
- Windows process creation and command-line telemetry.
- Sysmon network connection and process creation events.
- VPN and remote access logs.
- Authentication and identity provider logs.
- Email security gateway and phishing telemetry.
- Microsoft 365 or other cloud audit logs.
- Cloud network flow and access logs.
- Vulnerability scanner and asset discovery records.
- Threat intelligence and external exposure monitoring data.

Record telemetry coverage, retention periods, collection scope, and visibility limitations before drawing conclusions.

## 6. Expected Evidence

Potential indicators include:

- Unusual connection attempts against multiple organizational IP addresses.
- Repeated probing of exposed ports and services.
- Unexpected requests to web directories, files, or application endpoints.
- Repeated DNS queries involving unusual or organization-related domains.
- Enumeration of subdomains or other organizational infrastructure.
- Unusual access patterns against public-facing applications.
- Repeated requests associated with automated scanning tools.
- Unexpected collection of host, software, or network configuration information.
- Suspicious access to organizational directories or user information.
- Phishing attempts designed to obtain employee or organizational information.
- Repeated access attempts involving multiple employees or business units.
- Reconnaissance activity followed by exploitation, phishing, or authentication attempts.
- Similar scanning or information-gathering patterns originating from related IP addresses or infrastructure.

No single indicator should independently establish malicious intent. Automated scanning, public search engines, vulnerability assessments, and legitimate security research may produce similar observations.

## 7. Investigation Procedure

### Step 1 - Identify the Activity

- Review alerts and telemetry associated with network scanning, service enumeration, DNS activity, or suspicious information gathering.
- Identify source IP addresses, destination assets, domains, URLs, and relevant time windows.
- Record observed ports, protocols, request paths, user agents, and connection patterns where available.
- Identify the affected organizational systems and exposed services.
- Determine whether activity originated internally, externally, or through an intermediary service.
- Identify whether the activity is associated with previously observed suspicious events.

### Step 2 - Establish the Baseline

- Review approved vulnerability scanning and penetration testing schedules.
- Identify authorized security tools and external assessment providers.
- Establish normal DNS query patterns and expected network traffic.
- Review known public-facing services and approved external integrations.
- Identify legitimate search engines, monitoring services, and automated crawlers.
- Compare observed activity with historical firewall, proxy, DNS, and application logs.
- Determine whether the source, frequency, and scope of activity differ from normal behavior.

### Step 3 - Analyze Information-Gathering Activity

- Examine connection patterns for repeated probing of multiple systems or services.
- Review DNS queries for unusual domain discovery and enumeration behavior.
- Investigate repeated HTTP requests to directories, files, and application endpoints.
- Identify requests associated with known scanning or enumeration tools where telemetry supports attribution.
- Review activity involving exposed applications, remote access services, and administrative interfaces.
- Investigate suspicious collection of host, software, identity, or network information.
- Determine whether the observed behavior is consistent with one or more reconnaissance techniques.

### Step 4 - Investigate Potential Targeting

- Identify whether activity focuses on specific organizational domains, IP ranges, applications, or business units.
- Review whether employee names, email addresses, or organizational roles appear in related phishing or identity-related telemetry.
- Examine suspicious requests for evidence of technology fingerprinting or service discovery.
- Investigate repeated access to systems associated with sensitive business operations.
- Review available threat intelligence for relevant source infrastructure and indicators.
- Determine whether activity appears opportunistic, automated, or targeted based on available evidence.
- Avoid attributing activity to a specific adversary without sufficient supporting evidence.

### Step 5 - Correlate Related Activity

- Correlate reconnaissance indicators with subsequent initial access attempts.
- Review related phishing, credential access, and authentication activity.
- Investigate whether discovered services were subsequently targeted for exploitation.
- Examine related scanning activity across other organizational assets.
- Review endpoint and network telemetry for execution or command-and-control activity associated with the same investigation.
- Identify related domains, IP addresses, accounts, and infrastructure.
- Determine whether reconnaissance activity is part of a broader intrusion sequence or an isolated event.

### Step 6 - Determine the Outcome

Classify the investigation as one of the following:

- **Benign:** Activity is consistent with authorized scanning, legitimate research, approved security assessments, or expected automated service behavior.
- **Suspicious:** Unusual information-gathering activity is identified, but adversarial intent or subsequent malicious activity is not established.
- **Malicious:** Evidence supports unauthorized reconnaissance associated with targeted information gathering, preparation for intrusion, or related malicious activity.
- **Inconclusive:** Available telemetry is insufficient to determine the activity's intent, scope, or relationship to potential targeting.

Document the evidence supporting the classification.

## 8. False Positive Considerations

Legitimate activities that may resemble reconnaissance include:

- Authorized vulnerability scanning and penetration testing.
- External attack surface management services.
- Approved asset discovery and network inventory tools.
- Search engine crawlers and indexing services.
- Legitimate DNS monitoring and domain research.
- Security research and threat intelligence collection.
- Approved web application testing.
- Monitoring services and automated health checks.
- Authorized third-party security assessments.
- Internal network discovery and administration.
- Approved phishing simulations and security awareness exercises.
- Cloud provider and CDN infrastructure checks.

Validate the source, scope, frequency, target assets, user agent, authorization, and business context before escalating.

## 9. Detection and Response References

### Detection References

Review available detection content related to:

- Unusual network scanning and port enumeration.
- Repeated connection attempts against multiple organizational assets.
- Suspicious DNS enumeration and domain discovery.
- Automated web directory and endpoint enumeration.
- Unusual requests to exposed administrative interfaces.
- Unexpected access to public-facing applications.
- Suspicious host and software discovery activity.
- Phishing attempts designed to collect organizational information.
- Reconnaissance followed by authentication or exploitation attempts.
- Repeated information-gathering activity involving related infrastructure.

Only reference detection rules that are present in the repository's detection registry and have a defensible relationship to the observed behavior.

### Response Playbooks

Potentially relevant response guidance:

- `playbooks/response/phishing-response.md`
- `playbooks/response/vulnerability-exploitation-response.md`
- `playbooks/response/malware-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/account-compromise-response.md`

These playbooks provide related response procedures. Their inclusion does not establish that reconnaissance activity is itself a confirmed incident. Response actions should be based on evidence of compromise, exploitation, or other unauthorized activity.

## 10. Related Hunting Queries

Add references to existing KQL, SPL, and Elastic queries that directly support:

- Network scanning and repeated connection attempts.
- Port and service enumeration.
- Unusual DNS query patterns.
- Suspicious domain and subdomain discovery.
- Web directory and endpoint enumeration.
- Unexpected access to exposed applications.
- Host and software discovery activity.
- Suspicious phishing and information collection attempts.
- Reconnaissance followed by authentication attempts.
- Reconnaissance associated with exploitation or initial access.

Query references must point to existing files under `threat-hunting/queries/` and must be checked against their actual detection logic before inclusion.

## 11. Investigation Outcome Criteria

The hypothesis is supported when evidence demonstrates suspicious or unauthorized information-gathering activity directed at organizational systems, personnel, infrastructure, or services. Supporting evidence may include repeated scanning, targeted service enumeration, suspicious information collection, or reconnaissance activity correlated with subsequent intrusion attempts.

The hypothesis is not supported when observed activity is consistent with authorized security assessments, legitimate automated services, approved research, or expected network behavior and corroborating evidence does not indicate adversarial targeting.

If telemetry is insufficient to establish the source, intent, or scope of the activity, retain the result as inconclusive. Absence of internal telemetry must not be treated as proof that external reconnaissance did not occur.

## 12. Documentation Requirements

Record the following in the hunt report:

- Investigation identifier and time range.
- Source IP addresses, domains, URLs, and relevant infrastructure.
- Targeted organizational assets, applications, and services.
- Observed scanning, enumeration, and information-gathering patterns.
- Relevant ports, protocols, request paths, and DNS queries.
- Identified host, software, network, or identity information collection.
- Related phishing or social engineering activity.
- Relevant MITRE ATT&CK techniques.
- Data sources, telemetry coverage, and visibility limitations.
- Historical baseline and authorization checks.
- Related authentication, exploitation, or initial access activity.
- Correlated indicators, accounts, endpoints, and infrastructure.
- False positive assessment.
- Related detection rules and response guidance.
- Investigation conclusion and recommended follow-up actions.

Use `threat-hunting/hunt-reports/hunt-report-template.md` to document investigation results.
