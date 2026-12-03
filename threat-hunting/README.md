# Threat Hunting

This directory contains structured threat-hunting resources for identifying suspicious behavior, investigating security hypotheses, and improving detection coverage across enterprise environments.

Threat hunting is a proactive security activity focused on discovering malicious behavior that may not trigger existing automated alerts. The resources in this module support investigations across endpoint, identity, network, cloud, and application telemetry.

## Purpose

The threat hunting resources in this repository help defenders:

- Develop and document attacker-focused hypotheses.
- Investigate suspicious behavior using platform-specific queries.
- Validate findings against telemetry and contextual evidence.
- Identify gaps in existing detection coverage.
- Correlate hunting findings with detection rules.
- Produce structured investigation reports.
- Improve detection engineering through hypothesis-driven investigations.

These resources support investigations aligned with MITRE ATT&CK. Technique mappings provide investigative context and do not independently establish malicious activity or complete technique coverage.

## Contents

The threat hunting module consists of:

| Component                        | Description                                           |
| -------------------------------- | ----------------------------------------------------- |
| [Hypotheses](hypotheses/)        | Attacker behavior hypotheses and investigation paths. |
| [Queries](queries/)              | Platform-specific threat-hunting queries.             |
| [Hunt Reports](hunt-reports/)    | Templates for documenting investigation findings.     |
| [Methodology](methodology.md)    | Guidance for structured threat-hunting activities.    |
| [README](README.md)              | Module overview, query inventory, and navigation.     |

## Threat Hunting Hypotheses

The hypothesis library covers adversary tactics and investigation areas, including:

- Initial Access
- Execution
- Persistence
- Privilege Escalation
- Defense Impairment
- Stealth
- Credential Access
- Discovery
- Lateral Movement
- Collection
- Command and Control
- Exfiltration
- Impact
- Reconnaissance
- Resource Development

Hypothesis documents provide investigation context, suspicious behavior indicators, and questions that analysts can use to guide their searches.

## Hunting Query Library

The `queries/` directory contains platform-specific queries for investigating suspicious activity across endpoint, identity, process, and network telemetry.

Each query should document, where applicable:

- Query ID and platform.
- Investigation objective.
- Relevant MITRE ATT&CK techniques.
- Required telemetry and data sources.
- Investigation context.
- Known limitations and potential false positives.

Query files are investigation starting points. They may require adaptation to the target environment.

### Microsoft Defender XDR Advanced Hunting

Location: `queries/kql/`

The following KQL queries are prepared for Microsoft Defender XDR Advanced Hunting.

| File                     | Query ID   | Investigation Focus                                                    | MITRE ATT&CK Context               |
| ------------------------ | ---------- | ---------------------------------------------------------------------- | ---------------------------------- |
| `credential-access.kql`  | TH-KQL-001 | Credential dumping and LSASS access                                    | T1003.001                          |
| `lateral-movement.kql`   | TH-KQL-002 | Remote execution, remote logons, and service activity                  | See query-level mappings           |
| `malware-hunting.kql`    | TH-KQL-003 | Suspicious executable, script, and file activity                       | See query-level mappings           |
| `persistence.kql`        | TH-KQL-004 | Scheduled tasks, registry, services, and WMI activity                  | See query-level mappings           |
| `ransomware-hunting.kql` | TH-KQL-005 | High-volume file activity, recovery inhibition, and service disruption | T1486, T1490, T1489                |
| `suspicious-login.kql`   | TH-KQL-006 | Failed logons, password spraying, and remote interactive logons        | T1078, T1110, T1110.003, T1021.001 |

MITRE ATT&CK mappings should be reviewed against the individual query logic. Where a query contains multiple investigations, each investigation should retain its own technique mapping in the query comments.

The queries use Microsoft Defender XDR Advanced Hunting tables, including:

- `DeviceProcessEvents`
- `DeviceEvents`
- `DeviceFileEvents`
- `DeviceRegistryEvents`
- `DeviceLogonEvents`
- `DeviceNetworkEvents`

Before execution, verify:

- Table availability and data source coverage.
- Column names and data types.
- Supported `ActionType` values.
- Required Microsoft Defender services and licensing.
- Time ranges, thresholds, and query performance.
- Whether the expected telemetry is available in the target environment.

Microsoft Defender XDR documentation:

- Advanced Hunting overview: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- Advanced Hunting schema: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)

### Elastic Security

Location: `queries/elastic/`

| File                          | Investigation Focus                                                  |
| ----------------------------- | -------------------------------------------------------------------- |
| `authentication-hunting.json` | Authentication failures, successful logons, and source IP analysis   |
| `network-hunting.json`        | Outbound connections, destination ports, and network activity        |
| `process-hunting.json`        | Suspicious processes, script interpreters, and command-line activity |

These query files use Elasticsearch Query DSL and assume an Elastic Common Schema (ECS)-compatible data model.

Important fields may include:

- `@timestamp`
- `event.category`
- `event.outcome`
- `host.name`
- `host.id`
- `source.ip`
- `destination.ip`
- `destination.port`
- `process.name`
- `process.executable`
- `process.pid`
- `process.command_line`
- `process.parent.name`
- `process.parent.executable`
- `process.parent.command_line`
- `process.parent.pid`
- `process.entity_id`
- `user.name`
- `user.id`

Index mappings, field types, ECS compatibility, and query syntax must be verified against the target Elastic deployment. The availability of individual fields depends on the configured integrations and collected telemetry.

References:

- Elasticsearch Query DSL: [https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html](https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html)
- Elastic Common Schema: [https://www.elastic.co/guide/en/ecs/current/index.html](https://www.elastic.co/guide/en/ecs/current/index.html)

### Splunk

Location: `queries/spl/`

| File                       | Query ID   | Investigation Focus                                                                                                    |
| -------------------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------- |
| `privilege-escalation.spl` | TH-SPL-001 | Privileged group membership changes, special privilege assignments, UAC bypass indicators, and sensitive privilege use |
| `ransomware-behavior.spl`  | TH-SPL-002 | Recovery inhibition, service disruption, and file activity                                                             |
| `suspicious-process.spl`   | TH-SPL-003 | Script execution, LOLBins, and suspicious process relationships                                                        |

These queries use Splunk Search Processing Language (SPL).

The queries may reference Windows Security Event Logs and Sysmon telemetry.

Before execution, verify:

- Index and sourcetype configuration.
- Event ID availability.
- Field extractions and normalization.
- Data model and CIM compatibility, where applicable.
- Search time ranges and performance.
- Platform-specific SPL syntax.

Reference:

- Splunk Search Reference: [https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)

## MITRE ATT&CK Alignment

MITRE ATT&CK provides a common framework for describing adversary behavior and organizing investigation coverage.

The query library supports investigations associated with tactics and techniques such as:

- Credential Access
- Execution
- Persistence
- Privilege Escalation
- Defense Evasion
- Lateral Movement
- Command and Control
- Impact

Technique mappings must be based on the actual behavior investigated by each query.

The following principles apply:

- Map queries to specific techniques rather than assigning broad tactic labels without supporting logic.
- Keep mappings close to the relevant query or investigation section.
- Distinguish direct detection logic from investigative indicators.
- Do not interpret a technique mapping as proof of detection coverage.
- Review mappings when query logic or telemetry requirements change.

MITRE ATT&CK mappings are maintained at the individual query or investigation level. A query may provide supporting evidence for investigating a technique without directly detecting or confirming that technique. Technique coverage must be assessed using the actual query logic, telemetry availability, and validation results.

Reference: [https://attack.mitre.org/](https://attack.mitre.org/)

## Hunting Workflow

Threat hunts should follow a structured investigation lifecycle:

1. Define the investigation objective.
2. Develop an attacker-focused hypothesis.
3. Identify relevant MITRE ATT&CK techniques.
4. Determine required telemetry and data sources.
5. Select an appropriate platform-specific query.
6. Execute the query using an appropriate investigation timeframe.
7. Review suspicious results and supporting evidence.
8. Correlate findings with existing detection rules and security alerts.
9. Document findings, limitations, and false positives.
10. Recommend detection improvements where appropriate.

Additional operational guidance is available in `methodology.md`.

## Query Execution and Validation

Before executing a hunting query:

- Verify that the required platform and data sources are available.
- Confirm table names, field names, event types, and mappings.
- Adjust time ranges and thresholds to match the environment.
- Review query performance and execution cost.
- Validate results against representative benign and suspicious activity.
- Document platform-specific limitations.
- Preserve relevant evidence and investigation context.

Query validation should distinguish between the following activities:

| Validation Activity    | Description                                                                                                 |
| ---------------------- | ----------------------------------------------------------------------------------------------------------- |
| Static review          | Checks query structure, logic, consistency, and documentation.                                              |
| Schema validation      | Confirms tables, fields, data types, and event values against platform documentation or schema references.  |
| Environment validation | Confirms that the required telemetry exists in the target environment.                                      |
| Runtime validation     | Executes the query and evaluates its actual behavior.                                                       |
| Detection validation   | Assesses whether the query identifies representative suspicious activity while controlling false positives. |

A successful query execution does not independently establish malicious activity.

The presence of a query file does not indicate that the query has passed runtime or production validation.

## False Positive Management

Hunting results must be evaluated using environmental context.

Common sources of false positives include:

- Authorized administrative activity.
- Endpoint security and monitoring software.
- Approved penetration testing and security assessments.
- Legitimate remote management operations.
- Software deployment and maintenance activities.
- Normal authentication and network behavior.
- Backup, recovery, and system maintenance operations.

Analysts should document relevant exceptions and refine investigation criteria without suppressing meaningful security signals.

## Detection Engineering Integration

Threat hunting findings should contribute to continuous detection improvement.

Where appropriate:

- Identify existing detection rules related to observed behavior.
- Record detection gaps and telemetry limitations.
- Recommend new or improved detection logic.
- Map validated detections to MITRE ATT&CK.
- Link investigation findings to relevant incident response playbooks.
- Review detection effectiveness after implementation.

Detection rule references must be verified against `detection-rules/registry.yaml` before being added to investigation documentation.

## Investigation Reporting

Use `hunt-reports/hunt-report-template.md` to document completed investigations.

Reports should capture:

- Investigation objective and hypothesis.
- Relevant MITRE ATT&CK techniques.
- Data sources and query references.
- Investigation timeframe.
- Findings and supporting evidence.
- False positives and limitations.
- Detection gaps and recommendations.
- Final investigation outcome.

Investigation reports should distinguish confirmed observations from assumptions and unverified indicators.

## Operational Playbook Integration

Threat hunting activities complement the repository's operational playbooks.

Related operational areas include:

- Security alert triage.
- Cloud investigations.
- Incident response.
- Credential compromise investigations.
- Malware and ransomware response.
- Lateral movement investigations.

Hypotheses and queries support proactive discovery, while operational playbooks provide structured guidance for investigation, containment, and response.

## Validation Status

The repository contains prepared threat-hunting query files for:

- Microsoft Defender XDR Advanced Hunting.
- Elastic Query DSL.
- Splunk SPL.

Query preparation and documentation do not establish successful execution or production readiness.

The following activities remain necessary where not already completed:

- Platform-specific syntax validation.
- Table, field, and event compatibility checks.
- Environment-specific telemetry verification.
- Representative test execution.
- False-positive assessment.
- MITRE ATT&CK mapping verification.
- Detection registry correlation.

Validation status should be updated only when supporting evidence is available.

### Current Preparation Status

The query library contains 12 prepared query files:

- 6 Microsoft Defender XDR KQL files.
- 3 Elastic Query DSL JSON files.
- 3 Splunk SPL files.

The query contents have undergone static review and revision. This does not constitute formal syntax validation, schema validation, environment validation, or runtime testing.

No platform execution results are currently documented as evidence of successful query validation.

## References

- MITRE ATT&CK: [https://attack.mitre.org/](https://attack.mitre.org/)
- Microsoft Defender XDR Advanced Hunting: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- Microsoft Defender XDR Advanced Hunting Schema: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- Elasticsearch Query DSL: [https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html](https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html)
- Elastic Common Schema: [https://www.elastic.co/guide/en/ecs/current/index.html](https://www.elastic.co/guide/en/ecs/current/index.html)
- Splunk Search Reference: [https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
