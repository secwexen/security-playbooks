# Threat Hunting Methodology

## 1. Overview

This document defines a structured methodology for conducting proactive threat hunting activities across enterprise environments.

The methodology focuses on identifying suspicious behavior, investigating potential threats, validating security hypotheses, and improving detection coverage.

Threat hunting activities should be repeatable, evidence-driven, and aligned with the organization's security monitoring capabilities.

The methodology supports investigations using Microsoft Defender XDR Advanced Hunting, Elastic Security, and Splunk.

## 2. Objectives

The primary objectives are to:

- Identify suspicious activity that may not trigger existing security alerts.
- Investigate attacker behaviors using available telemetry.
- Validate hypotheses based on observable evidence.
- Identify gaps in detection coverage.
- Improve existing detection rules and investigation procedures.
- Document findings and provide actionable recommendations.
- Improve the effectiveness of security monitoring and incident response.

## 3. Threat Hunting Lifecycle

Threat hunting follows a structured lifecycle consisting of hypothesis development, telemetry identification, query execution, evidence analysis, validation, and reporting.

### 3.1 Hypothesis Development

Define a testable hypothesis based on:

- Threat intelligence.
- MITRE ATT&CK techniques.
- Existing security alerts.
- Previous incident findings.
- Vulnerability and exposure assessments.
- Suspicious patterns observed in telemetry.

A hypothesis should describe a specific attacker behavior and the expected evidence.

Example:

> An attacker may be attempting to obtain credentials by accessing LSASS from an unusual process.

Each hypothesis should identify:

- Investigation objective.
- Suspected attacker behavior.
- Relevant MITRE ATT&CK techniques.
- Expected telemetry.
- Potential indicators.
- Investigation scope.

### 3.2 Data Source Identification

Identify the telemetry required to investigate the hypothesis.

Common data sources include:

| Data Source           | Investigation Focus                                     |
| --------------------- | ------------------------------------------------------- |
| Endpoint telemetry    | Process execution, file activity, registry changes      |
| Identity telemetry    | Authentication, privilege changes, account activity     |
| Network telemetry     | Connections, DNS requests, traffic patterns             |
| Cloud telemetry       | API activity, identity operations, resource changes     |
| Application telemetry | Application access, user actions, configuration changes |
| Security events       | Alerts, audit records, endpoint protection events       |

Verify that the required telemetry is available before executing queries.

Document missing data sources and telemetry limitations because incomplete visibility can affect investigation results.

### 3.3 Query Selection and Execution

Select queries from the platform-specific query library:

- `queries/kql/` - Microsoft Defender XDR Advanced Hunting.
- `queries/elastic/` - Elasticsearch Query DSL.
- `queries/spl/` - Splunk Search Processing Language.

Before execution:

- Confirm the query is compatible with the target platform.
- Verify table names, indexes, field mappings, and event types.
- Define an appropriate investigation timeframe.
- Adjust thresholds to the environment.
- Consider query performance and execution cost.
- Confirm that the required telemetry is being collected.

Queries should be treated as investigation starting points rather than definitive indicators of compromise.

Record the query identifier, platform, execution timeframe, and relevant parameters when documenting investigation results.

### 3.4 Evidence Analysis

Review query results and determine whether observed activity is expected, suspicious, or potentially malicious.

Consider:

- User and account context.
- Host and asset criticality.
- Process ancestry and execution context.
- Source and destination network information.
- Event frequency and timing.
- Historical activity and baseline behavior.
- Related security alerts and detection events.
- Relevant administrative and maintenance activities.

Correlate multiple telemetry sources whenever possible.

A single suspicious event should not automatically be classified as malicious without supporting evidence.

### 3.5 Investigation Validation

Validate suspicious findings using additional evidence.

Possible validation methods include:

- Correlating endpoint and identity events.
- Reviewing related network connections.
- Checking process execution history.
- Comparing activity against known administrative behavior.
- Reviewing threat intelligence indicators.
- Investigating related detection alerts.
- Confirming whether activity was authorized.

Record evidence that supports or contradicts the original hypothesis.

Distinguish confirmed observations from assumptions and unverified indicators.

### 3.6 Detection Gap Identification

Determine whether existing security controls detected the investigated behavior.

Evaluate:

- Whether an existing detection rule covers the behavior.
- Whether relevant telemetry is collected.
- Whether detection logic requires improvement.
- Whether alert thresholds are appropriate.
- Whether additional correlation is necessary.
- Whether the behavior represents an uncovered detection opportunity.

Document identified gaps and recommend improvements.

Verify existing detection rule references against:

`detection-rules/registry.yaml`

### 3.7 Reporting and Recommendations

Document the investigation using:

`hunt-reports/hunt-report-template.md`

Reports should include:

- Investigation objective.
- Original hypothesis.
- MITRE ATT&CK references.
- Data sources.
- Query references and identifiers.
- Investigation timeframe.
- Relevant evidence.
- Findings and conclusions.
- False positives and limitations.
- Detection gaps.
- Recommended actions.

Reports should preserve sufficient context to support investigation review and future reproduction.

## 4. Query Validation

Query validation should establish whether a hunting query is structurally correct, compatible with its target platform, and effective against available telemetry.

Validation activities should be distinguished:

| Validation Type        | Description                                                                           |
| ---------------------- | ------------------------------------------------------------------------------------- |
| Static Review          | Reviews query structure, logic, consistency, and documentation.                       |
| Schema Validation      | Checks tables, fields, data types, and event values against platform schemas.         |
| Environment Validation | Confirms required telemetry and data sources are available in the target environment. |
| Runtime Validation     | Executes the query and evaluates its actual behavior.                                 |
| Detection Validation   | Assesses query effectiveness using representative suspicious and benign activity.     |

Platform-specific considerations include:

**Microsoft Defender XDR:**
- Verify Advanced Hunting table and column availability.
- Confirm supported `ActionType` values.
- Review query time ranges and execution limits.

**Elastic Security:**
- Verify Elasticsearch Query DSL compatibility.
- Confirm ECS field mappings and field types.
- Review index patterns and aggregation behavior.

**Splunk:**
- Verify SPL syntax and supported commands.
- Confirm index, sourcetype, and field extraction configuration.
- Review Windows Security and Sysmon event availability.

A successful static review does not establish runtime correctness.

A successful query execution does not independently establish detection effectiveness or production readiness.

Record validation results only when supporting evidence is available.

## 5. MITRE ATT&CK Integration

MITRE ATT&CK provides a common framework for describing adversary tactics and techniques.

Hunting hypotheses and queries should reference relevant ATT&CK techniques where the query logic supports the mapping.

Mappings should be reviewed carefully.

The following principles apply:

- Map queries to specific techniques rather than assigning unsupported technique identifiers.
- Maintain mappings at the individual query or investigation level.
- Distinguish direct detection logic from investigative indicators.
- Do not interpret a technique mapping as proof of malicious activity.
- Do not interpret a query mapping as complete technique coverage.
- Review mappings whenever query logic or telemetry requirements change.

A query may provide supporting evidence for investigating a technique without directly detecting or confirming that technique.

Reference:

[https://attack.mitre.org/](https://attack.mitre.org/)

## 6. Investigation Prioritization

Prioritize hunts according to:

- Threat intelligence relevance.
- Asset criticality.
- Exposure and attack surface.
- Existing detection gaps.
- Incident history.
- Potential business impact.
- Availability and reliability of telemetry.

High-risk investigations should receive priority when evidence or threat context indicates increased organizational exposure.

Investigation scope and priority should be documented to support consistent resource allocation.

## 7. False Positive Management

Threat hunting results require contextual analysis.

Common sources of false positives include:

- Authorized administrative operations.
- Endpoint management tools.
- Security monitoring software.
- Approved penetration testing.
- Software deployment activities.
- Scheduled maintenance.
- Legitimate remote management operations.
- Backup and recovery operations.

Analysts should document known exceptions and refine queries where necessary.

Query refinement must not remove meaningful security signals without appropriate validation.

False positive decisions should include sufficient context to support future review.

## 8. Operational Safety and Evidence Handling

Threat hunting activities should be conducted within authorized environments and approved operational boundaries.

- Use read-only investigation methods where possible.
- Avoid disruptive actions during routine hunting.
- Do not execute untrusted files or scripts.
- Preserve relevant evidence before remediation.
- Coordinate potentially disruptive investigations with system owners.
- Follow organizational incident response and escalation procedures.
- Protect investigation records and sensitive evidence from unauthorized access.

Record relevant timestamps, host identifiers, account information, query references, and supporting evidence where appropriate.

Maintain evidence integrity and follow organizational retention and handling requirements.

If evidence indicates an active security incident, transition to the applicable incident response process.

## 9. Detection Engineering Integration

Threat hunting findings should contribute to continuous detection improvement.

Recommended activities include:

1. Identify relevant existing detection rules.
2. Review detection coverage and limitations.
3. Document missing telemetry or detection logic.
4. Recommend new or improved detection rules.
5. Map validated detections to MITRE ATT&CK.
6. Reference related response playbooks.
7. Record improvements for future validation.

Detection rule references should be verified against:

`detection-rules/registry.yaml`

Validated findings should inform detection engineering priorities.

Recommended detection improvements should include the observed behavior, required telemetry, expected detection logic, and known limitations.

## 10. Hunt Outcomes

Each investigation should conclude with a documented outcome.

Use the following classifications:

| Outcome      | Description                                                                                    |
| ------------ | ---------------------------------------------------------------------------------------------- |
| Benign       | Activity is explained by legitimate or authorized behavior.                                    |
| Suspicious   | Anomalous activity requires additional investigation, but malicious intent is not established. |
| Malicious    | Available evidence supports malicious or unauthorized activity.                                |
| Inconclusive | Available evidence is insufficient to determine the activity's intent.                         |

Detection gaps should be documented separately from investigation outcomes.

A detection gap may be identified regardless of whether malicious activity is confirmed.

Investigation outcomes and detection gaps should be supported by documented evidence and clear reasoning.

## 11. Continuous Improvement

Threat hunting is an iterative process.

Investigation findings should be used to:

- Improve hunting hypotheses.
- Expand query coverage.
- Refine investigation procedures.
- Improve detection rules.
- Identify telemetry deficiencies.
- Update response playbooks.
- Improve analyst knowledge and operational consistency.

Methodology updates should reflect lessons learned from investigations and security incidents.

## 12. Related Resources

| Resource                                                     | Purpose                                    |
| ------------------------------------------------------------ | ------------------------------------------ |
| [README](README.md)                                          | Threat hunting module overview             |
| [Hypotheses](hypotheses/)                                    | Attacker behavior hypotheses               |
| [Queries](queries/)                                          | Platform-specific hunting queries          |
| [Hunt Report Template](hunt-reports/hunt-report-template.md) | Investigation reporting template           |
| [Registry](../detection-rules/registry.yaml)                 | Detection rule inventory                   |
| [Playbooks](../playbooks/)                                   | Incident response and operational guidance |

## 13. References

- MITRE ATT&CK: [https://attack.mitre.org/](https://attack.mitre.org/)
- Microsoft Defender XDR Advanced Hunting: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview)
- Microsoft Defender XDR Advanced Hunting Schema: [https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables)
- Elasticsearch Query DSL: [https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html](https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html)
- Elastic Common Schema: [https://www.elastic.co/guide/en/ecs/current/index.html](https://www.elastic.co/guide/en/ecs/current/index.html)
- Splunk Search Reference: [https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
