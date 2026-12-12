# Threat Hunting Methodology

## Purpose

This document defines the methodology used to conduct structured threat hunting activities across endpoint, network, identity, application, and cloud environments.

The methodology establishes consistent analytical principles for discovering anomalous behavior, validating findings, identifying detection gaps, and improving defensive coverage.

## 1. Hunting Principles

Threat hunting activities should follow these principles:

- **Hypothesis-driven:** Investigations should be guided by defined hypotheses or specific threat scenarios.
- **Evidence-based:** Findings must be supported by observable telemetry and verifiable evidence.
- **Risk-focused:** Hunting priorities should consider threat relevance, business impact, and environmental exposure.
- **Repeatable:** Investigation methods should be documented so that hunts can be reproduced.
- **Detection-oriented:** Hunting results should contribute to improved detection capabilities.
- **Context-aware:** Normal administrative, business, and system activities must be considered when evaluating suspicious behavior.

## 2. Threat Hunting Lifecycle

Threat hunting follows a structured lifecycle:

1. Define the hunting objective.
2. Develop a threat hypothesis.
3. Identify relevant data sources.
4. Select or develop hunting queries.
5. Execute the investigation.
6. Analyze and validate collected evidence.
7. Document findings and identify detection gaps.
8. Recommend improvements and follow-up actions.

The lifecycle may be iterative. New evidence can require additional queries, revised hypotheses, or expanded investigation scope.

Detailed operational activities are documented in `hunting-process.md`.

## 3. Hypothesis Development

Hunting hypotheses describe potentially malicious or anomalous behavior that can be investigated using available telemetry.

A hypothesis should:

- Describe a specific threat behavior or activity.
- Reference relevant MITRE ATT&CK tactics and techniques where applicable.
- Identify expected evidence and observable indicators.
- Define the required data sources.
- Establish investigation boundaries.

Hypotheses should be testable and sufficiently specific to support meaningful investigation.

The hypothesis-driven approach is documented in `hypothesis-driven-hunting.md`.

## 4. Data Sources and Requirements

Threat hunting depends on the availability, quality, and relevance of telemetry.

Relevant data sources may include:

| Data Source              | Investigation Context                                                     |
| ------------------------ | ------------------------------------------------------------------------- |
| Endpoint telemetry       | Process execution, file activity, persistence, and system changes         |
| Network telemetry        | Connections, DNS activity, traffic patterns, and data transfers           |
| Identity logs            | Authentication, account activity, privilege changes, and session behavior |
| Application logs         | Application access, user actions, and suspicious application activity     |
| Cloud audit logs         | Cloud resource access, configuration changes, and administrative activity |
| Security platform alerts | Existing detection results and correlated security events                 |

Before starting an investigation, analysts should evaluate:

- Data source availability and coverage.
- Log retention and investigation time range.
- Timestamp consistency and time synchronization.
- Relevant fields and event normalization.
- Known telemetry limitations.
- Access permissions and data handling requirements.

Missing or incomplete telemetry should be documented as an investigation limitation.

## 5. Investigation and Analysis

Investigations should evaluate observed activity in the context of the defined hypothesis.

Analysts should:

- Establish the investigation time range.
- Identify relevant users, hosts, processes, applications, and network entities.
- Review activity surrounding the observed event.
- Correlate related events across available data sources.
- Compare observed behavior with known legitimate activity.
- Identify anomalies and potential indicators of compromise.
- Expand the investigation when additional evidence justifies it.

Investigation conclusions should distinguish observed facts from assumptions and analytical interpretations.

## 6. Evidence Collection and Validation

Evidence must be collected and evaluated consistently.

Analysts should:

- Record relevant event identifiers, timestamps, and source systems.
- Preserve original evidence where possible.
- Document queries and investigation parameters.
- Correlate evidence across independent data sources when available.
- Validate indicators using reliable contextual information.
- Record evidence gaps and potential limitations.

Evidence should be handled according to organizational security policies, access controls, and applicable data retention requirements.

A single anomalous event should not automatically be treated as confirmation of malicious activity.

## 7. Findings Classification

Threat hunting findings should use consistent outcome classifications.

| Classification | Description                                                                |
| -------------- | -------------------------------------------------------------------------- |
| Benign         | Activity is consistent with authorized or expected behavior.               |
| Suspicious     | Anomalous activity is identified, but malicious intent is not established. |
| Malicious      | Available evidence supports unauthorized or malicious activity.            |
| Inconclusive   | Available evidence is insufficient to determine the activity's intent.     |

The classification must be supported by documented evidence.

Findings should also indicate whether the activity represents an attempted action, successful execution, or confirmed impact when that distinction can be established.

## 8. Detection Gap Analysis

Threat hunting can reveal weaknesses in existing detection coverage.

Analysts should evaluate:

- Whether existing detection rules identify the investigated behavior.
- Whether relevant telemetry is collected and retained.
- Whether detection logic generates excessive false positives.
- Whether important attack behaviors remain undetected.
- Whether existing rules require tuning or additional context.

Identified gaps should be documented with relevant evidence and associated MITRE ATT&CK techniques where applicable.

Recommendations may include:

- Developing new detection rules.
- Improving existing detection logic.
- Expanding telemetry collection.
- Adjusting alert thresholds.
- Adding investigation or response guidance.

## 9. Reporting and Documentation

Every completed hunt should produce sufficient documentation to support review and future investigation.

Hunt reports should include:

- Investigation objective.
- Hypothesis and relevant threat context.
- Investigation scope and time range.
- Data sources examined.
- Queries executed.
- Relevant evidence and observations.
- Findings classification.
- MITRE ATT&CK mappings where applicable.
- Detection gaps and recommendations.
- Investigation limitations and follow-up actions.

The report should clearly distinguish confirmed findings from suspected activity and unresolved questions.

The reporting structure is maintained in `threat-hunting/hunt-reports/hunt-report-template.md`.

## 10. Continuous Improvement

Threat hunting results should contribute to continuous improvement of defensive capabilities.

Organizations should periodically:

- Review completed hunting investigations.
- Reassess threat hypotheses based on emerging threats.
- Improve hunting queries and investigation procedures.
- Address identified detection gaps.
- Incorporate relevant findings into detection engineering workflows.
- Update documentation when investigation practices change.

Hunting activities should be evaluated based on investigation quality, evidence reliability, detection improvements, and actionable outcomes rather than query volume alone.
