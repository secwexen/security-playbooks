# Hypothesis-Driven Hunting

## Purpose

This document defines a hypothesis-driven methodology for conducting threat hunts based on explicit, testable security assumptions.

Hypothesis-driven hunting focuses analytical effort on specific adversary behaviors, observable evidence, and measurable investigative outcomes rather than unrestricted searching.

## 1. Hypothesis Fundamentals

A hunting hypothesis describes a suspected adversary behavior or security condition that can be investigated using available telemetry.

A useful hypothesis should:

- Describe a specific and observable behavior.
- Identify the potential threat or security concern.
- Be testable using available data sources.
- Define expected evidence and relevant indicators.
- Support a clear investigative outcome.

Hypotheses should focus on behavior rather than relying exclusively on known indicators such as IP addresses, file hashes, or domain names.

## 2. Hypothesis Sources

Hunting hypotheses may originate from several sources:

- Threat intelligence reports.
- MITRE ATT&CK techniques and adversary behaviors.
- Security alerts and detection gaps.
- Incident response findings.
- Vulnerability assessments and exposure reviews.
- Unusual activity identified during routine monitoring.
- Changes in infrastructure, applications, or identity environments.

Hypothesis selection should consider organizational relevance and available investigative capabilities.

## 3. Hypothesis Formulation

A hypothesis should describe what potentially malicious activity may be occurring and how it could be observed.

A practical formulation should identify:

- **Threat behavior:** The activity being investigated.
- **Target:** The systems, users, applications, or resources involved.
- **Expected evidence:** Events or behaviors that may support the hypothesis.
- **Data sources:** Telemetry required to investigate the activity.
- **Investigation scope:** Relevant environments and time ranges.

Example:

> An attacker may be using compromised accounts to access systems outside normal user activity patterns.

This hypothesis can be investigated through authentication logs, identity provider events, endpoint telemetry, and access records.

## 4. MITRE ATT&CK Mapping

Map hypotheses to relevant MITRE ATT&CK tactics and techniques when applicable.

Mapping helps analysts:

- Describe the adversary behavior consistently.
- Identify relevant investigation opportunities.
- Select appropriate data sources and queries.
- Relate hunting findings to existing detection coverage.
- Identify potential gaps in defensive capabilities.

Mappings should reflect the behavior being investigated rather than assuming that every technique associated with a threat scenario has occurred.

Reference: [MITRE ATT&CK](https://attack.mitre.org/).

## 5. Expected Evidence and Observables

Define the evidence that would support or weaken the hypothesis before executing the investigation.

Potential observables include:

- Unusual authentication patterns.
- Unexpected process execution.
- Suspicious command-line activity.
- Unusual network connections.
- Unexpected file or registry modifications.
- Privilege changes and account modifications.
- Unusual access to sensitive resources.
- Abnormal application or cloud activity.

Expected evidence should be specific enough to guide query development and subsequent analysis.

The absence of expected evidence does not automatically disprove a hypothesis, particularly when telemetry coverage is incomplete.

## 6. Data Source Requirements

Identify the telemetry required to evaluate the hypothesis.

Consider:

- Endpoint and operating system logs.
- Identity and authentication records.
- Network and DNS telemetry.
- Application audit logs.
- Cloud activity records.
- Existing security alerts and detection results.

Evaluate data availability, retention, event completeness, and relevant field coverage.

Document any limitations that could affect the investigation.

## 7. Hypothesis Testing

Test the hypothesis using queries and investigative techniques appropriate to the expected evidence.

Analysts should:

- Select relevant data sources.
- Develop or reuse hunting queries.
- Define appropriate investigation parameters.
- Execute queries against the selected telemetry.
- Review matching events and related activity.
- Correlate evidence across data sources.
- Refine the investigation when additional evidence emerges.

Queries should test the hypothesis directly and avoid unnecessary assumptions about attacker behavior.

## 8. Hypothesis Evaluation

Evaluate the collected evidence against the original hypothesis.

Possible outcomes include:

| Outcome             | Description                                                                         |
| ------------------- | ----------------------------------------------------------------------------------- |
| Supported           | Evidence supports the suspected behavior.                                           |
| Partially Supported | Some expected behavior is observed, but the complete hypothesis is not established. |
| Not Supported       | Available evidence does not support the hypothesis within the investigated scope.   |
| Inconclusive        | Evidence or telemetry is insufficient to reach a reliable conclusion.               |

These outcomes describe the relationship between evidence and the hypothesis. They are distinct from the final security finding classification.

## 9. Findings Classification

Classify the security significance of the investigated activity separately from the hypothesis evaluation.

Use the following standardized classifications:

| Classification | Description                                                            |
| -------------- | ---------------------------------------------------------------------- |
| Benign         | Activity is consistent with authorized or expected behavior.           |
| Suspicious     | Anomalous activity exists, but malicious intent is not established.    |
| Malicious      | Evidence supports unauthorized or malicious activity.                  |
| Inconclusive   | Available evidence is insufficient to determine the activity's intent. |

The classification must be supported by documented evidence.

## 10. Documentation and Reporting

Document each hypothesis-driven investigation so that its methodology and conclusions can be reviewed and reproduced.

Record:

- Original hypothesis.
- Threat context and relevant ATT&CK mappings.
- Investigation scope and time range.
- Expected evidence and observables.
- Data sources examined.
- Queries executed.
- Collected evidence and observations.
- Hypothesis evaluation outcome.
- Findings classification.
- Detection gaps and recommended actions.
- Investigation limitations and follow-up activities.

Use the standardized structure in [Hunt Report Template](../threat-hunting/hunt-reports/hunt-report-template.md).

## 11. Continuous Improvement

Hunting hypotheses should evolve as new evidence, threats, and defensive requirements emerge.

Improvement activities may include:

- Refining hypotheses based on investigation results.
- Developing additional hypotheses for uncovered behaviors.
- Improving query accuracy and coverage.
- Updating relevant ATT&CK mappings.
- Addressing identified detection gaps.
- Incorporating confirmed findings into detection engineering workflows.
- Updating related hunting documentation and playbooks.

Hypothesis quality should be evaluated through clarity, testability, evidence relevance, and the usefulness of resulting defensive improvements.
