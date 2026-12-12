# Hunting Process

## Purpose

This document defines the operational process for conducting structured threat hunting activities across enterprise environments.

The hunting process provides a repeatable workflow for identifying anomalous, suspicious, or previously undetected activity through hypothesis development, data analysis, behavioral investigation, validation, and operationalization.

## 1. Hunting Preparation

Before starting a hunt, define its scope, objectives, and operational requirements.

Activities include:

- Identify the threat scenario or behavior to investigate.
- Review relevant threat intelligence and MITRE ATT&CK techniques.
- Identify the systems, users, networks, and environments in scope.
- Determine available telemetry and required data sources.
- Establish investigation boundaries and time ranges.

**Expected Output:** A defined hunting scope and investigation objective.

## 2. Hypothesis Development

Develop a testable hypothesis based on threat intelligence, detection gaps, observed anomalies, or known attacker behaviors.

Activities include:

- Identify the behavior or technique being investigated.
- Define the expected evidence and observable indicators.
- Identify relevant MITRE ATT&CK tactics and techniques.
- Document assumptions and investigation limitations.
- Define what evidence would support or contradict the hypothesis.

**Expected Output:** A documented hunting hypothesis with measurable investigation criteria.

## 3. Data Collection and Query Execution

Identify and collect the telemetry required to investigate the hypothesis.

Activities include:

- Identify relevant endpoint, network, identity, cloud, and application logs.
- Select appropriate hunting queries for the available platform.
- Execute KQL, SPL, or Elastic queries as applicable.
- Apply relevant time ranges and investigation filters.
- Record query execution details and data availability.

**Expected Output:** Collected telemetry and documented query execution results.

## 4. Investigation and Analysis

Analyze collected telemetry to identify suspicious behavior and relationships between events.

Activities include:

- Examine unusual processes, authentication events, network connections, and system activity.
- Correlate related events across available data sources.
- Investigate suspicious accounts, hosts, IP addresses, and processes.
- Compare observed behavior against the established hypothesis.
- Identify potential false positives and legitimate administrative activity.

**Expected Output:** Investigated events, supporting evidence, and identified anomalies.

## 5. Hypothesis Validation

Evaluate whether the collected evidence supports or contradicts the hunting hypothesis.

Possible outcomes:

- **Supported:** Evidence supports the investigated behavior.
- **Partially Supported:** Some expected evidence exists, but the hypothesis is not fully established.
- **Not Supported:** Available evidence does not support the hypothesis.
- **Inconclusive:** Available telemetry is insufficient to reach a reliable conclusion.

Document the evidence, limitations, and reasoning behind the outcome.

**Expected Output:** A documented hypothesis validation result.

## 6. Findings and Response

Determine whether the investigation requires operational follow-up.

Activities include:

- Assess the security significance of identified findings.
- Identify whether malicious activity is supported by the evidence.
- Link relevant detection rules and incident response playbooks.
- Escalate confirmed security incidents through established SOC procedures.
- Recommend containment, remediation, or additional investigation when necessary.

**Expected Output:** Documented findings and appropriate response or escalation recommendations.

## 7. Detection Improvement and Operationalization

Convert relevant hunting findings into improvements to security monitoring and detection capabilities.

Activities include:

- Identify detection coverage gaps.
- Evaluate whether new detection rules are required.
- Improve existing Sigma, YARA, or Suricata rules where applicable.
- Document reusable hunting queries.
- Tune detections based on validated findings and false-positive analysis.
- Link relevant findings to MITRE ATT&CK techniques.

**Expected Output:** Reusable hunting queries, detection improvement recommendations, and documented coverage gaps.

## 8. Reporting and Documentation

Record the investigation process and its results to support repeatability and knowledge sharing.

The hunting report should include:

- Investigation objective and scope.
- Hunting hypothesis.
- MITRE ATT&CK mappings.
- Data sources and executed queries.
- Investigation findings and supporting evidence.
- Hypothesis validation outcome.
- False-positive assessment.
- Detection gaps and recommendations.
- Incident response or escalation references.

Use the standard hunt report template:

`threat-hunting/hunt-reports/hunt-report-template.md`

**Expected Output:** A documented hunting report with sufficient evidence and investigation context.

## 9. Continuous Improvement

Use completed hunting activities to improve future investigations and security operations.

Activities include:

- Review hunting effectiveness and investigation limitations.
- Identify missing telemetry and logging requirements.
- Update hypotheses and queries based on new findings.
- Incorporate relevant threat intelligence.
- Improve detection coverage and investigation procedures.
- Track outstanding recommendations.

**Expected Output:** Updated hunting knowledge, improved investigation procedures, and actionable improvement items.
