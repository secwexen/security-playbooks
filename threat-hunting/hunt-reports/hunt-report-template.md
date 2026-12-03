# Threat Hunting Report

## 1. Investigation Information

| Field               | Value                          |
| ------------------- | ------------------------------ |
| Report ID           | TH-YYYY-NNN                    |
| Investigation Title |                                |
| Analyst             |                                |
| Investigation Date  | YYYY-MM-DD                     |
| Start Time          |                                |
| End Time            |                                |
| Environment         |                                |
| Status              | Open / In Progress / Completed |

## 2. Executive Summary

### Overview

Briefly describe the investigation objective, scope, and overall outcome.

### Key Findings

- Finding 1:
- Finding 2:
- Finding 3:

### Investigation Outcome

Select one or more applicable outcomes:

- [ ] Confirmed Malicious
- [ ] Suspicious
- [ ] Benign
- [ ] Inconclusive
- [ ] Detection Gap Identified

## 3. Investigation Objective

Describe why the investigation was initiated.

Possible sources:

- Threat intelligence.
- Security alerts.
- Previous incidents.
- Detection coverage gaps.
- Vulnerability assessments.
- Proactive threat hunting activities.

## 4. Threat Hunting Hypothesis

### Hypothesis

Describe the suspected attacker behavior in a testable statement.

### Expected Evidence

- Expected process activity:
- Expected authentication activity:
- Expected network activity:
- Expected file or registry activity:
- Other relevant indicators:

### Hypothesis Validation

- [ ] Supported by evidence
- [ ] Partially supported
- [ ] Not supported
- [ ] Insufficient evidence

Document the reasoning and supporting evidence for the selected result.

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
| ------ | ------------ | -------------- | --------- |
|        |              |                |           |

Reference: [https://attack.mitre.org/](https://attack.mitre.org/)

Only include techniques supported by the investigation hypothesis and observed behavior.

A technique reference does not independently establish malicious activity or complete detection coverage.

## 6. Investigation Scope

| Field                   | Description |
| ----------------------- | ----------- |
| Environment             |             |
| Affected Hosts          |             |
| User Accounts           |             |
| IP Addresses            |             |
| Applications            |             |
| Cloud Resources         |             |
| Investigation Timeframe |             |

### Scope Limitations

Document unavailable telemetry, excluded assets, incomplete log sources, and other investigation limitations.

## 7. Data Sources

| Data Source        | Platform | Available | Relevant Fields |
| ------------------ | -------- | --------- | --------------- |
| Endpoint Telemetry |          | Yes / No  |                 |
| Identity Logs      |          | Yes / No  |                 |
| Network Telemetry  |          | Yes / No  |                 |
| Cloud Audit Logs   |          | Yes / No  |                 |
| Application Logs   |          | Yes / No  |                 |
| Security Alerts    |          | Yes / No  |                 |

Document relevant data collection limitations and missing telemetry.

## 8. Hunting Queries

### Query References

| Query ID | Platform | File | Purpose |
| -------- | -------- | ---- | ------- |
|          | KQL      |      |         |
|          | Elastic  |      |         |
|          | SPL      |      |         |

### Query Execution Details

| Field                     | Value    |
| ------------------------- | -------- |
| Query ID                  |          |
| Query Version / Revision  |          |
| Platform                  |          |
| Execution Time            |          |
| Investigation Time Range  |          |
| Parameters and Thresholds |          |
| Query Modified            | Yes / No |
| Modification Details      |          |

### Executed Queries

Document the actual queries used during the investigation.

```text
Paste executed query here.
```

### Execution Results

| Field           | Value               |
| --------------- | ------------------- |
| Events Returned |                     |
| Relevant Events |                     |
| Query Status    | Successful / Failed |
| Execution Notes |                     |

### Query Validation Status

| Validation Type        | Status                          | Notes |
| ---------------------- | ------------------------------- | ----- |
| Static Review          | Not Performed / Passed / Failed |       |
| Schema Validation      | Not Performed / Passed / Failed |       |
| Environment Validation | Not Performed / Passed / Failed |       |
| Runtime Validation     | Not Performed / Passed / Failed |       |
| Detection Validation   | Not Performed / Passed / Failed |       |

Do not mark a validation activity as passed without supporting evidence.

## 9. Findings and Evidence

### Finding 1

**Finding ID:**

**Description:**

Describe the observed activity.

**Evidence:**

- Timestamp:
- Host:
- User:
- Process:
- Source IP:
- Destination IP:
- Event ID:
- Related Alert:
- Related Query ID:

**Assessment:**

Explain why the activity is considered suspicious, benign, or malicious.

**Confidence:**

Low / Medium / High

**Evidence References:**

List the relevant log records, event identifiers, file references, or other supporting evidence.

### Additional Findings

Repeat the finding structure for additional observations.

## 10. Event Correlation

Document relationships between relevant events.

| Timestamp | Data Source | Event | Related Entity | Related Finding | Assessment |
| --------- | ----------- | ----- | -------------- | --------------- | ---------- |
|           |             |       |                |                 |            |

Describe relevant relationships between endpoint, identity, network, and application telemetry.

Distinguish confirmed event relationships from inferred relationships.

## 11. False Positive Assessment

| Potential False Positive           | Validation Method | Result |
| ---------------------------------- | ----------------- | ------ |
| Authorized administrative activity |                   |        |
| Security monitoring software       |                   |        |
| Scheduled maintenance              |                   |        |
| Approved testing activity          |                   |        |

Document any additional legitimate explanations identified during the investigation.

Explain unresolved false positive concerns and their potential impact on the findings.

## 12. Detection Coverage Assessment

### Existing Detection Rules

| Rule ID | Rule Name | Coverage | Assessment |
| ------- | --------- | -------- | ---------- |
|         |           |          |            |

Verify rule references against `detection-rules/registry.yaml`.

### Detection Gaps

- Missing telemetry:
- Missing detection logic:
- Insufficient correlation:
- Threshold limitations:
- Other observations:

### Recommendations

- [ ] Create a new detection rule.
- [ ] Improve an existing detection rule.
- [ ] Expand telemetry collection.
- [ ] Improve alert correlation.
- [ ] Update investigation procedures.
- [ ] No detection changes required.

## 13. Incident Response Recommendations

Determine whether additional response activities are required.

- [ ] No response required.
- [ ] Escalate to SOC Tier 2.
- [ ] Escalate to Incident Response.
- [ ] Initiate containment assessment.
- [ ] Review affected accounts and systems.
- [ ] Preserve additional forensic evidence.

Reference applicable procedures in `playbooks/`.

Document escalation decisions and the reasons behind them.

## 14. Evidence Integrity and Handling

Document how relevant investigation evidence was collected and preserved.

| Evidence ID | Description | Source | Collection Time | Storage Reference | Integrity Verification |
| ----------- | ----------- | ------ | --------------- | ----------------- | ---------------------- |
|             |             |        |                 |                   |                        |

Where applicable:

- Record cryptographic hashes for collected files.
- Preserve relevant event identifiers and timestamps.
- Document evidence collection methods.
- Restrict access to sensitive investigation records.
- Follow organizational evidence retention requirements.

Do not claim integrity verification unless it has actually been performed.

## 15. Conclusion

Summarize:

- Whether the hypothesis was validated.
- Whether malicious activity was identified.
- The most important supporting evidence.
- Identified detection gaps.
- Investigation limitations.
- Recommended follow-up activities.

## 16. Follow-up Actions

| Action | Priority            | Owner | Status                         | Due Date |
| ------ | ------------------- | ----- | ------------------------------ | -------- |
|        | High / Medium / Low |       | Open / In Progress / Completed |          |

## 17. References

List relevant:

- Security alerts.
- Detection rules.
- Hunting queries.
- Threat intelligence reports.
- MITRE ATT&CK techniques.
- Incident response playbooks.
- External investigation references.

## 18. Approval and Review

| Role                   | Name | Date | Status |
| ---------------------- | ---- | ---- | ------ |
| Hunting Analyst        |      |      |        |
| SOC Reviewer           |      |      |        |
| Incident Response Lead |      |      |        |
