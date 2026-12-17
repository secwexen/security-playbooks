# Detection Rule Tuning Process

## 1. Purpose

This document defines the process for tuning detection rules maintained in the Security Playbooks repository.

The objective is to improve detection accuracy, reduce unnecessary alerts, preserve detection coverage, and maintain operational effectiveness.

This process applies to:

- Sigma detection rules.
- YARA rules.
- Suricata rules.
- Detection logic and filtering conditions.
- Rule metadata and severity.
- Detection performance and alert quality.

## 2. Tuning Principles

Detection rule tuning must follow these principles:

- **Detection accuracy:** Improve the accuracy of detection conditions.
- **Coverage preservation:** Avoid reducing the ability to identify relevant malicious activity.
- **Evidence-based changes:** Base tuning decisions on observed events and investigation results.
- **Minimal modifications:** Make targeted changes instead of unnecessarily rewriting detection logic.
- **Validation:** Validate every meaningful modification.
- **Traceability:** Document changes and their expected impact.

Tuning should not focus exclusively on reducing alert volume. A reduction in alerts is not an improvement if relevant malicious activity is no longer detected.

## 3. Tuning Triggers

A detection rule may require tuning when:

- False-positive frequency becomes excessive.
- Legitimate administrative activity repeatedly triggers alerts.
- Detection logic is too broad or insufficiently specific.
- Relevant malicious activity is not consistently detected.
- Alert volume creates operational overhead.
- Changes in telemetry affect detection accuracy.
- Rule performance becomes unacceptable.
- Investigation feedback identifies weaknesses in detection logic.

Tuning should be based on identifiable problems rather than arbitrary modifications.

## 4. Initial Assessment

Before modifying a detection rule, evaluate its current behavior.

The initial assessment should include:

- Rule identifier and name.
- Detection objective.
- Detection format.
- Required telemetry.
- Current severity and status.
- Alert frequency.
- Known false-positive scenarios.
- Previous tuning history.
- Related ATT&CK techniques.
- Operational impact.

Review the available alert and event data to determine whether the issue originates from detection logic, telemetry quality, environmental behavior, or another source.

Do not modify a rule before understanding the cause of the reported problem.

## 5. Alert and Event Analysis

Analyze representative events associated with the detection rule.

The investigation should distinguish between:

- Confirmed malicious activity.
- Suspicious activity requiring further investigation.
- Legitimate administrative or business activity.
- Expected automated behavior.
- Incomplete or insufficient telemetry.

Review relevant event attributes, including:

- User and account context.
- Process information.
- Command-line arguments.
- Parent-child process relationships.
- Source and destination addresses.
- Network protocols.
- File paths and file characteristics.
- Event timestamps.
- Environmental context.

The attributes reviewed should be appropriate for the detection rule and its data source.

## 6. Tuning Strategy

Select a tuning strategy based on the identified issue.

Common approaches include:

### 6.1 Filtering

Exclude known legitimate activity using specific and evidence-based conditions.

Filters should be narrowly scoped and should not suppress unrelated security events.

### 6.2 Condition Refinement

Improve detection conditions by adjusting:

- Field selection.
- Matching values.
- Logical operators.
- String modifiers.
- Thresholds, where supported.
- Correlation conditions.

Changes should improve detection precision without unnecessarily narrowing coverage.

### 6.3 Context Enrichment

Use additional event attributes or environmental context to improve detection decisions.

Examples include:

- User privileges.
- Process ancestry.
- Host classification.
- Approved software context.
- Network direction.
- Authentication context.

### 6.4 Severity Adjustment

Adjust severity when investigation evidence demonstrates that the current classification does not accurately represent the potential security impact.

Severity changes must not be used as a substitute for correcting detection logic.

### 6.5 Performance Optimization

Reduce unnecessary processing and improve rule efficiency while preserving the intended detection behavior.

Performance changes should be evaluated against representative telemetry.

## 7. Implementation

Apply the selected tuning strategy to the detection rule.

Implementation guidelines:

- Make targeted changes.
- Preserve the original detection objective.
- Avoid broad exclusions.
- Maintain readable detection conditions.
- Update relevant metadata.
- Document significant modifications.
- Preserve rule identifiers unless a new rule is required.

When a change materially alters the detection objective, consider creating a separate rule rather than modifying the original rule beyond its intended scope.

## 8. Validation After Tuning

Every meaningful tuning modification must be validated.

Validation should include:

- Syntax checks.
- Metadata checks.
- Detection logic review.
- Positive test cases.
- Negative test cases.
- False-positive assessment.
- Backend or engine compatibility checks.
- ATT&CK mapping review, where applicable.

Compare the updated rule's behavior with its previous behavior.

Confirm that the tuning change addresses the original issue without introducing unacceptable detection gaps.

Refer to:

`docs/detection-engineering/validation-process.md`

## 9. Tuning Results

Record the outcome of each tuning activity.

Recommended result classifications:

| Result       | Description                                                 |
| ------------ | ----------------------------------------------------------- |
| Improved     | Detection accuracy or operational effectiveness improved.   |
| Unchanged    | The tuning change did not produce a meaningful improvement. |
| Regressed    | Detection accuracy, coverage, or performance deteriorated.  |
| Inconclusive | Available evidence is insufficient to assess the impact.    |

A tuning activity should not be considered successful solely because alert volume decreased.

## 10. Documentation and Change Tracking

Document significant tuning activities to preserve traceability.

Recommended information includes:

- Rule identifier.
- Rule name.
- Original issue.
- Observed behavior.
- Root cause.
- Tuning strategy.
- Modified conditions.
- Validation results.
- Expected operational impact.
- Known limitations.
- Change date.
- Reviewer, where applicable.

Update the relevant detection metadata and registry records when required.

Use version control history to track changes and support rollback when necessary.

## 11. Rollback and Risk Management

Tuning changes may unintentionally reduce detection coverage or introduce new issues.

A rollback should be considered when:

- Relevant malicious activity is no longer detected.
- False positives increase significantly.
- Detection logic becomes unreliable.
- Engine compatibility is affected.
- Performance deteriorates.
- The change introduces an unacceptable operational risk.

Where possible, preserve the previous working version and document the reason for rollback.

## 12. Repository Integration

Tuning activities must remain consistent with the repository's detection engineering structure.

Relevant components include:

- `detection-rules/registry.yaml`
- `detection-rules/mappings/mitre-mapping.yaml`
- `detection-rules/sigma/`
- `detection-rules/yara/`
- `detection-rules/suricata/`
- `docs/detection-engineering/validation-process.md`
- `docs/detection-engineering/rule-lifecycle.md`

Changes to detection logic should be reflected in the appropriate metadata and mapping sources.

Coverage reports should be regenerated when tuning changes affect ATT&CK mappings or detection inventory.

## 13. Review and Continuous Improvement

Detection tuning should be treated as an ongoing engineering activity.

Review tuning effectiveness when:

- New false-positive patterns emerge.
- Threat behavior changes.
- Telemetry sources are modified.
- Detection performance changes.
- SOC investigation feedback identifies weaknesses.
- New validation capabilities become available.

Tuning procedures should evolve based on measurable detection quality and operational feedback.
