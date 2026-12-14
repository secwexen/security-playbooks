# Detection Rule Style Guide

## 1. Purpose

This document defines the standards for writing, structuring, documenting, and maintaining detection rules in the Security Playbooks repository.

The objective is to ensure that detection rules are consistent, understandable, maintainable, testable, and operationally useful.

These guidelines apply to:

- Sigma detection rules.
- YARA rules.
- Suricata detection rules.
- Detection metadata and registry entries.
- MITRE ATT&CK mappings.
- Detection documentation and references.

## 2. General Principles

All detection rules should follow these principles:

- **Accuracy:** Rules should identify relevant malicious or suspicious activity.
- **Clarity:** Rule names, descriptions, and conditions should be understandable.
- **Consistency:** Rules should follow the conventions of their respective formats.
- **Maintainability:** Rules should be easy to review, update, and troubleshoot.
- **Testability:** Rules should include sufficient information to support validation.
- **Traceability:** Rules should have identifiable metadata and references.
- **Operational relevance:** Rules should provide useful context for security investigations.

Detection rules must not claim to identify activity beyond what their underlying logic can reliably establish.

## 3. Naming Conventions

Detection rule names should be descriptive and consistent.

Use names that communicate the detected behavior, technique, or activity.

Recommended naming principles:

- Use clear and specific names.
- Prefer established security terminology.
- Avoid vague names such as `Suspicious Activity` or `Generic Detection`.
- Avoid unnecessary abbreviations.
- Use consistent naming conventions within each detection format.

Examples:

- `Suspicious PowerShell Execution`
- `Credential Dumping via LSASS`
- `DNS-Based Command and Control`
- `Malicious File Signature Detection`

Names should describe the detection objective rather than imply a confirmed incident.

## 4. Rule Metadata

Every detection rule should contain the metadata supported by its rule format and repository conventions.

Recommended metadata includes:

| Field        | Purpose                                  |
| ------------ | ---------------------------------------- |
| Rule ID      | Unique rule identifier                   |
| Title        | Descriptive rule name                    |
| Description  | Explanation of the detected behavior     |
| Author       | Rule author or maintaining team          |
| Date         | Creation or update date, where supported |
| Status       | Current rule lifecycle status            |
| Severity     | Expected security impact                 |
| References   | Supporting documentation and research    |
| Tags         | Relevant classifications and keywords    |
| MITRE ATT&CK | Applicable tactics and techniques        |

Metadata requirements depend on the detection format and repository schema.

Do not add unsupported fields to a rule format merely for consistency.

## 5. Rule Logic and Structure

Detection logic must be explicit and understandable.

### 5.1 General Requirements

- Use clear and specific matching conditions.
- Avoid unnecessarily broad matching expressions.
- Prefer observable behaviors over assumptions about attacker intent.
- Avoid redundant conditions.
- Account for expected variations in legitimate activity.
- Ensure that the detection logic matches the stated objective.

### 5.2 Sigma Rules

Sigma rules should follow the Sigma specification.

Recommended practices:

- Use valid YAML syntax.
- Define an appropriate log source.
- Use descriptive detection selections.
- Keep detection conditions readable.
- Include relevant fields and values.
- Use supported modifiers correctly.
- Document important assumptions and limitations.

### 5.3 YARA Rules

YARA rules should follow the YARA rule language conventions.

Recommended practices:

- Use descriptive rule identifiers.
- Include relevant metadata.
- Define meaningful strings and conditions.
- Avoid unnecessarily broad string matches.
- Consider encoding and case variations where relevant.
- Avoid conditions that produce excessive false positives.
- Keep rule logic readable and maintainable.

### 5.4 Suricata Rules

Suricata rules should follow the supported rule syntax.

Recommended practices:

- Use appropriate protocol and traffic selectors.
- Define relevant source and destination conditions.
- Use suitable content and matching options.
- Include appropriate flow constraints.
- Assign unique signature identifiers.
- Use consistent revision management.
- Avoid unnecessarily broad network matching.

## 6. MITRE ATT&CK Mapping

Detection rules should be mapped to MITRE ATT&CK when their logic provides sufficient evidence for a meaningful mapping.

Mapping requirements:

- Use valid ATT&CK technique or sub-technique identifiers.
- Prefer the most specific applicable technique.
- Ensure that the rule logic supports the selected mapping.
- Do not map rules solely because their names contain a technique-related keyword.
- Avoid speculative or overly broad mappings.

A rule may have multiple technique mappings when its detection logic genuinely covers multiple behaviors.

ATT&CK mappings should be maintained consistently with the repository's authoritative mapping source:

`detection-rules/mappings/mitre-mapping.yaml`

The rule registry should remain consistent with:

`detection-rules/registry.yaml`

## 7. Severity and Confidence

Severity and confidence represent different concepts and should not be treated as interchangeable.

**Severity** describes the potential security impact of the detected activity.

**Confidence** describes how strongly the available evidence supports the detection.

Recommended severity considerations:

| Severity      | General interpretation                                                                  |
| ------------- | --------------------------------------------------------------------------------------- |
| Critical      | Activity may indicate a severe compromise or immediate organizational risk.             |
| High          | Activity represents a significant security concern requiring prompt investigation.      |
| Medium        | Activity requires investigation but does not independently establish a critical threat. |
| Low           | Activity has limited apparent impact or requires additional context.                    |
| Informational | Activity provides security-relevant context without independently indicating a threat.  |

Severity should reflect the detection's operational purpose and expected impact.

A high-severity alert does not automatically establish malicious activity.

## 8. False Positive Considerations

Detection rules should account for legitimate activity that may match their conditions.

Review potential false-positive sources, including:

- Authorized administrative operations.
- Software deployment and maintenance.
- Security testing and red-team exercises.
- Legitimate scripting and automation.
- Approved network communication.
- Standard operating system behavior.

False-positive handling should preserve detection coverage.

Avoid excluding broad categories of activity without understanding the security impact of those exclusions.

Where possible, document:

- Expected legitimate matches.
- Known limitations.
- Required investigation context.
- Recommended tuning considerations.

## 9. Testing and Validation

Every detection rule should be reviewed and validated before being considered operationally ready.

Validation should include:

- Syntax validation.
- Format or schema validation.
- Metadata validation.
- Detection logic review.
- Positive test cases.
- Negative test cases.
- False-positive assessment.
- ATT&CK mapping review, where applicable.

Testing should establish whether the rule behaves as intended.

A successful syntax check alone does not demonstrate detection effectiveness.

Runtime validation should only be reported when the rule has actually been tested in a compatible environment.

## 10. Documentation Requirements

Detection rules should contain enough information for another analyst or engineer to understand and maintain them.

Documentation should explain:

- What behavior the rule detects.
- Why the behavior is security-relevant.
- Which telemetry or data sources are required.
- What conditions trigger the detection.
- What legitimate activity may produce matches.
- What limitations are known.
- Which ATT&CK techniques are applicable.
- Where additional investigation guidance can be found.

References should point to relevant documentation, research, specifications, or investigation procedures.

## 11. Repository Consistency

Detection rules must remain consistent with repository conventions.

Relevant repository components include:

- `detection-rules/registry.yaml`
- `detection-rules/mappings/mitre-mapping.yaml`
- `detection-rules/sigma/`
- `detection-rules/yara/`
- `detection-rules/suricata/`
- `tools/reports/coverage_report.py`

Changes to detection rules should be reflected in the appropriate metadata and mapping sources.

Avoid maintaining conflicting copies of authoritative detection metadata.

## 12. Review and Maintenance

Detection rules should be reviewed when:

- Detection logic changes.
- Relevant threats or techniques evolve.
- False-positive rates become operationally unacceptable.
- Required telemetry changes.
- A rule becomes outdated or unsupported.
- Validation identifies defects.
- ATT&CK mappings change.

Reviews should assess both technical correctness and operational usefulness.

Rules that are no longer relevant should be updated, deprecated, or removed according to repository conventions.
