# Detection Rule Sigma Development

## 1. Purpose

This document defines the development standards and procedures for creating, reviewing, and maintaining Sigma detection rules in the Security Playbooks repository.

The objective is to ensure that Sigma rules are syntactically valid, logically accurate, maintainable, and suitable for security monitoring.

This guidance covers:

- Sigma rule structure.
- Log source selection.
- Detection logic development.
- Field and value selection.
- Condition expressions.
- Rule metadata.
- MITRE ATT&CK mapping.
- Testing and validation.
- Rule maintenance.

## 2. Sigma Overview

Sigma is a generic and vendor-agnostic rule format for describing security-relevant events in log data.

Sigma rules define detection logic independently of a specific SIEM query language. Compatible backends can translate Sigma rules into platform-specific queries.

Sigma rules in this repository should follow the official Sigma specification.

Official resources:

- [https://github.com/SigmaHQ/sigma-specification](https://github.com/SigmaHQ/sigma-specification)
- [https://github.com/SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)

## 3. Rule Structure

A Sigma rule is written in YAML and generally contains the following components:

| Field            | Purpose                              |
| ---------------- | ------------------------------------ |
| `title`          | Descriptive rule name                |
| `id`             | Unique rule identifier               |
| `name`           | Optional rule name or alias          |
| `description`    | Explanation of the detected behavior |
| `status`         | Rule maturity status                 |
| `author`         | Rule author                          |
| `date`           | Initial creation date                |
| `modified`       | Last modification date               |
| `logsource`      | Required event source                |
| `detection`      | Detection selections and conditions  |
| `falsepositives` | Known legitimate matching scenarios  |
| `level`          | Detection severity                   |
| `tags`           | Classification and ATT&CK references |
| `references`     | Supporting documentation             |

The exact fields and permitted values must follow the Sigma specification and repository conventions.

## 4. Log Source Selection

The `logsource` section identifies the event data required by a detection rule.

It typically defines:

- `category`
- `product`
- `service`

Example:

```yaml
logsource:
    category: process_creation
    product: windows
```

Log source selection guidelines:

- Select the most specific applicable log source.
- Use recognized Sigma product and category values.
- Ensure the required telemetry is available in the intended environment.
- Avoid declaring telemetry requirements that the detection logic does not use.
- Document important collection dependencies.

A rule should not assume that a particular event source is enabled by default.

## 5. Detection Logic

The `detection` section contains the selections and conditions used to identify relevant activity.

### 5.1 Selections

Selections define the event fields and values that should match.

Example:

```yaml
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: '-EncodedCommand'
```

Selection guidelines:

- Use relevant event fields.
- Prefer specific indicators over broad matching conditions.
- Use supported Sigma modifiers.
- Avoid unnecessary conditions.
- Consider legitimate variations in command lines and process paths.

### 5.2 Conditions

The `condition` field combines selections into a logical detection expression.

Example:

```yaml
detection:
    selection:
        Image|endswith: '\powershell.exe'
    filter:
        User: 'SYSTEM'
    condition: selection and not filter
```

Conditions should be readable and accurately represent the intended detection behavior.

Use logical operators carefully:

- `and`
- `or`
- `not`
- Parentheses for grouping
- Supported condition expressions defined by the Sigma specification

Complex expressions should be divided into clearly named selections where practical.

## 6. Field and Value Selection

Detection fields must correspond to the relevant event schema.

Recommended practices:

- Use standard field names where available.
- Confirm field availability for the selected log source.
- Prefer normalized fields when supported.
- Use appropriate Sigma modifiers.
- Account for differences between logging products and event providers.
- Avoid assuming that similarly named fields have identical semantics across platforms.

Examples of commonly used process-related fields include:

- `Image`
- `CommandLine`
- `ParentImage`
- `ParentCommandLine`
- `User`
- `ProcessId`

The actual field selection must be appropriate for the targeted telemetry.

## 7. Sigma Modifiers

Sigma modifiers control how field values are evaluated.

Common examples include:

| Modifier       | Purpose                                      |
| -------------- | -------------------------------------------- |
| `contains`     | Matches a substring                          |
| `startswith`   | Matches a value prefix                       |
| `endswith`     | Matches a value suffix                       |
| `re`           | Applies regular-expression matching          |
| `all`          | Requires all listed values to match          |
| `base64`       | Applies Base64-related transformation        |
| `base64offset` | Handles Base64 offset variations             |
| `windash`      | Handles Windows command-line dash variations |

Modifier support depends on the Sigma specification and backend implementation.

Use modifiers only when they improve detection accuracy or account for known variations.

## 8. Rule Metadata and Classification

Sigma metadata should provide enough information to identify, understand, and maintain a rule.

### 8.1 Status

Use an appropriate Sigma rule status:

- `experimental`
- `test`
- `stable`
- `deprecated`
- `unsupported`

Status should reflect the actual maturity and operational suitability of the rule.

### 8.2 Severity

Sigma supports the following standard levels:

- `informational`
- `low`
- `medium`
- `high`
- `critical`

Severity should reflect the potential impact of the detected behavior.

### 8.3 Tags

Use tags to classify rules and associate them with relevant ATT&CK tactics and techniques.

Example:

```yaml
tags:
    - attack.execution
    - attack.t1059.001
```

ATT&CK tags must be supported by the actual detection logic.

Do not assign techniques based only on the rule title or description.

## 9. False Positive Handling

Sigma rules should document known legitimate scenarios that may match the detection logic.

The `falsepositives` field should describe realistic sources of benign matches.

Example:

```yaml
falsepositives:
    - Authorized administrative scripts.
    - Approved software deployment activity.
```

False-positive considerations:

- Identify legitimate applications that may produce matching events.
- Consider administrative and automation workflows.
- Avoid broad exclusions without sufficient evidence.
- Prefer targeted filtering conditions.
- Preserve detection coverage when tuning rules.

False-positive documentation should describe known limitations rather than guarantee that all legitimate matches have been identified.

## 10. Testing and Validation

Sigma rules should undergo validation before being considered ready for operational use.

Validation should include:

1. YAML syntax validation.
2. Sigma specification validation.
3. Required metadata checks.
4. Detection logic review.
5. Log source and field compatibility review.
6. Positive test cases.
7. Negative test cases.
8. Backend conversion checks, where applicable.

A successful YAML parse does not establish that a rule is valid Sigma or that its detection logic works correctly.

Backend conversion should be tested against the intended target platform when that platform is available.

## 11. Backend Compatibility

Sigma rules are designed to be backend-independent, but backend capabilities and field mappings may differ.

When converting rules:

- Select the intended backend explicitly.
- Verify field mappings.
- Review generated queries.
- Check modifier support.
- Identify unsupported expressions.
- Test the generated query against representative telemetry.

Successful conversion does not guarantee equivalent detection behavior across SIEM platforms.

Document known backend limitations where relevant.

## 12. Repository Integration

Sigma rules must follow the repository's established directory and metadata conventions.

Relevant components include:

- `detection-rules/sigma/`
- `detection-rules/registry.yaml`
- `detection-rules/mappings/mitre-mapping.yaml`
- `tools/reports/coverage_report.py`

When adding or modifying a Sigma rule:

- Assign a unique rule identifier.
- Follow the established naming conventions.
- Update the detection registry where required.
- Update ATT&CK mappings when supported by the rule logic.
- Maintain consistency between rule metadata and repository records.
- Include relevant references.

The registry and mapping files should remain consistent with the actual rule inventory.

## 13. Maintenance and Review

Sigma rules should be reviewed when:

- Detection logic changes.
- Relevant event schemas change.
- Backend compatibility changes.
- New false-positive scenarios are identified.
- Threat behavior evolves.
- ATT&CK mappings require correction.
- Validation identifies defects.

Outdated rules should be updated, deprecated, or marked unsupported according to their actual status.
