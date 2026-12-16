# Detection Rule Validation Process

## 1. Purpose

This document defines the validation process for detection rules maintained in the Security Playbooks repository.

The objective is to ensure that detection rules are syntactically valid, structurally consistent, logically correct, and suitable for their intended detection environments.

This process applies to:

- Sigma detection rules.
- YARA rules.
- Suricata rules.
- Detection metadata and registry entries.
- MITRE ATT&CK mappings.
- Detection coverage reports.

## 2. Validation Principles

All detection rules should be validated against the following principles:

- **Syntax correctness:** Rules must follow the syntax of their respective formats.
- **Structural consistency:** Required fields and metadata must be present.
- **Logical accuracy:** Detection conditions must reflect the intended behavior.
- **Compatibility:** Rules must be compatible with their intended engines or backends.
- **Traceability:** Rule identifiers and metadata must be consistent with repository records.
- **Maintainability:** Rules should be understandable and straightforward to review.

Validation must distinguish between syntax correctness and actual detection effectiveness.

A rule passing static validation does not automatically demonstrate that it detects malicious activity reliably.

## 3. Validation Stages

Detection rule validation consists of the following stages:

| Stage | Validation Area          | Objective                                            |
| ----- | ------------------------ | ---------------------------------------------------- |
| 1     | Syntax validation        | Identify formatting and syntax errors.               |
| 2     | Structural validation    | Verify required fields and rule structure.           |
| 3     | Metadata validation      | Check identifiers, severity, status, and references. |
| 4     | Logic review             | Evaluate detection conditions and matching behavior. |
| 5     | Compatibility validation | Verify engine and backend compatibility.             |
| 6     | Functional testing       | Evaluate behavior against representative test cases. |
| 7     | Repository validation    | Check registry and ATT&CK mapping consistency.       |

Each stage should be performed using checks appropriate to the detection format.

## 4. Sigma Rule Validation

Sigma rules must be validated against the Sigma specification.

### 4.1 Syntax and Structure

Review the following:

- YAML syntax.
- Required rule fields.
- Valid field types.
- Detection section structure.
- Selection and condition expressions.
- Supported modifiers.
- Metadata consistency.

### 4.2 Sigma Validation Tools

Use the official Sigma tooling where applicable.

Example:

```bash
sigma check detection-rules/sigma/
```

The command should be executed using a compatible installed version of the Sigma CLI.

If the installed CLI version uses different command syntax, follow that version's documentation.

### 4.3 Backend Conversion

Where applicable, convert Sigma rules into queries for the intended SIEM backend.

Validation should check:

- Backend compatibility.
- Field mappings.
- Modifier support.
- Condition translation.
- Generated query correctness.

A successful conversion does not independently prove detection effectiveness.

## 5. YARA Rule Validation

YARA rules must be validated against the syntax and behavior supported by the intended YARA engine.

### 5.1 Syntax Validation

Use the YARA compiler to identify syntax errors.

Example:

```bash
yara -C detection-rules/yara/example.yar
```

For compilation-only validation, use the appropriate compiler options supported by the installed YARA version.

### 5.2 Structural Review

Review:

- Rule identifiers.
- Metadata declarations.
- String definitions.
- Condition expressions.
- String modifiers.
- External variables, where applicable.
- Rule dependencies and namespace usage.

### 5.3 Functional Testing

Test YARA rules against representative files.

Testing should include:

- Positive samples expected to match.
- Negative samples expected not to match.
- Benign files resembling the target characteristics.
- Relevant file variations.

Only use authorized and controlled test samples.

A successful compilation confirms syntax validity, not detection accuracy.

## 6. Suricata Rule Validation

Suricata rules must be validated against the syntax and capabilities of the intended Suricata engine version.

### 6.1 Configuration and Rule Testing

Use Suricata's test mode to check configuration and rule compatibility.

Example:

```bash
suricata -T -c /etc/suricata/suricata.yaml
```

The configuration must reference the rules being validated.

### 6.2 Rule Review

Review:

- Rule action.
- Protocol selection.
- Source and destination conditions.
- Port definitions.
- Direction operators.
- Content and matching options.
- Flow constraints.
- Signature identifiers.
- Revision values.

### 6.3 Functional Testing

Where applicable, test rules against authorized PCAP files or controlled network traffic.

Validation should assess:

- Expected matching behavior.
- Unexpected matches.
- Protocol compatibility.
- Rule performance.
- Relevant traffic variations.

A successful configuration test does not establish that a rule detects the intended activity accurately.

## 7. Metadata and Registry Validation

Detection metadata must remain consistent with the repository's authoritative records.

Relevant files:

- `detection-rules/registry.yaml`
- `detection-rules/mappings/mitre-mapping.yaml`

Review the following:

- Rule identifiers are unique.
- Registry entries reference existing rules.
- Rule metadata agrees with registry records.
- ATT&CK identifiers are valid.
- Technique mappings are supported by detection logic.
- Deprecated or removed rules are reflected appropriately.
- Coverage reports use the authoritative registry and mapping sources.

The registry and mapping files should not contain unsupported or speculative detection claims.

## 8. MITRE ATT&CK Mapping Validation

ATT&CK mappings should be reviewed independently from syntax validation.

For each mapping:

1. Verify that the technique identifier exists.
2. Review the official technique description.
3. Compare the technique behavior with the detection logic.
4. Confirm that the rule provides relevant evidence for the mapped behavior.
5. Remove unsupported mappings.
6. Update the authoritative mapping file when necessary.

A valid ATT&CK identifier does not automatically make its association with a rule correct.

## 9. Functional Testing and Test Cases

Functional testing evaluates whether a rule behaves as intended when processing representative data.

Test cases should include:

| Test Type            | Expected Result                                                |
| -------------------- | -------------------------------------------------------------- |
| Positive test        | Relevant activity matches the rule.                            |
| Negative test        | Unrelated activity does not match the rule.                    |
| Benign activity test | Expected legitimate behavior is evaluated for false positives. |
| Edge case test       | Relevant variations are assessed.                              |

Testing must use representative telemetry or authorized samples.

When a suitable test environment or sample is unavailable, record the limitation instead of claiming successful functional validation.

## 10. Validation Results

Validation results should clearly distinguish between different levels of assurance.

Recommended classifications:

| Result         | Meaning                                                                         |
| -------------- | ------------------------------------------------------------------------------- |
| Passed         | The specified validation checks completed successfully.                         |
| Failed         | One or more validation checks identified an error.                              |
| Warning        | A potential issue requires review but does not necessarily invalidate the rule. |
| Not Tested     | The validation stage was not performed.                                         |
| Not Applicable | The validation stage does not apply to the rule.                                |

Validation reports should identify:

- Rule identifier.
- Rule format.
- Validation stage.
- Result.
- Detected errors or warnings.
- Testing environment, where applicable.
- Tool and version, where applicable.
- Validation date.
- Reviewer, where applicable.

Do not report a rule as fully validated when only syntax or structural checks have been performed.

## 11. Repository Integration

Validation should be integrated into the repository's existing development and quality assurance workflows.

Relevant components include:

- `detection-rules/`
- `detection-rules/registry.yaml`
- `detection-rules/mappings/`
- `tools/reports/coverage_report.py`

Automated checks should be used where practical.

Recommended automated checks include:

- Rule syntax validation.
- YAML and metadata validation.
- Unique identifier checks.
- Registry consistency checks.
- ATT&CK identifier validation.
- Mapping consistency checks.

Engine-specific functional testing may require dedicated environments and should not be assumed to run in every CI job.

## 12. Failure Handling

When a validation check fails:

1. Identify the affected rule and validation stage.
2. Record the exact error or warning.
3. Determine whether the issue is syntactic, structural, logical, or environmental.
4. Correct the underlying issue.
5. Repeat the relevant validation checks.
6. Record the final result.

Rules with unresolved critical validation errors should not be promoted to an operationally approved state.

## 13. Review and Maintenance

Validation procedures should be reviewed when:

- Detection formats or specifications change.
- YARA or Suricata engine versions change.
- Sigma tooling or backend implementations change.
- Repository schemas or metadata conventions change.
- New validation checks are introduced.
- Existing checks produce unreliable results.

Validation tooling should be maintained to ensure reproducible and meaningful results.
