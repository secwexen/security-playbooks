# Detection Rule Lifecycle

## 1. Purpose

This document defines the lifecycle management process for detection rules maintained in the Security Playbooks repository.

The objective is to establish a consistent process for creating, reviewing, validating, deploying, maintaining, and retiring detection rules.

This lifecycle applies to:

- Sigma detection rules.
- YARA rules.
- Suricata rules.
- Detection metadata and registry entries.
- MITRE ATT&CK mappings.
- Detection documentation.

## 2. Lifecycle Overview

Detection rules progress through defined lifecycle stages to ensure their quality, reliability, and operational relevance.

The lifecycle consists of the following stages:

1. Identification
2. Development
3. Review
4. Validation
5. Approval
6. Deployment
7. Monitoring and Maintenance
8. Deprecation or Retirement

Each stage should have clear objectives and completion criteria.

## 3. Identification

The identification stage determines whether a new detection rule or an update to an existing rule is required.

Potential sources include:

- Threat intelligence reports.
- MITRE ATT&CK techniques.
- Threat hunting findings.
- Incident investigations.
- Security research.
- Detection coverage gaps.
- Changes in organizational threat exposure.
- Existing detection performance issues.

Before creating a new rule, review the existing detection inventory to avoid unnecessary duplication.

The proposed detection should have a clearly defined objective and relevant telemetry requirements.

## 4. Development

The development stage covers the creation or modification of detection logic.

Developers should:

- Define the intended detection behavior.
- Identify required log sources or data inputs.
- Select the appropriate detection format.
- Implement the detection logic.
- Add required metadata.
- Identify applicable ATT&CK techniques.
- Document known limitations and false-positive scenarios.

All rules should follow the repository's detection style guidelines.

Relevant documentation:

- `docs/detection-engineering/rule-style-guide.md`
- `docs/detection-engineering/sigma-development.md`

## 5. Review

Detection rules must undergo technical review before validation and approval.

The review should evaluate:

- Detection objective and scope.
- Logic correctness.
- Metadata completeness.
- Rule readability and maintainability.
- Potential false positives.
- ATT&CK mapping accuracy.
- Compatibility with the intended detection environment.
- Consistency with existing rules.

Reviewers should identify unsupported assumptions, unnecessary complexity, and potential detection gaps.

Significant review findings must be addressed before the rule proceeds.

## 6. Validation

Validation determines whether a rule meets its technical and structural requirements.

Validation activities may include:

- Syntax validation.
- Schema and metadata validation.
- Detection logic review.
- Positive and negative test cases.
- False-positive assessment.
- Backend or engine compatibility checks.
- Registry consistency checks.

Validation requirements depend on the detection format.

A rule must not be considered fully validated solely because it passes a syntax check.

Refer to:

`docs/detection-engineering/validation-process.md`

## 7. Approval

Approval confirms that a detection rule has completed the required review and validation activities.

Before approval, verify that:

- The detection objective is documented.
- Required metadata is present.
- Validation results are recorded.
- Review findings have been addressed.
- ATT&CK mappings are supported.
- Known limitations are documented.

Approval should be based on documented evidence rather than assumptions.

Rules that have not completed the required checks should remain in an appropriate non-approved state.

## 8. Deployment

The deployment stage makes an approved detection rule available in its intended monitoring environment.

Deployment may involve:

- Converting Sigma rules into backend-specific queries.
- Importing YARA rules into compatible scanning systems.
- Loading Suricata rules into supported network monitoring environments.
- Updating detection configurations.
- Enabling the rule in the intended monitoring platform.

Before deployment:

- Confirm environment compatibility.
- Verify required telemetry availability.
- Review rule dependencies.
- Confirm the expected operational impact.
- Establish a rollback procedure where appropriate.

Repository inclusion does not automatically mean that a rule has been deployed to a production environment.

## 9. Monitoring and Maintenance

After deployment, detection rules should be monitored to assess their operational effectiveness.

Monitoring activities should consider:

- Alert volume.
- False-positive frequency.
- Detection accuracy.
- Data source availability.
- Rule execution performance.
- Changes in attacker behavior.
- Changes in logging and telemetry.

Rules should be reviewed when operational findings indicate that improvements are necessary.

Maintenance may include:

- Updating detection conditions.
- Refining filtering logic.
- Correcting metadata.
- Updating ATT&CK mappings.
- Improving documentation.
- Adjusting severity.
- Addressing compatibility issues.

Changes should follow the applicable review and validation procedures.

## 10. Rule Versioning

Detection rule changes should be traceable.

Versioning should help distinguish between:

- Initial rule creation.
- Detection logic modifications.
- Metadata corrections.
- Compatibility updates.
- Significant behavioral changes.

Where supported, use the versioning or revision fields provided by the detection format.

For Suricata rules, maintain appropriate signature revision values.

For other formats, use repository conventions and version control history to track changes.

Every significant modification should include a meaningful change description.

## 11. Deprecation

A detection rule may be deprecated when it is no longer recommended for operational use but must remain identifiable for historical or compatibility reasons.

Reasons for deprecation may include:

- Replaced detection logic.
- Unsupported data sources.
- Outdated detection techniques.
- Unacceptable false-positive behavior.
- Reduced operational relevance.
- Known compatibility limitations.

Deprecated rules should:

- Be clearly identified.
- Include a reason for deprecation.
- Reference replacement rules where applicable.
- Remain traceable through repository history.
- Be excluded from active deployment where appropriate.

Deprecation does not necessarily require immediate deletion.

## 12. Retirement and Removal

Retirement is the final stage of a rule's lifecycle.

A rule may be retired when it is no longer required or supported.

Before removal:

1. Confirm that the rule is no longer operationally necessary.
2. Check for dependencies and references.
3. Identify replacement rules, if available.
4. Update the detection registry.
5. Review related ATT&CK mappings.
6. Remove obsolete references where necessary.
7. Preserve historical traceability through version control.

Rules should not be removed solely because they have not generated alerts recently.

## 13. Lifecycle Status Management

Lifecycle status should accurately represent the rule's current maturity and operational state.

Recommended status definitions:

| Status       | Description                                                                            |
| ------------ | -------------------------------------------------------------------------------------- |
| Experimental | Newly developed rule requiring additional evaluation.                                  |
| Testing      | Rule undergoing validation or controlled testing.                                      |
| Stable       | Rule has completed the required checks and is considered suitable for operational use. |
| Deprecated   | Rule is no longer recommended for new deployments.                                     |
| Unsupported  | Rule is no longer maintained or supported.                                             |

Status values must remain compatible with the relevant detection format and repository conventions.

Do not confuse a rule's technical maturity with its deployment state.

## 14. Repository Integration

Lifecycle management must remain consistent with the repository's detection inventory and mapping structure.

Relevant components include:

- `detection-rules/registry.yaml`
- `detection-rules/mappings/mitre-mapping.yaml`
- `detection-rules/sigma/`
- `detection-rules/yara/`
- `detection-rules/suricata/`
- `tools/reports/coverage_report.py`

When a rule is created, modified, deprecated, or removed, update the relevant repository records.

The registry should accurately reflect the maintained detection inventory.

ATT&CK mappings should represent supported detection coverage rather than assumed coverage.

## 15. Roles and Responsibilities

Detection lifecycle activities may involve the following responsibilities:

| Role                 | Responsibility                                            |
| -------------------- | --------------------------------------------------------- |
| Detection Engineer   | Develops and maintains detection rules.                   |
| Reviewer             | Reviews detection logic, metadata, and technical quality. |
| Validation Owner     | Performs or coordinates validation activities.            |
| SOC Analyst          | Provides operational feedback and investigation context.  |
| Detection Maintainer | Maintains repository consistency and lifecycle records.   |

Responsibilities may be assigned to individuals or teams depending on project organization.
