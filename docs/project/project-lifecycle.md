# Playbooks Lifecycle

This document defines the lifecycle of a Security Playbook from creation to retirement.

## Purpose

The Security Playbooks lifecycle provides a controlled process for designing, reviewing, validating, maintaining, and retiring security playbooks.

The lifecycle ensures that playbooks remain operationally relevant, technically accurate, consistently structured, and aligned with the security objectives of the repository.

## Scope

This lifecycle applies to all security playbooks maintained within this repository, including operational procedures, incident response steps, defensive controls, validation checklists, and supporting guidance documents.

All playbooks must follow the lifecycle stages defined in this document to ensure consistency, accountability, and maintainability.

## Lifecycle Stages

Every security playbook must pass through the following lifecycle stages:

### 1. Creation

Create a playbook when a documented security procedure is needed for a threat, detection, investigation, response, or operational activity.

The initial draft must:

- Define its objective and scope.
- Identify relevant threats, techniques, and security scenarios.
- Document actionable procedures and expected outcomes.
- Include relevant detection references and supporting resources.
- Follow the repository's playbook structure and metadata requirements.

### 2. Technical Review

Review the draft before validation and publication.

The review must verify:

- Technical accuracy and operational relevance.
- Completeness of investigation and response procedures.
- Accuracy of MITRE ATT&CK mappings and detection references.
- Safety of commands and recommended actions.
- Required permissions, dependencies, and potential operational impact.

Identified issues must be addressed before approval.

### 3. Validation

Validate the playbook before approving it for operational use.

Validation must include:

- YAML metadata and schema validation.
- Required sections and document structure checks.
- Reference and detection-link verification.
- Review of commands, queries, and technical instructions.
- Scenario-based testing where applicable.

Validation results and known limitations must be documented. A playbook must not be marked as validated unless the required checks have been completed.

### 4. Approval and Publication

A playbook must be reviewed and approved by an authorized maintainer before being published for operational use.

Publication must ensure:

- The playbook has a unique identifier and version.
- Its status accurately reflects its approval state.
- Required metadata and references are present.
- Validation requirements have been satisfied.
- The published version is available in the appropriate repository location.

Draft or unvalidated playbooks must not be presented as approved operational procedures.

### 5. Maintenance and Periodic Review

Playbooks must be maintained to ensure continued technical accuracy and operational relevance.

Review and update a playbook when:

- Relevant technologies, platforms, or security controls change.
- MITRE ATT&CK techniques or detection references are updated.
- Security incidents reveal gaps in existing procedures.
- Validation identifies incorrect or outdated instructions.
- Operational requirements or organizational policies change.

Each playbook should be reviewed at least annually. Significant changes must undergo the applicable technical review and validation process before publication.

Record relevant version changes and update the `updated_at` metadata field.

### 6. Retirement

Retire a playbook when it is no longer relevant, has been replaced, or depends on unsupported technologies or procedures.

Before retirement:

- Confirm that the playbook is no longer required.
- Identify replacement procedures where applicable.
- Update references and repository catalog entries.
- Mark the playbook as deprecated rather than silently deleting it.
- Preserve historical records when required for traceability.

Retired playbooks must not be presented as active operational guidance.
