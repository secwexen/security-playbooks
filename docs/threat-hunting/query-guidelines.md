# Query Guidelines

## Purpose

This document defines standards for designing, executing, reviewing, and maintaining threat-hunting queries.

Query design should provide accurate, reproducible, efficient, and context-rich results while minimizing unnecessary data processing and false positives.

## 1. Query Design Principles

All threat-hunting queries should follow consistent design principles.

- Define a clear investigation objective before writing a query.
- Focus on specific attacker behaviors, indicators, or MITRE ATT&CK techniques.
- Use relevant telemetry and available data sources.
- Prefer precise filtering over unnecessarily broad searches.
- Avoid assumptions about fields, event schemas, or data availability.
- Ensure queries produce results that can be investigated and interpreted.

Queries should be designed to support investigation rather than simply identify isolated indicators.

## 2. Query Documentation

Every hunting query should include sufficient documentation to support reuse and investigation.

Document the following information where applicable:

- Query name and unique identifier.
- Supported query platform.
- Investigation objective.
- Relevant MITRE ATT&CK tactic and technique.
- Required data sources and log types.
- Relevant fields and filtering conditions.
- Expected results and suspicious behavior.
- Known limitations and false-positive considerations.
- Related detection rules or response playbooks.

Query documentation should explain what the query detects and how analysts should interpret its results.

## 3. Platform-Specific Guidelines

Threat-hunting queries may target different security platforms.

### KQL

KQL queries should:

- Use explicit time-range filters.
- Apply selective filtering as early as practical.
- Use appropriate operators for the investigated data.
- Reference valid tables and fields.
- Handle null or missing values where relevant.
- Use joins and aggregations only when necessary.
- Avoid unnecessary data expansion.

### SPL

SPL queries should:

- Use appropriate indexes and sourcetypes.
- Apply restrictive search conditions early.
- Use relevant field extractions.
- Avoid unnecessary expensive commands.
- Use appropriate statistical and aggregation commands.
- Preserve sufficient event context for investigation.

### Elastic

Elastic queries should:

- Reference the correct index patterns and data streams.
- Use valid field names and data types.
- Apply appropriate time-range and filter conditions.
- Prefer structured filters where applicable.
- Avoid unnecessarily broad wildcard searches.
- Consider the performance impact of aggregations and nested queries.

Platform-specific syntax and field mappings must be validated against the target environment.

## 4. Query Accuracy and Validation

Queries should be reviewed and validated before being considered operationally reliable.

Validation activities include:

- Check query syntax and structure.
- Verify referenced fields and data sources.
- Confirm that time filters behave as expected.
- Test against representative telemetry.
- Review returned events for relevance.
- Identify expected and unexpected matches.
- Document known limitations.

A query that executes successfully is not automatically considered effective. Its results must also be reviewed for accuracy and investigative value.

## 5. Performance Optimization

Queries should minimize unnecessary processing while preserving investigative relevance.

Recommended practices:

- Restrict searches to relevant time ranges.
- Filter on selective fields where possible.
- Avoid unnecessary wildcard and regular expression operations.
- Limit expensive joins and aggregations.
- Retrieve only the fields required for investigation.
- Use appropriate platform capabilities for filtering and data reduction.
- Consider query execution cost and available resources.

Performance optimization must not remove essential evidence or reduce detection accuracy.

## 6. False Positive Management

Query results should be evaluated in their operational context.

Consider the following factors:

- Legitimate administrative activity.
- Authorized automation and scheduled tasks.
- Expected application and service behavior.
- Approved security testing activities.
- Known enterprise infrastructure and configurations.
- Normal user and system behavior.

Document known false-positive conditions and applicable exclusions.

Exclusions should be evidence-based, narrowly scoped, and reviewed periodically. Broad exclusions that could conceal malicious activity should be avoided.

## 7. MITRE ATT&CK Mapping

Where applicable, hunting queries should reference relevant MITRE ATT&CK tactics and techniques.

Mapping guidelines:

- Use the official MITRE ATT&CK technique identifiers.
- Map queries to the specific behavior they investigate.
- Prefer sub-techniques when the available evidence supports that level of specificity.
- Avoid assigning techniques based solely on query names or filenames.
- Document mappings that are contextual rather than directly demonstrated by the query.
- Review mappings when ATT&CK definitions or query behavior change.

ATT&CK mappings provide investigative context and do not independently establish that a technique occurred.

## 8. Detection and Response References

Hunting queries should reference related detection rules and incident response playbooks when a meaningful relationship exists.

References may include:

- Relevant Sigma, YARA, or Suricata detection rules.
- Related threat-hunting queries.
- Relevant investigation procedures.
- Incident response playbooks.
- Applicable SOC escalation procedures.

A reference should only be included when its relationship to the investigated behavior is established.

## 9. Query Maintenance

Queries should be maintained as the environment, telemetry, and threat landscape evolve.

Maintenance activities include:

- Review queries when data schemas or field mappings change.
- Update outdated syntax and platform-specific references.
- Reassess query performance.
- Review false-positive conditions.
- Verify MITRE ATT&CK mappings.
- Remove obsolete or duplicate queries when appropriate.
- Preserve useful investigation context during updates.

Changes should be documented so analysts can understand the purpose and impact of query modifications.

## 10. Query Review Checklist

Before accepting a hunting query, reviewers should consider:

- [ ] Is the investigation objective clearly defined?
- [ ] Is the query syntax valid for its target platform?
- [ ] Are the referenced data sources and fields appropriate?
- [ ] Is the query mapped to relevant ATT&CK techniques where applicable?
- [ ] Are expected results and suspicious behaviors documented?
- [ ] Have false-positive conditions been considered?
- [ ] Is query performance acceptable?
- [ ] Are relevant detection and response references included?
- [ ] Are limitations and environmental dependencies documented?

## 11. Operational Considerations

Threat-hunting queries should be treated as investigative resources rather than automatically validated detection rules.

Analysts should:

- Review query results before drawing conclusions.
- Preserve relevant evidence and investigation context.
- Avoid treating isolated matches as proof of malicious activity.
- Escalate findings according to established SOC procedures.
- Record query execution details in the associated hunt report.

Queries should not be considered production-ready solely because they pass syntax validation.
