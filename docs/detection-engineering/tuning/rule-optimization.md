# Detection Rule Optimization

## 1. Purpose

This document defines guidelines for optimizing detection rules to improve execution efficiency, reduce resource consumption, and maintain reliable detection coverage.

Rule optimization focuses on improving the technical performance of detection logic without weakening its intended detection capability.

It applies to:

- Sigma detection rules.
- YARA rules.
- Suricata detection rules.
- Detection queries and backend-specific implementations.

## 2. Optimization Principles

All optimization activities should follow these principles:

- Preserve the original detection objective.
- Maintain detection accuracy and coverage.
- Reduce unnecessary processing and resource consumption.
- Prefer simple and efficient detection logic.
- Avoid optimizations that introduce significant detection gaps.
- Validate performance improvements before accepting changes.
- Document meaningful changes and their expected impact.

Performance improvements must not take priority over detection reliability.

## 3. When to Optimize

Rule optimization should be considered when:

- A rule generates excessive processing overhead.
- Detection queries consume significant CPU or memory resources.
- Rules produce excessive event-processing latency.
- Complex conditions negatively affect query execution.
- YARA scans take longer than expected.
- Suricata rules contribute to packet-processing overhead.
- Backend query execution becomes inefficient as data volume increases.
- Rule performance degrades after changes to the detection logic or data sources.

Optimization should be based on observable performance issues rather than unnecessary complexity reduction.

## 4. Performance Assessment

Before modifying a rule, establish its current performance characteristics.

Depending on the detection platform, relevant measurements may include:

| Metric              | Description                                           |
| ------------------- | ----------------------------------------------------- |
| Execution Time      | Time required to execute the detection logic.         |
| CPU Usage           | Processor resources consumed during execution.        |
| Memory Usage        | Memory required to evaluate the rule.                 |
| Event Throughput    | Number of events processed within a given period.     |
| Query Latency       | Time between query execution and result availability. |
| Scan Duration       | Time required to complete a file or network scan.     |
| Processing Overhead | Additional workload introduced by the rule.           |

Record available baseline measurements before optimization.

Not every platform exposes all these metrics. Use the measurements supported by the relevant detection engine.

## 5. General Optimization Techniques

### 5.1 Simplify Detection Logic

- Remove redundant conditions.
- Avoid unnecessary nested expressions.
- Use clear and direct matching conditions.
- Reduce repeated evaluations where possible.
- Avoid broad conditions when narrower conditions satisfy the detection objective.

### 5.2 Reduce Unnecessary Data Processing

- Retrieve only the fields required for detection.
- Avoid processing unrelated event types.
- Restrict searches to relevant data sources.
- Apply appropriate time ranges.
- Avoid unnecessary joins, aggregations, and transformations.

### 5.3 Optimize Matching Conditions

- Prefer selective conditions when supported by the detection engine.
- Avoid expensive matching operations when simpler alternatives are available.
- Use exact matching where appropriate.
- Review wildcard and regular expression usage.
- Avoid repeated evaluation of identical expressions.

### 5.4 Review Execution Frequency

- Evaluate whether the rule needs to execute at its current frequency.
- Consider the volume of data processed during each execution.
- Avoid unnecessarily frequent scheduled searches.
- Account for detection latency requirements when changing execution intervals.

Execution frequency changes must not create unacceptable delays in detecting relevant activity.

## 6. Sigma Rule Optimization

Sigma rules are generally converted into backend-specific queries. Their execution performance therefore depends on the target platform, query translation, data model, and available indexes.

Optimization considerations include:

- Use selective log sources and event identifiers.
- Prefer efficient field comparisons.
- Avoid unnecessarily broad wildcard matching.
- Review complex conditions and repeated selections.
- Minimize unnecessary field references.
- Consider backend-specific query execution behavior.
- Validate generated queries against the target platform.

A Sigma rule should remain portable where practical. Backend-specific optimizations must be documented when they affect portability or detection behavior.

## 7. YARA Rule Optimization

YARA performance depends on rule conditions, string definitions, file characteristics, and scanning scope.

Optimization considerations include:

- Define only strings required for the detection objective.
- Avoid unnecessarily broad or generic string patterns.
- Prefer distinctive indicators where reliable.
- Review regular expressions for excessive complexity.
- Avoid redundant string definitions.
- Use file-size constraints when justified by the detection objective.
- Restrict scanning scope when operationally appropriate.
- Evaluate the impact of expensive conditions.

Example:

```yara
rule Suspicious_PowerShell_Content
{
    meta:
        description = "Detects suspicious PowerShell-related content"
        author = "Security Team"

    strings:
        $indicator1 = "FromBase64String" ascii
        $indicator2 = "DownloadString" ascii

    condition:
        filesize < 5MB and
        1 of ($indicator*)
}
```

The example is illustrative. String selection and file-size constraints must be validated against the intended detection scope before production use.

## 8. Suricata Rule Optimization

Suricata rules should be designed to minimize unnecessary packet inspection while preserving network detection coverage.

Optimization considerations include:

- Specify appropriate network protocols.
- Restrict source and destination networks when justified.
- Use relevant ports and flow directions.
- Prefer efficient content matching.
- Use appropriate content modifiers.
- Avoid unnecessarily complex regular expressions.
- Review packet inspection scope.
- Avoid redundant rule conditions.
- Evaluate rule performance under representative network traffic.

Example:

```suricata
alert http $HOME_NET any -> $EXTERNAL_NET any (
    msg:"Suspicious HTTP request indicator";
    flow:established,to_server;
    content:"suspicious-path";
    http_uri;
    sid:1000001;
    rev:1;
)
```

The example is illustrative. Network variables, protocol assumptions, and matching conditions must be adapted to the deployment environment.

## 9. Backend and Platform Considerations

Detection performance can vary significantly between platforms.

Before accepting an optimization:

- Review the query generated by the detection backend.
- Check whether relevant fields are indexed.
- Evaluate query execution plans when supported.
- Consider data volume and retention periods.
- Identify expensive aggregations and joins.
- Test against representative datasets.
- Account for platform-specific limitations.

An optimization that improves performance on one backend may not provide the same benefit on another.

## 10. Performance Validation

Every meaningful optimization must be validated before acceptance.

Validation should include:

1. Execute the original rule against a representative dataset.
2. Record baseline performance measurements.
3. Apply the proposed optimization.
4. Execute the optimized rule against the same dataset.
5. Compare execution time and resource consumption.
6. Verify that expected detection results are preserved.
7. Check for missed detections or unintended behavior.
8. Document the results.

Where test datasets are available, include both positive and negative test cases.

Performance improvements must not be accepted solely because a rule executes faster.

## 11. Detection Coverage and Regression Risks

Optimization can unintentionally weaken detection logic.

Review the following risks:

- Required conditions removed or weakened.
- Relevant event sources excluded.
- Matching scope narrowed excessively.
- Important variations no longer detected.
- Backend translation changes detection behavior.
- Time-window changes introduce detection gaps.

Compare detection results before and after optimization.

If an optimization reduces detection coverage, document the trade-off and obtain appropriate review before accepting the change.

## 12. Documentation and Change Tracking

Meaningful optimization changes should document:

- Rule identifier and version.
- Original performance issue.
- Baseline measurements, where available.
- Optimization applied.
- Performance results after optimization.
- Detection behavior and coverage comparison.
- Known limitations.
- Validation evidence.

Update the relevant rule metadata, documentation, and registry information when required by repository conventions.

## 13. Review and Maintenance

Optimized rules should be reviewed periodically.

Reassessment may be necessary when:

- Event volume changes significantly.
- Detection backends are upgraded.
- Data models or indexes change.
- Rule logic is modified.
- Performance degradation is observed.
- New test evidence reveals detection gaps.

Optimization is an ongoing maintenance activity rather than a one-time task.
