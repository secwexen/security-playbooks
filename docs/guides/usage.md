# Usage

This document describes how to use Security Playbooks for security investigation, detection validation, threat hunting, and authorized security testing.

## 1. Playbooks

Playbooks are located in:

```text
playbooks/
```

Select the playbook that matches the security event, investigation objective, or MITRE ATT&CK technique being investigated.

Each playbook provides investigation steps, evidence requirements, decision criteria, escalation guidance, and related detection rules.

## 2. How to Use a Playbook

1. **Identify the event or behavior** you are investigating, such as a phishing alert, suspicious login, or malware detection.
2. **Choose a matching playbook** from the catalog below. Start with a triage playbook for initial alert review; use a response playbook when an incident requires coordinated response.
3. **Review the playbook before taking action.** Check its purpose, scope, trigger conditions, required telemetry, and safety guidance.
4. **Follow the investigation steps** using your organization's approved tools and procedures. Collect and document relevant evidence, timestamps, and decisions.
5. **Apply the decision and escalation criteria.** Escalate or perform response actions only in accordance with your organization's authority and incident-response procedures.
6. **Record the outcome** and review any linked detection rules, related playbooks, or validation guidance.
7. **Document findings and actions.** Record the investigation steps, evidence collected, decisions made, and any related detections or follow-up tasks.

Playbooks are analyst-guidance documents; they do not automatically execute actions. Adapt them to your environment and verify that each step is appropriate for your tooling, policies, and authorization.

## 3. Detection Rules

Detection rules are located in:

```text
detection-rules/
├── sigma/
├── yara/
└── suricata/
```

Use the appropriate rule format for the target detection platform and validate rules against approved test data before production deployment.

## 5. Validation

Run the project test suite with:

```python
python -m pytest -v
```

Use the relevant validation procedures when testing playbooks, detection rules, scripts, or integrations.

## 6. Integrations

Integration content is located in:

```text
integrations/
```

Review the applicable integration documentation before deploying queries, rules, or configurations to a security platform.
