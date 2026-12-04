---
id: "supply-chain-incident-response"
name: "Supply Chain Incident Response"
category: "response"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-11-30T13:47:00Z"
updated_at: "2026-12-04T09:13:00Z"
description: "Supply Chain Incident Response provides a structured process for investigating software and third-party supply chain compromises, identifying affected assets and dependencies, containing malicious activity, assessing downstream impact, and restoring trusted operations."
objective: "Identify, investigate, contain, and remediate supply chain security incidents, determine the scope of affected software, dependencies, suppliers, development systems, and organizational assets, prevent further compromise, preserve forensic evidence, establish software integrity, and safely restore trusted operations."
severity: "critical"
mitre_attack:
  - "T1195.001"
  - "T1195.002"
  - "T1195.003"
  - "T1199"
  - "T1078"
  - "T1059"
triggers:
  - "A software supplier reports a security compromise affecting delivered products or services"
  - "A software update contains unexpected or suspicious modifications"
  - "A dependency or package is identified as malicious or compromised"
  - "Unexpected code changes appear in a source code repository"
  - "Unauthorized modifications are detected in build or deployment pipelines"
  - "A CI/CD system or software signing infrastructure is suspected of compromise"
  - "A third-party integration exhibits suspicious authentication or execution activity"
  - "A software bill of materials identifies a vulnerable or compromised component"
  - "Threat intelligence identifies a supplier, package, or software component associated with malicious activity"
  - "Unauthorized access to development environments or artifact repositories is detected"
prerequisites:
  - "Access to software asset inventories and dependency records"
  - "Access to source code repositories and version control logs"
  - "Access to CI/CD pipeline and build system telemetry"
  - "Access to software artifact repositories and package registries"
  - "Access to software bill of materials (SBOM) records where available"
  - "Access to identity, authentication, and privileged access logs"
  - "Access to endpoint detection and response telemetry"
  - "Access to supplier and third-party risk management documentation"
  - "Access to software signing and artifact integrity verification capabilities"
  - "Established incident escalation, evidence preservation, and recovery procedures"
tags:
  - "supply-chain"
  - "incident-response"
  - "third-party-risk"
  - "software-security"
  - "dependency-security"
  - "software-integrity"
  - "ci-cd-security"
  - "build-pipeline"
  - "artifact-integrity"
  - "vendor-compromise"
references:
  - "https://attack.mitre.org/techniques/T1195/001/"
  - "https://attack.mitre.org/techniques/T1195/002/"
  - "https://attack.mitre.org/techniques/T1195/003/"
  - "https://attack.mitre.org/techniques/T1199/"
  - "https://attack.mitre.org/techniques/T1078/"
  - "https://attack.mitre.org/techniques/T1059/"
steps:
  - id: "identify-supply-chain-alert"
    order: 1
    name: "Identify Supply Chain Alert"
    action: "investigate"
    description: "Identify the detection source, affected supplier, software product, dependency, package, build artifact, development system, and initial incident context. Preserve the original alert, relevant logs, package identifiers, and available integrity information."
    expected_result: "The suspected supply chain incident and initial affected components are identified."
  - id: "analyze-compromised-components"
    order: 2
    name: "Analyze Compromised Components"
    action: "analyze"
    description: "Examine suspicious packages, software updates, source code modifications, build artifacts, digital signatures, dependency versions, and execution behavior. Compare affected components with trusted versions and analyze suspicious artifacts in an approved isolated environment."
    expected_result: "Suspicious components, integrity deviations, and relevant compromise indicators are documented."
  - id: "investigate-compromise-source"
    order: 3
    name: "Investigate Compromise Source"
    action: "investigate"
    description: "Review supplier notifications, repository activity, developer authentication, CI/CD execution logs, package publishing events, signing operations, privileged access, and third-party integrations. Determine the suspected compromise path and affected trust relationships."
    expected_result: "The suspected compromise source, access path, and associated suppliers or systems are identified."
  - id: "assess-supply-chain-impact"
    order: 4
    name: "Assess Supply Chain Impact"
    action: "investigate"
    description: "Identify affected software products, dependency versions, deployed artifacts, development environments, downstream consumers, suppliers, and business services. Determine where affected components were built, distributed, installed, or executed."
    expected_result: "Affected components, downstream systems, dependencies, and potential business impact are documented."
  - id: "contain-supply-chain-compromise"
    order: 5
    name: "Contain Supply Chain Compromise"
    action: "contain"
    description: "Apply approved containment measures to prevent further distribution, execution, unauthorized publishing, and downstream compromise. Quarantine affected artifacts, restrict compromised accounts, suspend affected pipeline operations, revoke compromised credentials or signing material where appropriate, and coordinate containment with relevant suppliers."
    expected_result: "The suspected supply chain compromise is contained and further distribution or unauthorized access is restricted."
  - id: "eradicate-supply-chain-threat"
    order: 6
    name: "Eradicate Supply Chain Threat"
    action: "respond"
    description: "Remove malicious components, unauthorized code changes, compromised dependencies, persistence mechanisms, and unauthorized access paths. Rebuild affected development systems and pipelines when integrity cannot be established. Rotate compromised credentials and restore trusted build and signing configurations."
    expected_result: "Confirmed malicious components and identified compromise mechanisms are removed or eliminated through approved rebuild and recovery procedures."
  - id: "restore-and-validate-software-integrity"
    order: 7
    name: "Restore and Validate Software Integrity"
    action: "respond"
    description: "Rebuild, obtain, or deploy affected software using trusted sources and verified dependencies. Validate source code, package versions, build artifacts, digital signatures, deployment configurations, and downstream integrations before restoring production operations."
    expected_result: "Affected software and services are restored using verified components and validated integrity controls."
  - id: "determine-response-outcome"
    order: 8
    name: "Determine Response Outcome"
    action: "document"
    description: "Confirm containment, eradication, software integrity validation, and recovery results. Document affected suppliers, components, systems, incident timeline, root cause, evidence, downstream impact, recovery status, residual risks, and follow-up actions."
    expected_result: "The supply chain incident is assessed, affected software integrity is validated, and the final response outcome is documented."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "Controlled supply chain incident-response exercise using isolated development environments, benign compromised-package simulation artifacts, test repositories, simulated CI/CD events, test identities, artifact integrity checks, dependency inventories, containment, remediation, and trusted software recovery procedures."
---

# Supply Chain Incident Response

## Purpose

This playbook provides a structured incident-response workflow for suspected or confirmed software supply chain and third-party compromise incidents affecting organizational applications, development environments, software dependencies, build systems, deployment pipelines, and external service providers.

A supply chain compromise occurs when an attacker compromises a supplier, software component, development environment, distribution mechanism, or trusted integration to introduce malicious activity into otherwise trusted products or services.

The investigation must establish component provenance, identify affected versions, determine downstream exposure, and verify software integrity before trusted operations resume.

## MITRE ATT&CK

| Technique | Name                                                   | Relevance |
| --------- | ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------- |
| T1195.001 | Compromise Software Dependencies and Development Tools | Relevant when attackers compromise software dependencies, development tools, or related distribution mechanisms.                    |
| T1195.002 | Compromise Software Supply Chain                       | Relevant when malicious modifications are introduced into software through a compromised development or distribution process.       |
| T1195.003 | Compromise Hardware Supply Chain                       | Relevant when hardware components or firmware are compromised before delivery or deployment.                                        |
| T1199     | Trusted Relationship                                   | Relevant when attackers abuse trusted relationships with suppliers, service providers, or partner organizations.                    |
| T1078     | Valid Accounts                                         | Relevant when legitimate developer, supplier, or administrative accounts are compromised or abused.                                 |
| T1059     | Command and Scripting Interpreter                      | Relevant when command interpreters or scripts are used to execute malicious activity within development or deployment environments. |

## Trigger Conditions

Initiate this playbook when:

- A supplier reports a security compromise affecting delivered software or services.
- Malicious or unauthorized modifications are detected in software updates, dependencies, or packages.
- Unauthorized source code changes or suspicious repository activity are identified.
- CI/CD pipelines, build systems, or software signing infrastructure are suspected of compromise.
- Unauthorized package publishing or suspicious artifact distribution is detected.
- Developer, supplier, or service accounts exhibit suspicious authentication or execution activity.
- An SBOM or security advisory identifies a compromised software component.
- Threat intelligence associates a supplier, package, or software component with malicious activity.
- Software artifacts fail integrity or signature verification.
- A supplier incident may expose organizational systems or downstream consumers.

## Scope

The investigation should consider:

- affected suppliers, service providers, and third-party integrations;
- software products, applications, dependencies, and package versions;
- source code repositories, commits, and pull requests;
- developer accounts, privileged identities, and service accounts;
- CI/CD pipelines, build runners, and deployment systems;
- build artifacts, package registries, and artifact repositories;
- software signing certificates, keys, and integrity records;
- SBOMs, dependency manifests, and lockfiles;
- container images, base images, and infrastructure-as-code repositories;
- production systems and applications using affected components;
- software distribution channels and downstream consumers;
- suspicious processes, network connections, and external communications;
- incident timeline, business impact, containment, remediation, and recovery status.

## Investigation Procedure

### Step 1 - Identify Supply Chain Alert

Identify the initial detection and establish the incident context.

Review:

- detection source;
- alert identifier;
- detection timestamp;
- affected supplier;
- software product or service;
- affected package name;
- package version;
- dependency identifier;
- source repository;
- build pipeline identifier;
- artifact repository;
- affected application;
- affected environment;
- supplier notification details;
- related security advisories;
- relevant threat intelligence.

Preserve the original alert and relevant telemetry.

Determine whether the alert represents:

- confirmed malicious software distribution;
- suspected dependency compromise;
- unauthorized source code modification;
- compromised supplier infrastructure;
- suspicious build pipeline activity;
- unauthorized package publication;
- software signing compromise;
- a vulnerable but otherwise uncompromised component;
- an unrelated or false-positive detection.

Distinguish between a software vulnerability and an active supply chain compromise.

A vulnerable dependency does not automatically indicate malicious activity or supplier compromise.

### Step 2 - Analyze Compromised Components

Examine suspicious software components and identify indicators associated with unauthorized modification or malicious behavior.

Review:

- package names and versions;
- package publisher information;
- dependency manifests;
- lockfiles;
- source code changes;
- commit history;
- pull request activity;
- build logs;
- deployment artifacts;
- container image layers;
- software signatures;
- package checksums;
- release metadata;
- installation scripts;
- unexpected network communication;
- suspicious process execution;
- unexpected file creation;
- unauthorized configuration changes.

Compare affected components against:

- previously approved versions;
- trusted upstream repositories;
- verified release artifacts;
- known-good package checksums;
- trusted software signatures;
- vendor security advisories;
- available SBOM records.

Collect relevant indicators:

- package names;
- package versions;
- file hashes;
- repository URLs;
- suspicious commit identifiers;
- artifact identifiers;
- container image digests;
- affected software versions;
- certificate fingerprints;
- IP addresses;
- domains;
- suspicious process names;
- relevant timestamps.

Analyze suspicious artifacts only in approved isolated environments. Do not install or execute suspected malicious packages on production systems.

Determine whether the observed behavior is consistent with malicious modification, unauthorized publishing, legitimate software updates, or an unverified dependency change.

### Step 3 - Investigate Compromise Source

Determine how the supply chain compromise may have occurred.

Review:

- supplier security notifications;
- source code repository access logs;
- developer authentication events;
- privileged account activity;
- suspicious commits and pull requests;
- CI/CD pipeline execution history;
- build runner activity;
- package publishing events;
- artifact repository access;
- software signing operations;
- certificate and key usage;
- third-party integration permissions;
- API token usage;
- service account activity;
- unexpected administrative changes;
- suspicious remote access sessions;
- software update distribution events.

Investigate whether the compromise involved:

- compromised supplier infrastructure;
- compromised developer credentials;
- malicious dependency publication;
- unauthorized source code modifications;
- compromised build systems;
- malicious CI/CD pipeline modifications;
- compromised software signing credentials;
- unauthorized artifact distribution;
- abuse of trusted third-party access;
- compromised package registry accounts;
- malicious software updates.

Correlate repository, identity, build, and deployment events to establish the likely intrusion timeline. Determine whether the compromise originated within the organization, a supplier, or another external dependency provider.

Document the compromise source as confirmed, suspected, or unknown.

### Step 4 - Assess Supply Chain Impact

Determine how far the compromise has propagated and which organizational assets are affected.

Search software inventories, repositories, deployment records, SBOMs, and security telemetry for:

- affected package names;
- compromised dependency versions;
- suspicious artifact hashes;
- affected container image digests;
- unauthorized repository changes;
- suspicious build executions;
- affected deployment versions;
- compromised developer accounts;
- unauthorized signing operations;
- suspicious third-party access;
- applications using affected dependencies;
- production systems executing affected components;
- downstream software consumers;
- supplier-provided services.

Identify:

- affected applications;
- affected software products;
- affected development environments;
- affected CI/CD pipelines;
- affected build runners;
- affected package registries;
- affected artifact repositories;
- affected production systems;
- affected container images;
- affected infrastructure;
- affected suppliers;
- affected third-party integrations;
- potentially affected customers or downstream organizations.

Determine whether affected components were:

- downloaded but never installed;
- installed in development environments;
- included in build artifacts;
- deployed to testing environments;
- deployed to production;
- executed on production systems;
- distributed to downstream consumers.

Determine whether malicious code was executed or whether exposure is limited to the presence of an affected component.

Record systems that cannot be examined because of unavailable telemetry or incomplete software inventories.

### Step 5 - Contain Supply Chain Compromise

Apply approved containment measures to prevent further distribution, execution, unauthorized publishing, and downstream compromise.

Depending on incident severity, consider:

- quarantining confirmed malicious packages;
- blocking affected package versions;
- suspending unauthorized package publishing;
- restricting compromised developer accounts;
- revoking compromised API tokens;
- disabling compromised service accounts;
- restricting access to affected repositories;
- suspending affected CI/CD pipelines;
- isolating compromised build runners;
- quarantining affected build artifacts;
- restricting access to artifact repositories;
- revoking compromised software signing credentials;
- suspending affected deployment operations;
- blocking confirmed malicious indicators;
- restricting suspicious third-party integrations;
- notifying affected suppliers and service providers;
- identifying and notifying downstream consumers where required.

Prioritize protecting:

- source code repositories;
- software signing infrastructure;
- CI/CD systems;
- package registries;
- artifact repositories;
- privileged developer accounts;
- production deployment systems;
- software distribution channels;
- critical business applications.

Preserve forensic evidence before making changes where operationally feasible. Coordinate containment with affected suppliers, development teams, infrastructure teams, and incident-response personnel.

Do not indiscriminately disable all software dependencies or deployment systems without assessing operational impact.

### Step 6 - Eradicate Supply Chain Threat

Remove confirmed malicious components and eliminate the mechanisms used to maintain unauthorized access or distribute compromised software.

Investigate and remediate:

- malicious packages;
- unauthorized source code modifications;
- compromised dependencies;
- malicious build scripts;
- unauthorized CI/CD pipeline changes;
- compromised build runners;
- unauthorized developer accounts;
- compromised API tokens;
- exposed credentials;
- unauthorized repository access;
- compromised signing keys or certificates;
- malicious deployment artifacts;
- unauthorized third-party integrations;
- persistence mechanisms;
- compromised infrastructure configurations.

Perform the following actions where applicable:

- Remove confirmed malicious components from affected environments.
- Replace compromised dependencies with verified trusted versions.
- Revert unauthorized source code modifications.
- Remove malicious pipeline configurations.
- Rebuild compromised development and build environments.
- Rotate compromised developer and service account credentials.
- Revoke exposed API tokens and authentication sessions.
- Replace compromised signing keys or certificates through approved procedures.
- Review repository permissions and branch protection.
- Restore trusted build and deployment configurations.
- Remediate exploited vulnerabilities.
- Review supplier access and third-party permissions.
- Rebuild affected artifacts using trusted sources.
- Verify that unauthorized publishing and access mechanisms have been eliminated.

Do not assume that removing a malicious package is sufficient. If the integrity of a development environment, build runner, or software artifact cannot be established, rebuild it using trusted configurations and verified sources.

Coordinate changes to shared dependencies and signing infrastructure to prevent accidental disruption of legitimate software operations.

### Step 7 - Restore and Validate Software Integrity

Restore affected software and services using verified trusted components and controlled deployment procedures.

Before recovery, verify:

1. The supply chain compromise is contained.
2. Malicious components and unauthorized modifications have been removed.
3. Compromised accounts, credentials, and signing material have been addressed.
4. Affected software versions and their deployment locations have been identified.
5. Development, testing, staging, and production environments using affected components have been assessed.
6. Source code and build environments meet approved integrity requirements.

Recovery and validation:

- Rebuild affected applications using trusted source code.
- Obtain dependencies from verified and approved repositories.
- Validate dependency versions against approved manifests and lockfiles.
- Generate or update SBOM records where available.
- Verify software signatures and artifact checksums.
- Rebuild affected container images from trusted base images.
- Validate CI/CD pipeline configurations and permissions.
- Restore approved repository access controls.
- Validate software signing infrastructure.
- Review third-party integrations and service permissions.
- Deploy verified artifacts through approved release procedures.
- Validate endpoint and application security monitoring.
- Verify application functionality and service availability.
- Monitor restored systems for suspicious behavior.

Confirm that affected artifacts have not been reintroduced through cached packages, internal repositories, container registries, or automated deployment pipelines.

Restore production services according to organizational change management, recovery, and business continuity procedures.

Do not deploy affected software until its integrity and provenance have been sufficiently validated. If supplier integrity cannot be established, obtain a trusted alternative or maintain the affected service in a restricted state until the risk is resolved.

### Step 8 - Determine Response Outcome

Classify the incident as:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

Document the final incident classification, outstanding risks, and required follow-up actions.

## Evidence to Collect

| Evidence     | Description                                                                          |
| ------------ | ------------------------------------------------------------------------------------ |
| Alert        | Detection source, alert ID, severity, timestamp                                      |
| Supplier     | Supplier identity, security notifications, affected products, advisory references    |
| Software     | Product name, version, release information, affected applications                    |
| Dependencies | Package names, versions, manifests, lockfiles, dependency relationships              |
| SBOM         | Component inventory, dependency relationships, affected versions                     |
| Repository   | Repository access logs, commits, pull requests, branch changes                       |
| Developer    | Authentication events, account activity, privileged access                           |
| CI/CD        | Pipeline executions, build logs, runner activity, configuration changes              |
| Artifacts    | Package hashes, artifact identifiers, image digests, release metadata                |
| Signing      | Certificate fingerprints, signing events, key usage, signature verification results  |
| Network      | DNS, proxy, firewall, API, and external communication logs                           |
| Third Party  | Integration permissions, API access, supplier connections, service accounts          |
| Deployment   | Deployment history, affected environments, release identifiers                       |
| Endpoint     | Hostnames, process activity, installed components, EDR telemetry                     |
| Timeline     | Initial compromise, package publication, build, distribution, execution, containment |
| Response     | Quarantine, credential revocation, pipeline restrictions, remediation                |
| Recovery     | Trusted builds, verified dependencies, artifact integrity, deployment validation     |

## Decision Criteria

### Benign

Classify the activity as **benign** when:

- software changes are associated with verified legitimate development or release activity;
- package versions and artifact checksums match approved sources;
- software signatures are valid and trusted;
- repository and pipeline activity is authorized;
- supplier notifications confirm no relevant compromise;
- no evidence of unauthorized modification or malicious execution exists.

Do not classify unexpected dependency changes as benign without verifying their source and operational context.

### Suspicious

Classify the activity as **suspicious** when:

- unexpected package or dependency changes are detected;
- software artifacts contain unexplained modifications;
- repository activity cannot be attributed to authorized developers;
- build pipelines execute unexpected commands;
- supplier security information is incomplete;
- third-party access is unusual or unexplained;
- software signatures or checksums cannot be verified;
- available evidence is insufficient to confirm a compromise.

Continue investigation and assess whether containment is required.

### Malicious

Classify the activity as **malicious** when sufficient evidence indicates:

- a supplier or software component has been compromised;
- malicious code has been introduced into software;
- unauthorized packages have been distributed;
- source code or build pipelines have been maliciously modified;
- compromised developer or supplier accounts have been abused;
- malicious artifacts have been deployed or executed;
- software signing infrastructure has been compromised;
- downstream systems have been affected by malicious components;
- unauthorized access or execution is confirmed through a compromised trusted relationship.

Escalate to the appropriate incident-response process and complete containment, eradication, and recovery activities.

### Inconclusive

Use **inconclusive** when available evidence is insufficient to establish the compromise source, affected components, or downstream impact.

Document:

- evidence collected;
- evidence unavailable;
- affected suppliers that could not be assessed;
- missing repository or CI/CD telemetry;
- incomplete software inventories;
- unavailable SBOM records;
- unverified software artifacts;
- unresolved access paths;
- outstanding containment actions;
- additional investigation requirements.

## Escalation

Escalate the incident immediately when:

- malicious software components or unauthorized modifications are confirmed;
- a critical supplier, software provider, or trusted integration is compromised;
- affected components are deployed or executed in production;
- source code repositories, CI/CD pipelines, or software signing infrastructure are compromised;
- privileged developer or supplier accounts are compromised;
- malicious artifacts have been distributed to customers or downstream organizations;
- multiple applications, production systems, or business services are affected;
- sensitive information may have been accessed or exfiltrated;
- software integrity cannot be established;
- critical business operations are disrupted.

Coordinate incident response activities with SOC, incident response, software engineering, DevSecOps, infrastructure, procurement, legal, privacy, and supplier management teams as appropriate.

Notify affected suppliers and downstream consumers in accordance with contractual obligations, organizational policies, and applicable regulatory requirements.

## Response Guidance

For confirmed supply chain incidents:

1. Preserve relevant alerts, repository logs, build records, package metadata, and forensic evidence.
2. Identify affected suppliers, software products, dependencies, and versions.
3. Determine which environments downloaded, installed, built, distributed, or executed affected components.
4. Investigate source code changes, developer accounts, CI/CD pipelines, and third-party access.
5. Assess downstream exposure and business impact.
6. Quarantine malicious components and restrict unauthorized distribution.
7. Secure compromised accounts, credentials, API tokens, and signing material.
8. Suspend affected build and deployment operations when necessary.
9. Remove malicious components, unauthorized modifications, and identified persistence mechanisms.
10. Rebuild affected software using trusted sources and verified dependencies.
11. Validate source code, software artifacts, signatures, and deployment configurations.
12. Restore affected services through approved recovery and release procedures.
13. Monitor restored environments for recurring malicious activity.
14. Document the incident outcome, affected suppliers, residual risks, and follow-up actions.

Do not rely solely on supplier confirmation to establish software integrity. Independently verify component provenance, artifact integrity, and deployment status using available evidence.

## Related Playbooks

- `playbooks/response/malware-response.md`
- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/vulnerability-exploitation-response.md`
- `playbooks/response/cloud-incident-response.md`
- `playbooks/initial-access/exploit-public-facing-application.md`
- `playbooks/credential-access/credential-access.md`

## Validation

The playbook should be validated through controlled supply chain incident-response exercises using isolated development environments, benign compromised-package simulation artifacts, test repositories, simulated CI/CD events, test identities, and verified software recovery procedures.

Validation should confirm that:

- supply chain alerts can be identified and investigated;
- suspicious packages and dependencies can be analyzed;
- software integrity deviations can be detected;
- source code and repository activity can be investigated;
- CI/CD pipeline activity can be reviewed;
- compromised developer and service accounts can be identified;
- affected dependencies and downstream applications can be identified;
- software distribution can be restricted;
- malicious artifacts can be quarantined;
- compromised credentials and tokens can be secured;
- software signing integrity can be assessed;
- affected components can be removed or replaced;
- trusted software artifacts can be rebuilt;
- package checksums and signatures can be verified;
- restored applications can be validated;
- supplier and downstream impact can be documented;
- residual risks and response outcomes can be recorded.

## Safety

This playbook is intended for defensive security operations, incident response, controlled security exercises, and authorized testing only. Conduct validation in isolated development environments using test repositories and benign simulation artifacts. Never introduce malicious packages into production environments or execute untrusted build scripts on organizational systems.

Preserve source code, package metadata, build logs, artifact hashes, and relevant forensic evidence before performing destructive remediation actions where operationally feasible.
