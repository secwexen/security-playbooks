---
id: "token-theft-session-hijacking-response"
name: "Token Theft and Session Hijacking Response"
category: "response"
status: "active"
version: "1.0.0"
author: "Secwexen"
created_at: "2026-12-04T09:18:00Z"
updated_at: "2026-12-04T09:18:00Z"
description: "Respond to suspected or confirmed theft, replay, or unauthorized use of authentication tokens, session cookies, and application sessions."
objective: "Contain unauthorized session access, determine the scope and impact of token compromise, invalidate affected authentication material, restore trusted sessions, and verify recovery."
severity: "critical"
tactic: "response"
mitre_attack:
  - "T1528"
  - "T1539"
  - "T1550.004"
  - "T1550.001"
triggers:
  - "An access token or refresh token is suspected to be stolen or exposed."
  - "A session cookie is observed being used from an unexpected device or location."
  - "Authentication activity indicates possible token replay or session hijacking."
  - "An identity provider reports suspicious session or token activity."
  - "A user reports unexpected authenticated sessions or unauthorized application access."
  - "An endpoint or browser investigation identifies exposed authentication material."
  - "Threat hunting identifies suspicious token usage across applications or services."
prerequisites:
  - "Access to identity provider authentication and audit logs."
  - "Access to application and session activity logs."
  - "Access to endpoint and browser security telemetry where available."
  - "Authorized capability to revoke sessions, refresh tokens, and application grants."
  - "Authorized capability to restrict affected identities and application access."
  - "Coordination with identity, application, cloud, and endpoint administrators."
tags:
  - "token-theft"
  - "session-hijacking"
  - "session-replay"
  - "identity"
  - "authentication"
  - "oauth"
references:
  - "https://attack.mitre.org/techniques/T1528/"
  - "https://attack.mitre.org/techniques/T1539/"
  - "https://attack.mitre.org/techniques/T1550/004/"
  - "https://attack.mitre.org/techniques/T1550/001/"
steps:
  - id: "identify-validate-session-compromise"
    order: 1
    name: "Identify and Validate Session Compromise"
    action: "investigate"
    description: "Validate the suspected token or session compromise and identify affected identities, applications, and authentication contexts."
    expected_result: "The suspected session compromise is assessed and affected identities and sessions are identified."
  - id: "contain-unauthorized-sessions"
    order: 2
    name: "Contain Unauthorized Sessions"
    action: "contain"
    description: "Restrict affected identities and revoke compromised sessions and authentication material through supported administrative controls."
    expected_result: "Unauthorized session access is restricted and containment effectiveness is verified."
  - id: "investigate-token-and-session-activity"
    order: 3
    name: "Investigate Token and Session Activity"
    action: "analyze"
    description: "Examine token issuance, authentication events, session activity, device context, and potential replay indicators."
    expected_result: "The token and session activity timeline is documented."
  - id: "determine-compromise-scope"
    order: 4
    name: "Determine Compromise Scope"
    action: "analyze"
    description: "Identify affected applications, services, resources, permissions, and data accessible through compromised sessions."
    expected_result: "The scope and potential impact of unauthorized session access are defined."
  - id: "investigate-related-activity"
    order: 5
    name: "Investigate Related Activity"
    action: "hunt"
    description: "Search for token theft, browser compromise, endpoint malware, unauthorized OAuth grants, and related identity activity."
    expected_result: "Related compromise activity and additional affected sessions are identified or reasonably ruled out."
  - id: "eradicate-session-persistence"
    order: 6
    name: "Eradicate Session Persistence"
    action: "remediate"
    description: "Address the source of token exposure, unauthorized application access, compromised authentication material, and related persistence mechanisms."
    expected_result: "Identified compromise paths and unauthorized session persistence mechanisms are addressed."
  - id: "restore-and-validate-trusted-access"
    order: 7
    name: "Restore and Validate Trusted Access"
    action: "recover"
    description: "Re-establish authentication under trusted conditions and verify that affected applications and services no longer accept compromised session material."
    expected_result: "Trusted access is restored and recovery validation confirms that unauthorized sessions remain invalid."
  - id: "document-investigation-outcome"
    order: 8
    name: "Document Investigation Outcome"
    action: "document"
    description: "Record the timeline, evidence, affected identities, containment actions, recovery results, and remaining risks."
    expected_result: "The incident has a documented outcome and follow-up monitoring plan."
validation:
  validated: false
  required: true
  last_validated: null
  scenario: "token-theft-session-hijacking"
---

# Token Theft and Session Hijacking Response

## Purpose

This playbook provides a structured response to suspected or confirmed theft, replay, or unauthorized use of authentication tokens and application sessions.

Token theft and session hijacking may allow an attacker to access applications and services without repeating the original authentication process. Compromised authentication material may include access tokens, refresh tokens, session cookies, browser session identifiers, and application authentication credentials.

The response must establish the scope of unauthorized access, contain affected sessions, address the source of compromise, and verify that recovered identities and applications operate under trusted authentication conditions.

## MITRE ATT&CK

| Technique | Name                           | Relevance                                                                        |
| --------- | ------------------------------ | -------------------------------------------------------------------------------- |
| T1528     | Steal Application Access Token | Relevant when an attacker obtains an application access token.                   |
| T1539     | Steal Web Session Cookie       | Relevant when an attacker obtains and reuses a valid web session cookie.         |
| T1550.004 | Web Session Cookie             | Relevant when stolen web session cookies are used to authenticate.               |
| T1550.001 | Application Access Token       | Relevant when stolen application access tokens are used for unauthorized access. |

## Trigger Conditions

Start this playbook when one or more of the following conditions are observed:

- An access token or refresh token is suspected to be exposed or stolen.
- A session cookie is used from an unexpected device, browser, or network location.
- Authentication telemetry indicates possible token replay.
- An identity provider reports suspicious session creation or token usage.
- A user reports unexpected authenticated sessions or unauthorized application access.
- Browser or endpoint telemetry identifies suspicious access to session storage.
- An application reports unusual API access associated with an existing authenticated session.
- A token or session identifier is found in an exposed repository, log, configuration file, or other unauthorized location.
- Threat hunting identifies suspicious reuse of authentication material across devices or services.

## Scope

The investigation should consider:

- affected user, service, or application identities;
- access tokens, refresh tokens, session cookies, and session identifiers;
- identity provider and authentication platform involved;
- affected browsers, endpoints, and devices;
- token issuance, expiration, renewal, and revocation events;
- application sessions and connected services;
- OAuth grants, delegated permissions, and application roles;
- source IP addresses, network locations, device identifiers, and browser context;
- resources and data accessed through affected sessions;
- privileged operations performed during unauthorized access;
- related credential compromise, phishing, malware, and endpoint activity;
- persistence mechanisms and alternative authentication paths.

## Investigation Procedure

### Step 1 - Identify and Validate Session Compromise

Identify the original alert or report and determine:

- the affected identity;
- the suspected token or session type;
- the identity provider and application involved;
- the first observed suspicious event;
- the source of the alert;
- whether the session remains active;
- whether the activity is confirmed, suspected, or potentially benign;
- whether the activity is associated with a known device or approved network;
- whether the session behavior is consistent with the user's normal activity.

Determine whether the suspected activity involves access token theft, refresh token theft, session cookie theft, token replay, or unauthorized session creation.

Preserve the original alert context and relevant authentication evidence before making administrative changes, where operationally feasible.

### Step 2 - Contain Unauthorized Sessions

Immediately assess and restrict unauthorized access associated with the affected identity and applications.

Apply appropriate containment actions:

- revoke affected sessions through supported identity provider controls;
- invalidate compromised refresh tokens where supported;
- revoke exposed access tokens through supported resource or identity provider mechanisms;
- terminate affected application sessions;
- restrict the compromised identity where necessary;
- revoke unauthorized OAuth grants and application permissions;
- restrict suspicious application access and API activity;
- isolate affected endpoints when browser or endpoint compromise is suspected;
- restrict unauthorized remote access paths;
- coordinate containment with identity and application owners.

After applying containment controls, verify that:

1. Identified unauthorized sessions are terminated or restricted.
2. Refresh tokens and other renewable authentication material are invalidated where supported.
3. Connected applications and services no longer accept compromised credentials or revoked session material according to their supported validation mechanisms.
4. Unauthorized application grants and access permissions have been addressed.
5. Alternative unauthorized authentication paths have been investigated.
6. Required identity, endpoint, and application monitoring remains operational.

Do not assume that revoking a refresh token immediately invalidates every previously issued access token. Verify revocation behavior according to the identity provider and resource service capabilities.

Preserve relevant authentication and audit evidence before performing actions that may affect its availability, unless immediate containment is necessary to prevent ongoing unauthorized access.

### Step 3 - Investigate Token and Session Activity

Review available identity provider and application telemetry.

Examine:

- token issuance and renewal timestamps;
- token type, issuer, audience, and relevant scopes;
- authentication and session creation events;
- refresh token usage and renewal activity;
- session identifiers and cookie-related telemetry where available;
- source IP addresses and network locations;
- device identifiers and browser context;
- user-agent changes and unusual client behavior;
- authentication strength and MFA outcomes;
- application access and API activity;
- session termination and revocation events;
- unusual concurrent sessions;
- access from unexpected devices or network sources.

Do not collect or reproduce raw token values or session cookies in investigation reports. Record relevant identifiers or securely protected evidence references according to organizational evidence-handling procedures.

### Step 4 - Determine Compromise Scope

Determine:

- which identities and sessions were affected;
- which applications and services accepted the compromised authentication material;
- whether access tokens were used against additional resources;
- whether refresh tokens enabled continued session access;
- which API endpoints or application functions were accessed;
- whether privileged operations were performed;
- whether sensitive information was viewed, exported, modified, or deleted;
- whether additional accounts or applications were affected;
- whether unauthorized OAuth permissions or application grants were created;
- whether the incident affected cloud, SaaS, or internal applications.

Establish the earliest known unauthorized activity and the latest confirmed use of compromised session material.

Assess confidentiality, integrity, and availability impact.

### Step 5 - Investigate Related Activity

Search for:

- phishing and session theft activity;
- malicious browser extensions;
- suspicious browser processes or injected scripts;
- endpoint malware and credential theft;
- exposed tokens in source code, configuration files, logs, or repositories;
- unauthorized OAuth applications and consent grants;
- suspicious API calls and application activity;
- unusual authentication and session creation;
- unauthorized privilege or role changes;
- mailbox rules and cloud configuration changes;
- lateral movement and access to additional services;
- suspicious access from the same device, IP address, or network source.

Correlate identity provider, application, endpoint, proxy, VPN, and cloud audit telemetry where available.

Determine whether the compromised session was used to establish additional persistence or access paths.

### Step 6 - Eradicate Session Persistence

Address the source of token or session compromise.

Investigate and remediate:

- compromised endpoints and browsers;
- malicious browser extensions and unauthorized browser components;
- exposed access and refresh tokens;
- compromised application credentials and client secrets;
- unauthorized OAuth grants and application permissions;
- compromised user and service account credentials;
- unauthorized authentication methods;
- malicious applications and service principals;
- suspicious session persistence mechanisms;
- compromised device trust and authentication registrations;
- identified vulnerabilities or configuration weaknesses that enabled the compromise.

Where endpoint compromise is suspected, perform approved endpoint investigation and remediation. Rebuild affected systems when integrity cannot be established.

Rotate exposed application secrets and credentials through approved procedures.

Address previously issued authentication material according to the identity provider and resource service revocation capabilities.

Before recovery, verify that:

1. The identified source of token or session exposure has been addressed.
2. Unauthorized application grants and permissions have been removed.
3. Compromised credentials and application secrets have been rotated where required.
4. Affected endpoints and browsers have been remediated or rebuilt where necessary.
5. Unauthorized authentication methods and persistence mechanisms have been removed.
6. Relevant identity and application audit logging remains operational.

### Step 7 - Restore and Validate Trusted Access

Restore access only after containment and remediation requirements have been satisfied.

Apply appropriate recovery actions:

- establish new authenticated sessions through trusted authentication flows;
- require reauthentication where appropriate;
- verify user and device identity;
- restore application access using approved permissions;
- re-establish legitimate OAuth integrations after review;
- confirm that privileged access follows approved controls;
- verify that endpoint and browser security controls are operational.

Before restoring normal operations, verify:

1. Identified compromised sessions and authentication material have been addressed.
2. Previously issued access tokens have been handled according to supported revocation capabilities and residual validity has been assessed.
3. Refresh tokens and renewable session material have been invalidated where supported.
4. Connected applications and services reject revoked or unauthorized authentication material according to their supported validation mechanisms.
5. Unauthorized permissions, application grants, and access paths have been removed.
6. Affected identities and endpoints meet approved security requirements.
7. Identity provider, application, and endpoint monitoring remain operational.
8. No related unauthorized session activity remains.
9. Recovery actions and required approvals have been documented.

Monitor restored identities, applications, and endpoints for recurring suspicious authentication, token renewal, session creation, and unauthorized API activity.

Do not restore normal application access until authorized personnel confirm that recovery requirements have been satisfied.

### Step 8 - Document Investigation Outcome

Classify the activity as one of the following:

- **Benign**
- **Suspicious**
- **Malicious**
- **Inconclusive**

## Evidence to Collect

| Evidence         | Description                                                                               |
| ---------------- | ----------------------------------------------------------------------------------------- |
| Alert            | Detection source, alert ID, severity, and timestamp.                                      |
| Identity         | Username, account type, role, and identity provider.                                      |
| Token Metadata   | Token type, issuer, audience, scopes, issuance, and expiration metadata where available.  |
| Session Activity | Session creation, renewal, termination, and revocation events.                            |
| Authentication   | Sign-in events, MFA outcomes, authentication method, and device context.                  |
| Network          | Source IP, VPN, proxy, ASN, and relevant network telemetry.                               |
| Endpoint         | Hostname, EDR alerts, browser activity, and malware telemetry.                            |
| Application      | Application access, API activity, permissions, and audit events.                          |
| OAuth Grants     | Application consent, delegated permissions, and application roles.                        |
| Timeline         | Initial suspected compromise, unauthorized activity, containment, and recovery.           |
| Data Access      | Records, files, or resources accessed or modified through affected sessions.              |
| Revocation       | Session termination, refresh token revocation, and access-token handling results.         |
| Persistence      | Unauthorized applications, grants, authentication methods, and configuration changes.     |
| Remediation      | Endpoint recovery, credential rotation, permission removal, and session re-establishment. |
| Recovery         | Validation results, approvals, and post-recovery monitoring.                              |

Never store raw access tokens, refresh tokens, session cookies, or reusable authentication secrets in ordinary incident notes or unsecured evidence repositories.

## Decision Criteria

### Benign

Classify the activity as benign when:

- the session is associated with a known and approved device;
- authentication and application activity are consistent with expected behavior;
- no unauthorized token use or session replay is identified;
- session creation and renewal events are explained by legitimate application behavior;
- no unauthorized permissions, application grants, or access changes are observed.

Document the evidence supporting the benign classification.

### Suspicious

Classify the activity as suspicious when:

- authentication or session behavior is unusual but not confirmed malicious;
- a session is observed from an unexpected device or network;
- token renewal or application access patterns require additional investigation;
- endpoint or browser telemetry is incomplete;
- potential session replay cannot yet be ruled out.

Continue investigation and apply appropriate containment based on risk.

### Malicious

Classify the activity as malicious when sufficient evidence supports:

- confirmed theft or unauthorized use of authentication tokens;
- confirmed session cookie theft or replay;
- unauthorized access through an existing authenticated session;
- malicious application access or unauthorized API activity;
- unauthorized privilege changes or application permission grants;
- data access or modification associated with compromised sessions;
- persistence through unauthorized authentication or application mechanisms.

Escalate immediately to the appropriate incident-response workflow.

### Inconclusive

Use inconclusive when available evidence is insufficient to determine whether token or session compromise occurred.

Document:

- collected authentication and application evidence;
- unavailable or incomplete telemetry;
- unresolved token or session activity;
- revocation limitations;
- additional investigation requirements;
- continued monitoring requirements.

## Escalation

Escalate the investigation when:

- privileged or administrative identities are involved;
- cloud identity or enterprise-wide application access is affected;
- multiple identities or applications are impacted;
- token replay or session hijacking is confirmed;
- sensitive or regulated data may have been accessed;
- application credentials or service identities are compromised;
- revocation limitations prevent reliable containment;
- a wider intrusion involving phishing, malware, or persistence is suspected.

Coordinate with identity, cloud, application, endpoint, legal, privacy, and incident-response personnel as required.

## Response Guidance

For confirmed token theft or session hijacking:

1. Restrict affected identities and unauthorized application access.
2. Preserve relevant authentication and application evidence.
3. Revoke compromised sessions and refresh tokens through supported controls.
4. Address previously issued access tokens according to their revocation and expiration behavior.
5. Investigate the source of token or session exposure.
6. Remediate compromised endpoints, browsers, and applications where necessary.
7. Remove unauthorized OAuth grants and application permissions.
8. Restore trusted sessions only after recovery validation.
9. Monitor for recurring token renewal, session replay, and unauthorized application access.
10. Document revocation limitations, residual risks, and final response actions.

Do not assume that password reset alone invalidates all existing sessions or previously issued tokens.

Do not consider containment successful solely because an identity provider reports that a session has been revoked. Validate the effect across relevant applications and resource services.

## Related Playbooks

- `playbooks/response/credential-compromise-response.md`
- `playbooks/response/account-compromise-response.md`
- `playbooks/response/malicious-oauth-app-consent-response.md`
- `playbooks/response/isolate-host-response.md`
- `playbooks/response/data-exfiltration-response.md`

## Validation

The playbook should be validated against representative token theft, session replay, and session hijacking scenarios using controlled security exercises and available identity provider and application telemetry.

Validation should confirm that:

- affected identities and sessions are identified;
- compromised sessions are restricted through supported controls;
- refresh token and access token revocation behavior is understood;
- connected applications and services are checked for residual unauthorized access;
- the source of token or session exposure is investigated;
- unauthorized permissions and persistence mechanisms are addressed;
- trusted access is restored only after verification;
- evidence and recovery decisions are documented.

## Safety

This playbook is intended for defensive security operations, controlled security testing, and authorized investigations only.

Session revocation, token invalidation, identity restriction, and application access changes must follow organizational approval and incident-response procedures.

Do not expose, reproduce, or store reusable authentication tokens, session cookies, or secrets in unsecured investigation records.

Consider application availability and business impact when restricting shared service identities or terminating sessions used by critical services.
