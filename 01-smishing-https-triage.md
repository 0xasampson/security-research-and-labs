# 01 | Smishing & Credential-Harvesting Triage
## Why HTTPS ≠ Trust

**Project Type:** Personal Security Incident Analysis  
**Primary Focus:** SOC Analyst | Tier 1/2 Incident Triage  
**Secondary Focus:** Identity & Access Management (IAM) | Governance, Risk & Compliance (GRC) | Security Engineering

**Incident Outcome:** No credentials entered. No unauthorized account attempts reported by the financial institution.

---

## Table of Contents

1. [Incident Overview](#1-incident-overview)
2. [Observed Indicators](#2-observed-indicators)
3. [Containment & Out-of-Band Verification](#3-containment--out-of-band-verification)
4. [Technical Analysis: HTTPS ≠ Legitimacy](#4-technical-analysis-https--legitimacy)
5. [SOC Tier 1/2 Investigation Workflow](#5-soc-tier-12-investigation-workflow)
6. [Recommended Security Controls](#6-recommended-security-controls)
7. [Security Engineering: Designing Out Human Error](#7-security-engineering-designing-out-human-error)
8. [Security Program Metrics](#8-security-program-metrics)
9. [Key Takeaways](#9-key-takeaways)

---

## 1. Incident Overview

### Trigger & Initial Context

An urgent SMS impersonating a financial institution claimed that an account had been locked and requested immediate reauthentication through an embedded hyperlink.

| Attribute | Observation |
|---|---|
| Attack Vector | SMS-based phishing (Smishing) |
| Impersonation | Financial institution |
| Social Engineering | Urgency, fear, brand impersonation |
| Browser | Safari |
| Device | iPad |
| Interaction | Link opened; no credentials entered |
| Verification | Direct contact with financial institution |

### Social Engineering Techniques Identified

- **Brand impersonation:** Used familiar institutional branding to establish false legitimacy.
- **Urgency:** Created pressure to act immediately.
- **Fear-based messaging:** Suggested potential account restriction to encourage impulsive action.
- **Channel exploitation:** Used SMS, a communication channel commonly associated with legitimate financial alerts.

## 2. Observed Indicators

The suspicious webpage presented several inconsistencies that raised concerns about its legitimacy.

| Indicator | Observation | Assessment |
|---|---|---|
| Visual / UI Drift | Mismatched font sizing, shifted logo positioning, incorrect sign-in banner spacing | Suspicious visual inconsistency |
| Authentication Flow | Expected multi-step authentication sequence and password prompt did not appear | Behavioral anomaly |
| HTTPS | Valid browser security indicator displayed | Encrypted transport, not proof of legitimacy |

**Analyst Note:** The missing authentication sequence raised suspicion but was insufficient to conclusively classify the page as a static credential harvester or rule out an Adversary-in-the-Middle (AiTM) phishing proxy.

## 3. Containment & Out-of-Band Verification

The following actions were taken to prevent further interaction and independently verify account security.

1. **Zero Credential Input:** No username, password, partial account digits, or authentication information was entered.
2. **Interaction Terminated:** Closed the suspicious browser tab and discontinued interaction with the page.
3. **Independent Verification:** Switched to a separate device and manually navigated to the financial institution's official website.
4. **Out-of-Band Confirmation:** Contacted the institution directly through an independently verified phone number.
5. **Account Verification:** The institution reported no unauthorized account attempts.

### Incident Assessment

- No credentials were submitted through the suspicious webpage.
- No further interaction with the suspicious destination occurred.
- The financial institution reported no unauthorized account attempts at the time of inquiry.

**Conclusion:** No credential exposure was identified from the reported interaction.

## 4. Technical Analysis: HTTPS ≠ Legitimacy

A valid Domain-Validated (DV) TLS certificate establishes that a website can provide encrypted communication with the presented domain.

It does not establish that the domain belongs to a legitimate organization.

Threat actors can obtain TLS certificates, including free certificates, for domains they control. Consequently, phishing websites can display HTTPS and a browser padlock while impersonating trusted organizations.

### Static Credential Harvester vs. AiTM

| Characteristic | Static Credential Harvester | AiTM Phishing Proxy |
|---|---|---|
| Primary Objective | Collect submitted credentials | Intercept authentication traffic |
| Authentication Flow | May imitate a legitimate login page | Relays traffic between victim and legitimate service |
| Credential Exposure | Captures submitted information | May capture credentials and authentication tokens |
| Session Risk | Depends on collected information and subsequent activity | Can facilitate session hijacking |
| Detection Considerations | Page behavior, URL, content and reputation | Authentication telemetry, session anomalies and infrastructure analysis |

**Technical Takeaway:** The absence of an expected authentication sequence may indicate suspicious page behavior, but it does not independently establish the underlying phishing architecture.

## 5. SOC Tier 1/2 Investigation Workflow

**Scenario:** Hypothetical SOC investigation workflow if the reported incident entered an organizational security queue.

The investigation would prioritize passive intelligence gathering, controlled enrichment, and correlation with available identity and network telemetry.

### 5.1 Reputation & Passive DNS Analysis

**Tools and Sources:**

- [VirusTotal](https://www.virustotal.com/)
- Passive DNS
- WHOIS / RDAP
- Domain reputation databases

**Investigation Objectives:**

- Review multi-vendor threat-intelligence detections.
- Examine domain age and registration information.
- Identify associated IP addresses and hosting infrastructure.
- Investigate historical DNS resolution patterns.
- Identify potential lookalike domains and typosquatting characteristics.

### 5.2 DNS Resolution

Use approved DNS utilities within an isolated investigation environment.

| Tool | Platform | Investigation Purpose |
|---|---|---|
| `nslookup` | Windows / Linux / macOS | Basic DNS resolution |
| `dig` | Linux / macOS | DNS response, TTL, record types and status |
| `Resolve-DnsName` | Windows PowerShell | DNS record inspection |

**Example Commands:**

```bash
# Basic DNS lookup
nslookup example.com

# Query DNS records
dig example.com

# Query A record
dig example.com A

# Query MX records
dig example.com MX

# Query nameservers
dig example.com NS
```

**Windows PowerShell:**

```powershell
# Resolve domain information
Resolve-DnsName example.com

# Query A records
Resolve-DnsName example.com -Type A

# Query nameservers
Resolve-DnsName example.com -Type NS
```

*Note: `example.com` is a documentation placeholder, not the suspected destination.*

### 5.3 TLS Certificate Analysis

**Investigation Objectives:**

- Inspect certificate issuer and subject.
- Review Subject Alternative Names (SANs).
- Examine certificate validity periods.
- Investigate certificate issuance history through Certificate Transparency (CT) logs.
- Check certificate revocation information through OCSP or CRL where supported.

**Key Distinction:**

A newly issued DV certificate is not inherently malicious. Certificate information becomes more meaningful when correlated with domain registration, DNS history, reputation, and other suspicious indicators.

### 5.4 Post-Click & Identity Telemetry

If the user had interacted with the page, the SOC investigation would review available telemetry.

| Log Source | Investigation Focus |
|---|---|
| SMS Metadata | Sender information and suspicious URL |
| DNS Logs | Suspicious domain resolution |
| Proxy / Web Gateway | Outbound connections and blocked requests |
| Endpoint Telemetry | Browser activity and potential malicious downloads |
| Identity Provider (IdP) | Authentication attempts and session activity |
| MFA Logs | Unexpected prompts and authentication anomalies |

**Potential Indicators:**

- Unfamiliar IP addresses or autonomous system numbers (ASNs).
- Unexpected geographic access patterns.
- User-agent inconsistencies.
- Abnormal authentication failures.
- Unexpected MFA prompts.
- Suspicious session or token activity.

**Investigation Objective:** Determine whether the incident involved exposure to a phishing lure, credential submission, attempted authentication, or potential session compromise.

## 6. Recommended Security Controls

### User & Process Controls

- Establish clear reporting procedures for suspicious SMS messages.
- Discourage authentication through unexpected embedded SMS and email links.
- Encourage users to independently access official applications and bookmarked websites.
- Reinforce out-of-band verification practices.

### Technical & IAM Controls

- Prioritize phishing-resistant MFA using FIDO2/WebAuthn and passkeys.
- Implement DNS-layer filtering and threat-intelligence-based domain blocking.
- Deploy Mobile Threat Defense (MTD) on managed mobile devices where appropriate.
- Monitor authentication patterns for suspicious access and anomalous MFA activity.

### GRC & Security Awareness Controls

Move beyond traditional phishing click-rate measurements.

Track:

- Time from suspicious message delivery to user reporting.
- Percentage of reported phishing messages successfully triaged.
- Phishing-resistant MFA adoption coverage.
- Repeat phishing susceptibility and reporting trends.

## 7. Security Engineering: Designing Out Human Error

Human intuition, such as recognizing visual inconsistencies on an iPad viewport, is a useful detection opportunity but should not be treated as a scalable security control.

The objective is to reduce reliance on individual recognition and implement controls that prevent, detect, and contain the attack.

### 7.1 Preventive Controls

**Origin-Bound Authentication (IAM)**

Deploy FIDO2/WebAuthn authentication and phishing-resistant passkeys.

WebAuthn credentials are bound to the legitimate relying-party origin. This prevents a lookalike phishing domain from successfully requesting authentication using credentials registered to the legitimate domain.

This significantly reduces credential-phishing risk, including many AiTM scenarios. However, it does not eliminate other compromise paths, such as endpoint malware, stolen sessions, or compromised devices.

**Transactional Communication Hardening**

Establish communication policies discouraging embedded authentication links in unexpected SMS and email security alerts.

Direct users to independently open the official application or navigate to the institution's verified website.

**Endpoint & Network Guardrails**

- Implement DNS-layer filtering.
- Evaluate Newly Registered Domain (NRD) detection and blocking policies.
- Deploy Mobile Threat Defense (MTD) on managed devices.
- Apply secure web gateway controls to identify and block known malicious destinations.

### 7.2 Detective Controls

**Certificate Transparency Monitoring**

Monitor CT log streams for newly issued certificates associated with suspicious brand impersonation patterns, including:

- Lookalike domains.
- Homoglyph variations.
- Typosquatting permutations.

Certificate issuance alone should not trigger a malicious classification. Alerts should be enriched with domain age, DNS history, reputation, and other contextual indicators.

**Automated Threat Intelligence Enrichment**

Develop a controlled URL-analysis workflow that routes user-reported URLs and SMS metadata through an approved investigation pipeline.

Potential enrichment sources:

- VirusTotal or an approved threat-intelligence platform.
- Passive DNS.
- Domain registration and WHOIS/RDAP information.
- TLS certificate metadata.
- Certificate Transparency logs.
- DNS reputation and hosting infrastructure information.

> **Data Handling Consideration:** Sensitive URLs containing authentication tokens or confidential information should not be submitted to public analysis platforms without appropriate review.

**Post-Click Telemetry & Identity Correlation**

Correlate DNS and proxy egress events with Identity Provider logs to identify suspicious authentication activity.

Relevant signals:

- Unfamiliar IP addresses or ASNs.
- Unexpected geographic access patterns.
- User-agent inconsistencies.
- Abnormal authentication failures.
- Unexpected MFA prompts.
- Suspicious session or token activity.

The objective is to distinguish simple phishing-page exposure from credential compromise and potential session hijacking.

## 8. Security Program Metrics

Measure the effectiveness of security controls through outcomes rather than implementation alone.

| Metric | Measurement Objective |
|---|---|
| MFA Migration Coverage | Percentage of users enrolled in phishing-resistant MFA |
| Mean Time to Detect (MTTD) | Time between initial observable threat activity and detection |
| Mean Time to Block (MTTB) | Time between threat identification and effective blocking |
| Out-of-Band Reporting Speed | Time between suspicious message delivery and user reporting |
| Phishing Report Rate | Percentage of users who correctly report simulated or actual phishing attempts |
| Threat Enrichment Coverage | Percentage of reported suspicious URLs successfully enriched with available intelligence |

## 9. Key Takeaways

Security awareness is valuable, but sustainable security cannot depend exclusively on users recognizing every malicious interaction.

Effective defense requires layered controls across:

- Identity and Access Management.
- Endpoint Protection.
- Network Security.
- Threat Intelligence.
- Security Awareness.
- Governance, Risk & Compliance.

The goal is not simply to teach users how to recognize phishing.

**It is to design an environment where successful phishing becomes significantly more difficult, detectable, and containable.**

---

## Project Scope & Disclaimer

This repository documents a personal security incident analysis and proposed SOC investigation workflow.

The incident observations and out-of-band verification reflect the reported personal experience. The SOC investigation, threat-intelligence enrichment, and enterprise security controls are proposed analytical workflows and were not represented as completed organizational investigations.

No live malicious infrastructure was accessed or tested as part of this write-up.

All sensitive personal and financial information has been excluded.
