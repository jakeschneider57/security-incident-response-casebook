# Security & Incident Response Casebook

Real incident response, threat hunting, vulnerability management, and EDR deployment work from my role as a Tier 3 Engineer at a managed service provider. The MSP supports a multi-tenant client base of about 1,000 managed devices.

Each case is written up as **context → problem → root cause → what I did → outcome → takeaway**. Reusable procedures sit in `runbooks/`, `templates/`, and `scripts/`.

> **Confidentiality:** client names, people, hostnames, IP addresses, and tenant IDs are removed, and client details are generalized. Findings a client had not yet fixed are deliberately left out. Scripts were rewritten for publication and are **read-only** unless stated otherwise.

## Cases

| Case | Focus | Key result |
|---|---|---|
| [Password spray on an internet-exposed Azure domain controller](cases/01-azure-dc-password-spray.md) | IR · Azure network security | Proved direct RDP exposure from evidence and closed it the same day |
| [Ransomware response on a physical server](cases/02-ransomware-response.md) | IR · recovery | Contained 1 server + 2 workstations, rebuilt, hardened the environment |
| [Domain-controller log hunt for a suspected compromise](cases/03-dc-log-threat-hunt.md) | Threat hunting · Windows forensics | Confirmed the on-prem window was clean; found that a noisy service account had cut log retention to ~20 hours |
| [Defender for Endpoint rollout alongside default-deny allowlisting](cases/04-mde-rollout-with-threatlocker.md) | EDR deployment · GPO | GPO-based onboarding for a ~70-workstation domain, alongside ThreatLocker |
| [Tenable vulnerability remediation at scale](cases/05-tenable-remediation-at-scale.md) | Vulnerability management · PowerShell | 1,548 findings triaged; one script fixes 12 vulnerability categories per host |
| [Email security gateway onboarding & spoofing](cases/06-email-gateway-and-dmarc.md) | Email security · DNS | Fixed relay-denied mail flow; stopped spoofing with DMARC |
| [Outbound NDR forensics](cases/07-ndr-forensics.md) | Mail-flow analysis | Separated Microsoft-side from recipient-side bounces and avoided a pointless vendor ticket |

## Reusable material

| Item | What it is |
|---|---|
| [`runbooks/azure-exposure-triage.md`](runbooks/azure-exposure-triage.md) | Azure CLI steps to find and close an internet-exposed VM |
| [`runbooks/dc-forensics-event-ids.md`](runbooks/dc-forensics-event-ids.md) | Event-ID checklist for hunting on domain controllers |
| [`runbooks/ransomware-first-hour.md`](runbooks/ransomware-first-hour.md) | Priority order for ransomware on a physical server |
| [`templates/incident-report-template.md`](templates/incident-report-template.md) | The 12-section incident report structure I use for client leadership |
| [`scripts/Get-FailedLogonSources.ps1`](scripts/Get-FailedLogonSources.ps1) | Summarizes Event 4625 by source IP, account, and logon type (read-only) |
| [`scripts/Export-SecurityLogEvidence.ps1`](scripts/Export-SecurityLogEvidence.ps1) | Exports event logs with hashes so the evidence is preserved before analysis |
| [`scripts/Test-MdeOnboarding.ps1`](scripts/Test-MdeOnboarding.ps1) | One-shot Defender for Endpoint onboarding health check (read-only) |

## Skills shown

Incident response · Windows event forensics (4624/4625/4648/4662/4768/4769/4776) · Azure NSG / Network Watcher / Azure CLI · nmap · Microsoft Defender for Endpoint · ThreatLocker · Group Policy · Tenable/Nessus (VPR/EPSS) · PowerShell (2.0–5.1) · NinjaOne RMM · Hornetsecurity / Proofpoint · SPF / DKIM / DMARC · Exchange Online message trace

## Related repos

- [endpoint-security-operations](https://github.com/jakeschneider57/endpoint-security-operations): hardening, application control, alert triage
- [ai-voice-booking-agent](https://github.com/jakeschneider57/ai-voice-booking-agent): LLM prompt-injection defense and misuse detection

---
Jacob Schneider · B.S. Cybersecurity Analytics and Operations (Penn State) · CompTIA Security+ · [LinkedIn](https://www.linkedin.com/in/jake-schneider57/)
