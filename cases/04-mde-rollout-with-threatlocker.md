# Defender for Endpoint Rollout Alongside Default-Deny Allowlisting

**Context:** An on-prem AD workstation domain licensed for ~70 workstations (Defender for Endpoint P2, licensed per user). ThreatLocker already enforced **default-deny** application control. Goal: add EDR for detection, alerting, and process-tree investigation, running **next to** ThreatLocker, not replacing it.

## Prerequisites (before any GPO push)

- **Portal access:** activated Security Administrator through **PIM**. First-time Defender service provisioning needs a Global Admin, so I had one run it once.
- **Licensing check:** the portal showed the Defender for Business experience while the notes said P2. Which one is active changes where policies get configured, so I confirmed it before configuring anything.
- **Portal hardening:** EDR in block mode, Tamper Protection on (separate from ThreatLocker's own tamper protection), email notifications.
- **Alert pipeline:** created a mail-enabled distribution group in on-prem Exchange. Two fixes were needed:
  - the email address policy kept stamping a placeholder domain → `-EmailAddressPolicyEnabled $false`, then set the primary address
  - Microsoft's external alert mail was being rejected → `-RequireSenderAuthenticationEnabled $false`
  - Verified with a test alert.

## Deployment

1. Staged `WindowsDefenderATPOnboardingScript.cmd` through the **local SYSVOL path** on the DC. The NETLOGON share path was read-only even for admins.
2. Created a **GPO Immediate Scheduled Task**: runs as `SYSTEM` with highest privileges.
3. **Piloted** on a single workstation using security filtering on its computer object.
4. **Hit a blocker:** ThreatLocker ringfencing blocked the onboarding script. A manual run from the UNC path also failed with Access Denied, which at first looked like a share-permission problem. It was actually ThreatLocker. Once the block was cleared (hash allow plus Learning Mode), the GPO task ran on the next policy refresh.
5. **ThreatLocker coexistence:** used the built-in Defender application definition with a Permit policy placed at the top of evaluation order.
6. **Widened scope:** security filtering set to *Authenticated Users* at the Workstations OU link. Child OUs are included, and the Servers and QA OUs are excluded by where the GPO is linked. Kept the MS16-072 Read requirement in mind.
7. **Verified:** `sc query sense`, device inventory in the portal, and a detection test.
8. **Monitored the rollout:** ThreatLocker Unified Audit filtered to Execute + Deny events in SYSTEM context.

## Outcome

- The pilot onboarded.
- The alert pipeline was tested end to end.
- The GPO is scoped for the whole fleet, which is rolling out in stages.

## Takeaways

- **"GPO applied" doesn't mean "script ran."** The task runs as the computer account, so *Domain Computers* need Read on **both** the share and NTFS permissions.
- Under default-deny, every new agent needs an explicit, ordered permit first, or it fails silently.

See [`scripts/Test-MdeOnboarding.ps1`](../scripts/Test-MdeOnboarding.ps1).
