# Domain-Controller Log Hunt for a Suspected Compromise

**Context:** A small organization with one on-prem DC, a VMware host, and a FortiGate firewall that authenticates users against AD over LDAP. A phishing-linked financial account compromise raised the question: **is the on-prem environment compromised too?**

## What I did

1. **Preserved evidence first.** Exported the DC and host Security logs with `wevtutil epl` before anything else, so later analysis or log rollover couldn't destroy the evidence ([script](../scripts/Export-SecurityLogEvidence.ps1)).
2. **Fixed broken audit queries.** The `auditpol` and event-filter syntax being used was wrong and was returning misleading results.
3. **Analyzed the logs** with PowerShell `Get-WinEvent` and the Python `evtx` library:
   - logon-type distribution (4624), and RDP logons (type 10, plus the TerminalServices/RdpCoreTS logs)
   - failure patterns (4625/4776) by account and source
   - explicit-credential use (4648) and special privileges (4672)
   - Kerberos (4768/4769): **every ticket used AES-256**, with no RC4 downgrade (a common sign of Kerberoasting)
   - **DCSync indicators (4662 replication rights):** tied to the legitimate Entra Connect sync account
   - log clearing (1102): none found
4. **Recommended a parallel cloud review**, since the original compromise was email-linked: M365 inbox rules, the unified audit log, and changes to MFA methods.

## Key finding: the "7-day" log was really ~20 hours

The Security log looked like it covered a week. In practice it held about **20 hours**: the FortiGate's LDAP service account was binding roughly **every 1.7 seconds** and made up about **61% of all events**. That noise pushed older evidence out of the log.

## Outcome

- **No sign of on-prem intrusion** in the window the logs still covered.
- Flagged for follow-up:
  - a stale saved credential producing repeated failures (`0xC0000064`)
  - failed logons against built-in accounts arriving through the firewall's IP
  - the log needs resizing so it actually holds the retention the client expects

## Takeaways

- **Check the log's real time span before concluding anything.** "No evidence" only means something if the log actually covers the period.
- 4662 events with replication rights look like DCSync. Always check whether they belong to the directory-sync account before raising the alarm.

See [`runbooks/dc-forensics-event-ids.md`](../runbooks/dc-forensics-event-ids.md).
