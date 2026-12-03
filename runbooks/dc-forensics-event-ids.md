# Runbook: Domain-Controller Threat-Hunt Event IDs

**Step 0:** preserve the evidence first ([`Export-SecurityLogEvidence.ps1`](../scripts/Export-SecurityLogEvidence.ps1)). Then check the log's **real time span**: oldest event vs newest event.

| Event | Meaning | What to look for |
|---|---|---|
| 4624 | Successful logon | Logon type distribution. Type 10 (RDP) and type 3 from unexpected sources. Logons outside working hours. |
| 4625 | Failed logon | Source IP and account clusters (spraying = many accounts from one IP; brute force = one account, many tries) |
| 4776 | NTLM credential validation | Failures and their codes (`0xC0000064` user doesn't exist, `0xC000006A` bad password) |
| 4648 | Logon with explicit credentials | `runas`-style use, possible lateral movement |
| 4672 | Special privileges assigned | Admin logons. Correlate with 4624. |
| 4768 / 4769 | Kerberos TGT / service ticket | **Encryption type**: RC4 (`0x17`) where AES is expected suggests Kerberoasting |
| 4662 | Directory object operation | Replication rights (DCSync). **Check whether it's the directory-sync account first.** |
| 4720 / 4728 / 4732 / 4756 | Account created / added to a privileged group | Unexpected accounts or group changes |
| 1102 | Audit log cleared | Always investigate |
| RdpCoreTS 131 / TerminalServices 21–25 | RDP connection and session | Source IPs of RDP sessions |

## Sanity checks

- **Is the log big enough?** A chatty service account (an LDAP bind every few seconds) can shrink "7 days" down to hours.
- **Check audit policy:** `auditpol /get /category:*`. An event that isn't audited won't show up, and that doesn't prove nothing happened.
- **Check the cloud side too** when the trigger was email or identity related: inbox rules, unified audit log, MFA method changes, sign-in logs.
