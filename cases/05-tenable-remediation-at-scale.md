# Tenable Vulnerability Remediation at Scale

**Context:** A manufacturing client with a mixed Windows fleet (workstations, notebooks, tablets) plus legacy Server 2003 / 2008 R2 hosts running ERP and SQL. Managed in NinjaOne RMM.

## 1. Turn raw scans into an action plan

- Converted two Tenable exports into tracking workbooks:
  - device summary (Critical / High / Total with live `COUNTIFS`)
  - findings grouped by device
  - a flat findings list for filtering
- **Scan 1:** 1,548 findings across 94 hosts.
- **Reconciled against the RMM inventory:**
  - 87 of the 94 scanned hosts were managed in the RMM
  - **7 weren't** (6 appliances and 1 Server 2003 box)
  - **66 RMM devices had never been scanned at all, including 2 domain controllers**
- **Classified every finding by how it could be fixed:**
  - **A:** OS patch (blocked on end-of-life OS)
  - **B:** app update or removal
  - **C:** config or registry change
  - **D:** end-of-life product to remove or replace
- Actionable classes (C → B → D) sort to the top of each device's list.
- **Scan 2:** added VPR and EPSS scores, "NEW since last scan" flags, and a scan-comparison sheet. About 92% of findings could be fixed without an OS upgrade.
- **Corrected my own mistake:** an early classification had put Office plugin findings in the "OS-blocked" bucket. That overstated the unfixable share as 78% when it was really about 35%.

## 2. One script, many fixes

No two machines needed exactly the same fixes, so I built **one detect-and-remediate script** that runs as SYSTEM through the RMM and handles **12 categories** per host:

- WinVerifyTrust (CVE-2013-3900) registry fix
- Defender signatures
- Office Click-to-Run updates
- Foxit removal (resetting Edge as the default PDF handler only where Foxit had been the default)
- Firefox, VLC, and 7-Zip updates
- the Teams bootstrapper
- Paint 3D removal
- .NET flagging
- **SMB Autologon plaintext password** removal
- **SNMP "public" community string** removal

Anything needing a human decision was flagged for manual work instead: VPN client, CAD software, GPU drivers, Log4j JARs.

### PowerShell 2.0 compatibility (Server 2008)

To run on PowerShell 2.0, the script:

- has no `#Requires` line
- checks for newer cmdlets with `Get-Command` before calling them
- uses `-Recurse` on registry deletes
- null-checks paths before `Split-Path`
- builds registry paths by hand, because `PSPath` can be null on 2.0

It ran clean on both Server 2008 hosts.

## 3. Root causes the scanner didn't show

- **Office patch backlog:** about 600 findings across 8+ machines, Office ~24 months behind. A GPO set an **M365 Apps-only update channel** on perpetual-license Office 2019. The update task ran daily, reported success, and installed nothing. I confirmed the same config on three machines, which pointed to one domain GPO rather than per-machine faults. That replaced a wrong "licensing / buy ESU" diagnosis with a no-cost policy fix.
- **Fake risk reduction:** a server's findings suddenly dropped, which turned out to be a **failed credentialed scan**, not real remediation. I flagged it before it was reported to the client as a ~99% improvement.
- **Risks no scanner flags:**
  - a **previous MSP's remote-management agent** still live on the ERP database server
  - two endpoint agents running at once on a notebook
  - an active account belonging to a departed employee

## 4. Legacy servers

For the end-of-life hosts I focused on compensating controls. For example, about 85 Flash findings came down to **one uninstall**. I also identified the ERP database server as the top candidate for modernization.

## Takeaways

- Remediation planning starts with **asset reconciliation**. Unscanned domain controllers are a bigger risk than any single CVE.
- Classify findings by *how they get fixed*, not just by severity.
- Always check that a dramatic drop in findings came from a **credentialed** scan.
