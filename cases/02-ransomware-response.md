# Ransomware Response on a Physical Server

**Context:** An MSP-managed manufacturing client. The main file/application server was encrypted, and business operations stopped. Role: first responder, analysis, and remediation.

## Scope

- **1 server encrypted:** the main on-prem server (an HPE ProLiant with iLO out-of-band management).
- **2 workstations compromised.**
- **Every other device on the network inspected:** no signs of compromise.

## What I did

1. **Identified it.** Recognized the ransomware family from the ransom note and console evidence, and recorded the hardware and firmware state.
2. **Contained it.** Isolated the affected systems from the network, including the server's **out-of-band management (iLO) interface**, which is easy to overlook.
3. **Preserved evidence before wiping.** Took a forensic image first, so the root-cause investigation could continue after the rebuild.
4. **Recovery decision.** Confirmed no public decryptor existed for this family. Planned restores from **a point before the attacker's typical dwell time**, not just "last night", because files restored from after the break-in could already be compromised.
5. **Checked the backups were trustworthy.** Flagged the risk that the attacker had stolen backup-server credentials, since some backup products have had vulnerabilities that expose stored credentials.
6. **Reviewed the MSP's own tools.** This ransomware family is known to abuse remote-management tools (RMM, remote access), so I assessed how far those tools could have spread it and defined which credentials had to be reset.
7. **Rebuilt** the client's infrastructure.
8. **Traced the attack** through RMM logs and Windows event logs.
9. **Hardened the environment** afterward:
   - stronger MFA
   - reworked backups
   - ThreatLocker application allowlisting
   - Hornetsecurity email filtering
   - an iLO firmware update

## Takeaways

- Out-of-band management interfaces are part of the attack surface. Isolate them along with the host.
- Image first, wipe second. A rebuild without evidence means you never learn how they got in.
- Restore points should be chosen by dwell time, not by convenience.
- Your own remote-management tooling is a lateral-movement path: plan for it.

See [`runbooks/ransomware-first-hour.md`](../runbooks/ransomware-first-hour.md).
