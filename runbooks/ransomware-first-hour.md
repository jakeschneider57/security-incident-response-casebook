# Runbook: Ransomware on a Physical Server

Priority order for the first hours. Adjust to the client's IR plan and any insurance or legal requirements.

1. **Don't power off yet.** Memory may hold keys or evidence. Isolate the network instead.
2. **Isolate everything:**
   - every data NIC
   - **the out-of-band management port (iLO / iDRAC / IPMI)**
   - VPN and remote-access sessions to the host
3. **Identify the family:** ransom note, file extensions, then check public decryptor projects.
4. **Scope it:** check every other endpoint (EDR, RMM, logs) and separate *encrypted*, *compromised*, and *clean*.
5. **Image before you wipe.** Take a forensic image of the affected disks.
6. **Assume credentials are stolen:**
   - backup-server credentials (some backup products have had flaws that expose stored credentials)
   - domain admin and service accounts
   - RMM and remote-access tool accounts (some ransomware groups abuse these to spread)
7. **Check the backups are trustworthy:** pick a restore point **before the likely dwell time**, scan restored data, and confirm the backups themselves weren't changed.
8. **Rebuild clean.** Patch firmware, including the out-of-band controller.
9. **Find the entry point:** RMM logs, Windows event logs, firewall/VPN logs, email.
10. **Harden afterward:**
    - MFA everywhere
    - immutable or offline backups
    - application allowlisting
    - email filtering
    - least-privilege RMM access
11. **Write the report:** timeline, root cause, what was restored, what changed.
