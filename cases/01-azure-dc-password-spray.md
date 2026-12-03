# Password Spray on an Internet-Exposed Azure Domain Controller

**Context:** A professional-services client with three AD domain controllers, one running as an Azure VM. Their perimeter was a Palo Alto firewall with GlobalProtect VPN and a Duo authentication proxy.

## Problem

The client reported **89 failed logons and 25 lockouts** against one domain account, all from an external IP, over about 7.5 hours. They asked two things: block public access to the DC, and tell them what blocking it might break (replication, trusts, remote management).

## Investigation

1. **Got written authorization, then scanned.** First a targeted scan of AD ports, then a full TCP sweep of the DC's public IP:
   `nmap -Pn -sS -p- --open --reason <public-ip>`. **RDP (3389) was open to the internet.**
2. **Set up three competing hypotheses** for how the spray was arriving:
   - (A) the VM was directly exposed
   - (B) a DNAT rule on the Palo Alto forwarded traffic to it
   - (C) a VPN compromise, with the spray coming from inside
3. **Used the source address to decide between them.** Event 4625 records the caller's source address. An Azure instance-level public IP only rewrites the *destination*, so the attacker's real IP survives. If the traffic had come through a VPN pool or the Duo proxy, the event would show *that* address instead. The logged source was the external attacker, and the firewall had no matching NAT rule, which ruled out (B) and (C).
4. **Confirmed the exposure path in Azure.**
   - `az network nic list-effective-nsg` showed the NSG was attached **only to the NIC** ("impacts 0 subnets").
   - That NSG held the portal-default `RDP` rule: priority 300, TCP 3389 from **Any**.
   - The VM had been built about 3 years earlier with an instance-level public IP and that default rule, and had sat exposed ever since.

## Remediation

- Deleted the rule (`az network nsg rule delete ... -n RDP`), so Azure's default `DenyAllInBound` took over.
- Gave the client post-change checks to confirm nothing broke:
  - `nmap -p 3389` from outside, to confirm the port was now closed
  - `repadmin /replsummary`
  - `dcdiag /test:dns /test:replications`
  - `nltest /dsgetdc:<domain>`

## Outcome

- The exposure was closed **the same day**.
- The client's own review found **no successful attacker logons** on any of the three DCs.
- I delivered a 12-section incident report ([template](../templates/incident-report-template.md)) with preventive recommendations:
  - Azure Policy denying public IPs on NICs, and denying Any-source 3389/22
  - Activity Log export to Log Analytics
  - VNet flow logs
  - Microsoft Defender for Identity
  - subnet-level NSGs

## Takeaways

- **Let the evidence decide between hypotheses.** Knowing that a public IP rewrites only the destination turned one log field into proof.
- Portal defaults (an instance public IP plus an "RDP from Any" rule) are a common way cloud DCs end up exposed. Guardrails belong in Azure Policy, not in people remembering.
- See [`runbooks/azure-exposure-triage.md`](../runbooks/azure-exposure-triage.md) and [`scripts/Get-FailedLogonSources.ps1`](../scripts/Get-FailedLogonSources.ps1).
