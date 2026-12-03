# Outbound NDR Forensics

**Context:** Two M365 tenants with outbound bounces (NDRs) that looked like Microsoft was blocking them.

## Case A: `550 5.7.233` (tenant external-recipient rate limit)

- **Looked like:** Microsoft throttling the tenant for sending too much.
- **Evidence:**
  - `Get-LimitsEnforcementStatus` showed **105** against a **13,428** threshold, with a verdict of *None*
  - a week of message trace showed **1 failure in 168** messages
- **Conclusion:** a transient false positive on Microsoft's side.
- **A second bounce** was a different problem altogether: the **recipient's own gateway** (Trend Micro) rejected it, not Microsoft.
- **Result:** steered the client away from a Microsoft support ticket that wouldn't have fixed anything, and wrote a plain-language explanation for the users.

## Case B: `550 5.7.703` (whole batch failing)

- **Context:** a tenant sending emergency notifications to 90+ carrier email-to-text addresses.
- **Root cause:** one recipient was both in the contact group **and** on the tenant's outbound block list, which failed the **entire** batch.
- **Made worse by:**
  - an SCL 9 spam verdict
  - a **non-breaking space** hidden inside one address
- **Recommendations:** have the carriers allowlist the sender, send in smaller batches, and ideally move to a proper notification platform.

## Method: which layer generated the bounce?

1. Read the NDR: which server generated it, and the enhanced status code.
2. Check tenant limits (`Get-LimitsEnforcementStatus`).
3. Pull a message trace over a wide window and work out the failure *rate*, not just individual failures.
4. Check the Tenant Allow/Block List.
5. Check the recipient-side gateway headers.

## Takeaway

Before escalating to a vendor, work out **whose system said no**.
