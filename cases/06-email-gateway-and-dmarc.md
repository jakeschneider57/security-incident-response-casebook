# Email Security Gateway Onboarding & Domain Spoofing

**Context:** Several M365 tenants being put behind a third-party email security gateway (Hornetsecurity / Proofpoint). Clients included an aviation company, a small business with two domains in separate tenants, a business whose domain was being spoofed, and a biotech client's secondary domain.

## Problems and root causes

| Symptom | Root cause |
|---|---|
| `554 5.7.1 Relay access denied` after onboarding | The auto-provisioned inbound connector held the **wrong IP ranges** (another region's and another customer's) |
| External mail bypassing the gateway, then hitting the connector IP restriction | The connector's enterprise app had **never been given admin consent**, and the **old Microsoft MX record (priority 0) was still live** |
| Spoofed mail arriving as the client's own domain | No DMARC enforcement, and SPF/DKIM not aligned |
| DKIM signing failing on a secondary domain | DKIM CNAME **missing an underscore** and set to **Proxied** in Cloudflare |

## What I did

1. **Full onboarding:** connected the tenant (OAuth), set hybrid mode, swapped the MX records, configured archiving and continuity, and set the destination server.
2. **Fixed the connector IP list:** contacted vendor support and rebuilt the inbound connector from **vendor-confirmed regional ranges**.
3. **Fixed the bypass:** triggered admin consent for the connector app and removed the stale Microsoft MX. Documented the lesson: *remove the Microsoft MX at or before connector install*.
4. **Fixed authentication:**
   - added the gateway to SPF
   - published the gateway's DKIM selectors
   - DMARC `p=quarantine` with relaxed alignment on the spoofed domain
   - corrected the Cloudflare DKIM record (underscore added, DNS-only instead of Proxied)
5. Delivered a configuration report for the two-domain client.

## Outcome

Filtered mail flow restored at the onboarding clients, and the spoofing stopped by DMARC enforcement.

## Takeaways

- Never trust auto-provisioned connector IP lists. Check them against vendor documentation.
- During a gateway cutover, a stale MX record is an open side door.
- Cloudflare's proxy (orange cloud) breaks CNAME-based DKIM.
