# Runbook: Azure VM Internet-Exposure Triage

Use when a VM (especially a domain controller) may be reachable from the internet. Run from Azure Cloud Shell. Get written authorization before scanning anything.

## 1. Confirm what's reachable

```bash
# from an external host you control
nmap -Pn -sS --top-ports 1000 --open --reason <public-ip>
nmap -Pn -sS -p- --open --reason <public-ip>       # full TCP sweep
```

## 2. Find the exposure path

```bash
# public IPs attached directly to NICs
az network public-ip list -o table
az network nic show -g <rg> -n <nic> --query "ipConfigurations[].publicIPAddress.id"

# effective rules actually applied to the NIC (NIC + subnet NSGs combined)
az network nic list-effective-nsg -g <rg> -n <nic> -o json

# is the NSG on the NIC, the subnet, or both?
az network nsg show -g <rg> -n <nsg> --query "{nics:networkInterfaces[].id, subnets:subnets[].id}"

# can the internet reach this port? (Network Watcher)
az network watcher test-ip-flow --direction Inbound --protocol TCP \
  --local <private-ip>:3389 --remote <attacker-ip>:50000 --vm <vm> -g <rg>
```

## 3. Close it

```bash
az network nsg rule list -g <rg> --nsg-name <nsg> -o table
az network nsg rule delete -g <rg> --nsg-name <nsg> -n <rule-name>
# Azure's default DenyAllInBound now applies; admin access should go through Bastion or VPN
```

## 4. Prove nothing broke (domain controllers)

```powershell
repadmin /replsummary
dcdiag /test:dns /test:replications
nltest /dsgetdc:<domain>
```

## 5. Find who made the change and when

```bash
az monitor activity-log list --resource-group <rg> --offset 90d \
  --query "[?contains(operationName.value,'securityRules')].{when:eventTimestamp,who:caller,op:operationName.value}" -o table
```

## 6. Prevent it next time

- Azure Policy: deny public IPs on NICs, and deny NSG rules allowing 3389/22 from `*` / `Internet`
- Apply NSGs at the subnet level, not just on individual NICs
- Export the Activity Log to Log Analytics, and turn on VNet flow logs
- Defender for Identity on the DCs
