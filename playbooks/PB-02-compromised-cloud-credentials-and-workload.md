# PB-02: Compromised Cloud Credentials and Infected Cloud Workload

**Triggers:** a burst of `AccessDenied` calls from one access key, or a workload contacting a known command-and-control (C2) domain.
**Severity:** SEV-2 (key) / SEV-2 or higher (infected workload). **Used in:** [IR-002](../interview-2-cloud-ir/INCIDENT-REPORT-IR-002.md).
**ATT&CK:** T1078.004 Cloud Accounts · T1087.004 / T1580 / T1619 Cloud Discovery · T1071 Application-Layer Protocol (C2).

This playbook runs **automatically** in the lab (`interview-2-cloud-ir/lab`). The detector raises a finding, the event bus delivers it, and the responder acts. The AWS service each piece stands in for is shown in brackets.

## Detection rules [GuardDuty]

| Finding | Rule | Severity |
|---|---|---|
| `Recon:IAMUser/AccessDeniedBurst` | 3 or more denied API calls from one key within 120 s, read from the audit trail [CloudTrail] | 7.5 |
| `Backdoor:Container/C&CActivity.B!DNS` | Any contact with a domain on the threat-intelligence list, read from DNS/flow logs [VPC Flow Logs] | 8.0 |

The responder acts automatically only at **severity 7.0 or higher**. In approval mode (`./mode.sh approve`), it waits for an analyst (`./approve.sh latest`).

## A. Stolen access key

| Step | Action | Why |
|---|---|---|
| Contain | Set the key to **Inactive** [`iam:UpdateAccessKey`] | Stops the attacker instantly. Not deleted, because the key ID ties every audit event to the attacker. |
| Preserve | Keep the audit-trail entries (who, what, when, source IP) | This is the evidence of what the key tried to do |
| Document | Chain-of-custody entry for the key status change | Shows the action was deliberate and recorded |
| Recover | Issue a new key to the real owner, find out how the key leaked (for example, a public GitHub commit), remove the leak, add secret scanning | Closes the root cause |

## B. Infected workload (server)

| Order | Action | AWS equivalent |
|---|---|---|
| 1. Contain | Move it to the quarantine network: no inbound, no outbound, no internet. It keeps running. | Swap in an empty security group, plus a deny-all network ACL to cut open connections |
| 2. Preserve | Legal hold: cleanup refuses to delete it | Termination protection and an "under investigation" tag |
| 3. Preserve | Capture running processes and connections (`volatile.txt`) | SSM Run Command / memory capture |
| 4. Preserve | Snapshot the disk, export it, take a SHA-256 hash | EBS snapshot |
| 5. Document | Case file with the finding, original networks (for restore), evidence list and hashes; chain-of-custody log | Case record in the ticketing system / S3 evidence bucket |
| 6. Recover | Rebuild from a clean image, patched and hardened; never "clean" the infected one | New instance from a hardened AMI |

## Commands (lab)

```bash
./setup.sh                 # build the lab (like terraform apply)
./status.sh                # before/after view
./attacker.sh              # Attack A: stolen key -> detected -> key disabled automatically
./infect.sh                # Attack B: malware calls home -> detected -> server quarantined automatically
./timeline.sh              # merged incident timeline (millisecond timestamps)
cat data/evidence/IR-*/volatile.txt     # processes captured before anything else
./least-privilege.sh       # the responder's key is refused on the admin key
./mode.sh approve | auto   # analyst approval vs. automatic response
./cleanup.sh --release-hold             # delete everything; refuses while a legal hold exists
```

## Guardrails

- **Least privilege:** the responder's key can only change keys of `/ir-demo/` users (`iam:UpdateAccessKey`, `iam:ListAccessKeys` on `user/ir-demo/*`).
- The responder only touches containers labeled `ir-demo.role=workload`.
- **Idempotent:** a duplicate finding about an already-quarantined server is skipped.
- Docker access is effectively root, so the responder is the most protected component. In AWS, it would be a Lambda role scoped to tagged resources.
