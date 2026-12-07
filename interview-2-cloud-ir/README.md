# Interview 2: Automated Cloud Incident Response (Dec 2, 2026)

**Reviewer:** Brother Hamilton (cloud architecture) · **Report:** [INCIDENT-REPORT-IR-002.md](INCIDENT-REPORT-IR-002.md) · **Playbook:** [PB-02](../playbooks/PB-02-compromised-cloud-credentials-and-workload.md)

My AWS account was stuck in activation and the AWS Academy credits ran out, so I rebuilt the same design as Docker containers in GitHub Codespaces ($0). Each container stands in for an AWS service. It detects and contains two attacks automatically.

## How it works

```
attacker ──stolen key──► cloud API ──► audit trail ─┐
                                                    ├─► detector ──finding──► event bus ──► responder
infected server ──beacon──► "internet" ──► flow log ┘   (GuardDuty)          (EventBridge)  (Lambda)
                                                                                 │
                              disable key ◄──────────────────────────────────────┤
                              quarantine + legal hold + evidence + case file ◄───┘
```

| Container (`lab/`) | Plays (AWS) | Code |
|---|---|---|
| `ir-demo-victim` | EC2 web server (key-only SSH) | `app/victim.py` |
| `ir-demo-edge` :8080 | Load balancer (502 when the server is cut off) | `app/edge.py` |
| `ir-demo-cloudapi` :8081 | IAM + API + CloudTrail + console | `app/cloudapi.py`, `app/console.py` |
| `ir-demo-internet` | Internet + DNS/VPC Flow Logs (includes the C2 domain) | `app/internet.py` |
| `ir-demo-detector` | GuardDuty (two rules) | `app/detector.py` |
| `ir-demo-responder` | EventBridge + Lambda (runs PB-02) | `app/eventbus.py`, `app/responder.py` |
| `ir-demo-attacker` | Attacker's laptop | `app/attacker.py` |
| `ir-demo-net` / `ir-quarantine-net` | Security groups: normal / quarantine (no in, no out) | `docker-compose.yml`, `setup.sh` |
| `docker-compose.yml` + `setup.sh` | Terraform (infrastructure as code) | |

## Run it

Codespaces: github.com/codespaces/templates → Blank → upload `lab/` → `cd lab && ./setup.sh`. Then follow the commands in PB-02. `./reset.sh` returns to the start, and `./cleanup.sh --release-hold` deletes everything.

## Evidence the lab produces (deleted by cleanup; captured in the recording and screenshots)

| Item | Meaning |
|---|---|
| `data/logs/dns-flow.jsonl` | Every connection to "the internet", including the C2 domain (VPC Flow / DNS logs) |
| `data/logs/audit-trail.jsonl` | Every API call: who, what, when, source IP, allowed/denied (CloudTrail) |
| `data/logs/findings.jsonl` | Detector output with type and severity (GuardDuty findings) |
| `data/logs/responder.jsonl` | Each responder step: RECEIVED, CONTAINED, PRESERVED, DOCUMENTED (CloudWatch logs) |
| `data/evidence/IR-*/volatile.txt` | Processes and connections captured first (shows `malware.py`) |
| `data/evidence/IR-*/inspect.json` | Server configuration before quarantine |
| `data/evidence/IR-*/filesystem.tar` + SHA-256 | Exported disk image (EBS snapshot) |
| `data/evidence/IR-*/case.json` | Finding, evidence list, hashes, original networks and the restore command |
| `data/evidence/chain-of-custody.jsonl` | Every evidence action with time, actor and hash |

**Time:** estimated 7 h, actual 4 h 41 min.
