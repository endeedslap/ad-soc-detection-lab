# 🛡️ Active Directory Detection Lab with Splunk

**A home-lab SOC project where I build a small AD environment, attack it, investigate the activity, and document the detections like a client engagement.**

I built this lab to practice the day-to-day work of a security analyst: triaging alerts, investigating suspicious activity, tracing an incident back to its source, and writing it all up in a way someone else can follow. It's a four-VM environment — a domain controller, a Windows 10 endpoint, a Splunk server, and a Kali attacker — and I ran real attacks against it to generate the telemetry I'd investigate.


---

## 🎯 Objective

Build a realistic mini-network, generate real attacker telemetry against it, and practice the full analyst workflow: **detect → triage → investigate → attribute → document → recommend remediation.** Everything below is what I actually ran and what I actually found.

---

## 🧱 Lab Architecture

```
                        ┌──────────────────────────────────────┐
                        │        VirtualBox NAT Network        │
                        │         192.168.10.0/24              │
                        │        Gateway: 192.168.10.1         │
                        └──────────────────────────────────────┘
                                      │
              ┌───────────────────────┼───────────────────────┐
              │                       │                       │
    ┌─────────┴─────────┐  ┌─────────┴─────────┐  ┌─────────┴─────────┐
    │   Windows Server  │  │    Windows 10     │  │    Ubuntu Server  │
    │     ADDC01        │  │    TARGET-PC      │  │     Splunk        │
    │  192.168.10.7     │  │  192.168.10.100   │  │  192.168.10.10    │
    │  DC · DNS · AD DS │  │  Domain-joined    │  │  Splunk Enterprise│
    │ Sysmon + Splunk UF│  │ Sysmon + Splunk UF│  │  Indexer/Search   │
    └───────────────────┘  └───────────────────┘  └─────────▲─────────┘
              │                    │                       │
              │                    │     logs forwarded    │
              └────────────────────┴───────────────────────┘
   
```

| Host | Role | Telemetry |
|---|---|---|
| **ADDC01** | Domain Controller (AD DS, DNS) | Sysmon + Splunk UF |
| **TARGET-PC** | Windows 10 domain-joined endpoint (RDP enabled as the attack surface) | Sysmon + Splunk UF |
| **Splunk** | Ubuntu — Splunk Enterprise, indexer/search head | — |
| **Kali** | Attacker box | — |

> 📸 `![Network Diagram](images/network-diagram.png)`

---

## 🛠️ Tools Used

- **VirtualBox** — hypervisor, NAT network `192.168.10.1/24`
- **Active Directory Domain Services** — domain, users, domain join
- **Sysmon** — endpoint telemetry (Olaf Hartong config)
- **Splunk Enterprise + Universal Forwarder** — log collection, search, detection
- **Crowbar** — RDP brute-force simulation
- **Atomic Red Team** — MITRE ATT&CK-mapped attack simulation
- **MITRE ATT&CK** — technique mapping

---

## ⚙️ Environment Build (summary)

1. Created a VirtualBox NAT network `ADProject` (`192.168.10.1/24`) and attached all four VMs.
2. Promoted the Windows Server to a domain controller and created a test user (`tsmith`).
3. Joined TARGET-PC to the domain, enabled RDP (deliberately — it's the attack surface I wanted to test), installed Sysmon.
4. Installed Splunk Enterprise on Ubuntu and Splunk Universal Forwarder + Sysmon on ADDC01 and TARGET-PC. Confirmed both hosts (`ADDC01`, `TARGET-PC`) were reporting.
5. Configured Kali (`192.168.10.250`) with Crowbar and a small `password.txt` wordlist.

> 📸 `![Splunk hosts](images/splunk-hosts.png)`

---

## 🔍 Investigation 1 — Suspicious RDP Logon Activity

**Scenario:** An attacker on the network attempts to brute-force RDP credentials for a domain user.

```bash
crowbar -b rdp -s 192.168.100.x/32 -u tsmith -C password.txt -n 1
```

The attack succeeded — I gave the test account a deliberately weak password so I'd get a complete attack chain to investigate.

### Triage

```spl
index=endpoint tsmith
```

23 events for `tsmith`: **20 × EventCode 4625** (failed logon) followed by **1 × EventCode 4624** (successful logon).

> 📸 `![Event code breakdown](images/eventcodes.png)`

**Assessment:** 20 failures in a tight window immediately followed by a success is the classic brute-force signature. If this were a client environment, this is the pattern I'd escalate on.

**Event ID reference:**
- `4625` — An account failed to log on
- `4624` — An account was successfully logged on

### Attribution

```spl
index=endpoint tsmith EventCode=4625
```

Scrolling the results, the source host shows up as **Kali** — I can trace the failed logons back to the attacker's IP.

> 📸 `![Kali source in Splunk](images/kali-source.png)`

**Outcome:** Detected, attributed, and documented. From here the response would be: lock the account, reset credentials, notify the account owner, and review RDP exposure.

---

## 🔍 Investigation 2 — Local Account Creation (T1136.001)

**Scenario:** An adversary creates a local account for persistence.

Installed Atomic Red Team on TARGET-PC:

```powershell
Set-ExecutionPolicy Bypass CurrentUser
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics -Force
```

Then ran:

```powershell
Invoke-AtomicTest T1136.001
```

The test creates a user called `NewLocalUser`. Detected with:

```spl
index=endpoint host="TARGET-PC" NewLocalUser
```

> 📸 `![NewLocalUser detected](images/newlocaluser.png)`

**Outcome:** New local account creation caught in Splunk. In a client environment I'd verify whether the account was authorized, check who created it, and confirm the account is disabled if it wasn't.

---

## 🔍 Investigation 3 — PowerShell Execution (T1059.001)

**Scenario:** An adversary abuses PowerShell.

```powershell
Invoke-AtomicTest T1059.001
```

This one was noisy — **Microsoft Defender flagged part of the test in real time**, which was useful to observe. The telemetry I focused on was PowerShell executing with the `-noprofile` flag:

```spl
index=endpoint host="TARGET-PC" powershell noprofile
```

> 📸 `![PowerShell -noprofile](images/powershell-noprofile.png)`

**Outcome:** Detected. The interesting question here isn't just "did we see it" — it's whether the **block** was logged and alerted, not just prevented. That distinction matters for detection coverage.

---

## 📊 Detection Summary

| Activity | ATT&CK | Detection | Status |
|---|---|---|---|
| RDP brute force | T1110 | 20× 4625 → 1× 4624, source attributed to Kali | ✅ Detected |
| Local account creation | T1136.001 | `NewLocalUser` account creation event | ✅ Detected |
| PowerShell execution | T1059.001 | `powershell -noprofile` command line | ✅ Detected (Defender also blocked part of test) |

---

## 📋 Runbook — Brute-Force Detection

*Written as if for a client environment.*

**Trigger:** ≥ 5 Event ID 4625 for a single account within 5 minutes.

| Step | Action |
|---|---|
| 1. Confirm | Query `index=endpoint <account>` for 4625 count and timeframe |
| 2. Check success | Look for 4624 following the failures — did the attacker get in? |
| 3. Attribute | Identify source IP/host from the 4625 events |
| 4. Identify owner | Confirm who the account belongs to |
| 5. Escalate | If 4624 followed: treat as compromise — lock account, reset password, notify client contact |
| 6. Remediate | Enforce passphrase policy, account lockout threshold, MFA on RDP, review RDP exposure to internet |
| 7. Document | Record timeline, source, affected account, and actions taken |

> 📸 `![Detection query](images/detection-query.png)`

---

## 🔎 Findings & Recommendations

Framed as risk findings — the kind of thing that would go into a client report.

| Finding | Risk | Recommendation |
|---|---|---|
| Weak user password cracked in ~21 attempts | Credential compromise via brute force | Enforce passphrase policy; block common passwords |
| RDP exposed and reachable | Primary attack surface for credential attacks | Restrict RDP to VPN/allowlist; require MFA |
| No observed lockout on repeated failures | Unlimited brute-force attempts possible | Configure account lockout threshold and observation window |
| Time zone drift on monitored hosts | Breaks log correlation and timeline accuracy | Standardize timezone/NTP before onboarding any host |

---

## 💡 What I Learned

- **Time zones first — this is an evidence-integrity issue, not a nitpick.** Wrong time zones silently poison the SIEM. I'd verify this before onboarding any client environment.
- **Brute force is clean to detect *if* the events are centralized.** 20 failed logons followed by a success is high signal. The hard part is making sure 4625 is actually being collected.
- **Atomic Red Team is the fastest way to validate detection coverage.** Map a technique, run the test, check whether your query caught it. Some worked immediately; some needed tuning.
- **Attribution is what turns an alert into an investigation.** Detecting the brute force is half the job; tying it to a source IP is the other half.
- **Prevention vs. detection logging are different questions.** Defender blocking T1059.001 is good — but I still want to know whether the block generated an alert.
- **Write it down while it's fresh.** The runbook above is what I'd want handed to me if I were on shift.

---

## 🚀 What I'd Do Next

- **Microsoft 365 / Entra ID sign-in detection** — apply the same 4625→4624 logic to Entra sign-in logs and MFA fatigue patterns
- Splunk alerting + Slack/email notification on 4625 spikes
- SOAR automation (Shuffle) to auto-disable an account on detection
- Expand Atomic Red Team coverage (credential dumping, lateral movement)
- Build a dashboard for logon anomalies and new-account creation
- Add Intune / Defender exposure to the lab environment

---

Architecture inspired by @MyDFIR
