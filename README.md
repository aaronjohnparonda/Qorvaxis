# Qorvaxis — Network Security Monitor

**Qorvaxis** (KOR-vax-is) is a Windows desktop app that watches, checks and protects a network. It discovers devices, collects their logs, backs up and audits their configuration, and raises alerts on suspicious activity, with the evidence and the recommended response.

It's built as a hands-on networking and cybersecurity learning project: every screen has a short "how it works" explanation, and every feature maps to real NOC and SOC work.

*By Aaron Paronda*

## Modules

| Module | What it does | Networking / security concepts |
| --- | --- | --- |
| **Scanner** | Ping sweep + ARP to find live hosts, TCP connect checks on 15 common ports, reverse DNS, and a device inventory that flags new devices and IP-to-MAC changes | ICMP, ARP, TCP handshake, ports, asset inventory, scan scope |
| **Logs** | Syslog server on UDP 514: parses Linux, RFC 5424 and Cisco messages, live feed with severity filters and search, daily archive, demo attack generator | Syslog, facilities and severities, UDP, NTP/timestamps |
| **Device Config** | Connects to Cisco IOS devices and Linux servers over SSH, backs up the configuration, shows what changed, and audits it against a hardening checklist (12 Cisco checks, 9 Linux SSH checks) | SSH, host keys (TOFU), config management, CIS-style hardening |
| **Alerts** | Detection rules on logs, scans and configs, triaged like a SOC: Open → Acknowledged → Resolved / False positive | SIEM correlation, MITRE ATT&CK, incident response |

### Detection rules

| Rule | Severity | Source | ATT&CK |
| --- | --- | --- | --- |
| SSH brute force (≥5 failed logins from one IP in 60 s) | High | Linux sshd, Cisco SEC_LOGIN | T1110 |
| Successful login after ≥3 failures (10 min) | High | Linux sshd, Cisco SEC_LOGIN | T1078 |
| Port scan (≥10 blocked ports from one IP in 60 s) | Medium | Cisco ACL logs, UFW/iptables | T1046 |
| IP address answering from a new MAC | High | Scanner | T1557.002 |
| New unknown device | Low | Scanner | T1200 |
| Risky service exposed (Telnet, FTP, SMB, NetBIOS, RDP) | Medium | Scanner | T1021 |
| SSH host key changed | High | Device Config | T1557 |
| Configuration changed since last backup | Medium | Device Config | — |
| Failed hardening checks | Low | Device Config | — |
| Interface down, config session, severity 0–2 messages | Low / Medium | Logs | — |

## Security built in

- **Safe scan scope:** scans freely only this PC (`127.0.0.0/8`) and the home lab (`10.20.0.0/16`). Anything else requires confirming you own the network or have written permission.
- **Encrypted credentials:** device passwords are encrypted with Windows DPAPI, so only your Windows account on this PC can decrypt them.
- **SSH host key pinning:** the first connection trusts and saves the device's key. A changed key stops the connection before the password is sent.
- **Untrusted input handling:** syslog packets are size-capped and sanitized; malformed messages can't crash the app.
- **Audit trail:** every scan, backup, listener start/stop and alert decision is logged to `audit.log`.

## Requirements

- Windows 10 or 11
- [.NET 10 SDK](https://dotnet.microsoft.com/download) (included with Visual Studio 2026)

## Run it

```powershell
dotnet run --project src/Qorvaxis.App
```

Or open `Qorvaxis.sln` in Visual Studio, set **Qorvaxis.App** as the startup project, and press **F5**.

### Try everything in 2 minutes (no lab needed)

1. **Scanner:** scan `127.0.0.1`.
2. **Logs:** press **Start listening** (allow the Windows Firewall prompt on private networks, or cancel it at the office: local testing still works), then **Run demo attack**.
3. **Alerts:** four alerts appear (SSH brute force, login after failures, port scan, interface down). Open one and walk through the evidence and response.

### Build a single .exe

```powershell
./publish.ps1
```

Output: `publish\win-x64\Qorvaxis.exe`, self-contained, so it runs on any 64-bit Windows PC without installing .NET.

### Tests

```powershell
dotnet test
```

## Where data is stored

Everything lives in `%LOCALAPPDATA%\Qorvaxis`:

| File / folder | Contents |
| --- | --- |
| `known-devices.json` | Device inventory (Scanner baseline) |
| `alerts.json` | Alerts and their status |
| `devices.json` | Managed devices (passwords DPAPI-encrypted) |
| `backups\` | Configuration backups, one folder per device |
| `logs\syslog-yyyyMMdd.log` | Every syslog message received |
| `audit.log` | Qorvaxis's own activity log |
| `settings.json` | Syslog port, start-on-launch, last scan target |

## Project structure

```
Qorvaxis.sln
├── src/
│   ├── Qorvaxis.App/      WPF desktop app (MVVM: Views, ViewModels, Themes)
│   ├── Qorvaxis.Core/     All networking and security logic, no UI, no packages
│   │   ├── Networking/    CIDR math, scan scope, ARP
│   │   ├── Scanning/      Host scanner, port catalog
│   │   ├── Inventory/     Known devices, MAC change detection
│   │   ├── Logging/       Syslog parser, UDP listener, archive
│   │   ├── Devices/       Device store, DPAPI secrets, backups, diff, hardening audit
│   │   ├── Detection/     Alert engine (detection rules)
│   │   └── Common/        Paths, settings, audit log
│   └── Qorvaxis.Ssh/      SSH connector (SSH.NET)
├── tests/
│   └── Qorvaxis.Core.Tests/   xUnit tests (parser, rules, audit, diff, scanner, inventory)
└── docs/
    ├── guides/            Step-by-step lab guides
    └── lab-notes/         Evidence and write-ups from the lab
```

## Lab

Qorvaxis is tested against a virtual lab on one 16 GB laptop: Ubuntu Server, Cisco IOS routers and switches, a pfSense firewall and a Kali Linux attacker, all on `10.20.0.0/16`. Start with [docs/guides/phase-0-ubuntu-server-lab.md](docs/guides/phase-0-ubuntu-server-lab.md).

| Segment | Network | Purpose |
| --- | --- | --- |
| VLAN 10 Users | 10.20.10.0/24 | Client machines |
| VLAN 20 Servers | 10.20.20.0/24 | Ubuntu Server (web, SSH) |
| VLAN 99 Management | 10.20.99.0/24 | Router/switch management, Qorvaxis host |
| Attacker | 10.20.66.0/24 | Kali Linux |
