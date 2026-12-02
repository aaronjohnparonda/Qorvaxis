# Qorvaxis — Network Security Monitor

**Qorvaxis** (KOR-vax-is) is a Windows desktop app that watches, checks and protects a network: it discovers devices, collects their logs, audits their configuration and raises alerts on suspicious activity.

It is built as a hands-on networking and cybersecurity learning project: every feature is first done by hand in the CLI on a real virtual lab, then automated in Qorvaxis.

*By Aaron Paronda*

## Modules

| Module | What it does | Status |
| --- | --- | --- |
| **Scanner** | Ping sweep + ARP to find live hosts, TCP connect checks on 15 common ports, reverse DNS, and a device inventory that flags devices never seen before | ✅ Working (Phase 1) |
| **Logs** | Syslog server on UDP 514: collects, colors and searches messages from routers, switches and servers | 🔜 Phase 2 (preview screen) |
| **Device Config** | Logs into Cisco devices over SSH, backs up `show run`, shows what changed, and audits it against a hardening checklist | 🔜 Phase 3 (preview screen) |
| **Alerts** | Detection rules for port scans, SSH brute force, new devices and ARP changes, with evidence and a recommended response | 🔜 Phase 4 (preview screen) |

## Safety first

Qorvaxis only scans freely inside its **safe scope**: this PC (`127.0.0.0/8`) and the home lab (`10.20.0.0/16`). Anything else asks you to confirm that you own the network or have written permission to scan it.

Scanning networks you don't own or aren't authorized to test can break company policy or the law. Never scan a school, office or public network without written permission.

## Requirements

- Windows 10 or 11
- [.NET 10 SDK](https://dotnet.microsoft.com/download) (included with Visual Studio 2026)
- Visual Studio with the **.NET desktop development** workload, or VS Code with the C# Dev Kit

## Run it

```powershell
dotnet build
dotnet run --project src/Qorvaxis.App
```

Or open `Qorvaxis.sln` in Visual Studio, set **Qorvaxis.App** as the startup project and press **F5**.

Run the unit tests:

```powershell
dotnet test
```

## Project structure

```
Qorvaxis.sln
├── src/
│   ├── Qorvaxis.App/      WPF desktop app (MVVM: Views, ViewModels, Themes)
│   └── Qorvaxis.Core/     Networking logic, no UI: CIDR math, scanner, ARP, inventory
├── tests/
│   └── Qorvaxis.Core.Tests/   xUnit tests for the core logic
└── docs/
    └── lab-notes/         Command output, screenshots and write-ups from the lab
```

The device inventory is stored at `%LOCALAPPDATA%\Qorvaxis\known-devices.json`.

## Lab

Qorvaxis is tested against a virtual lab network running on one 16 GB laptop: Ubuntu Server, Cisco IOS routers and switches (Cisco Modeling Labs), a pfSense firewall and a Kali Linux attacker, all on `10.20.0.0/16`.

| Segment | Network | Purpose |
| --- | --- | --- |
| VLAN 10 Users | 10.20.10.0/24 | Client machines |
| VLAN 20 Servers | 10.20.20.0/24 | Ubuntu Server (web, SSH) |
| VLAN 99 Management | 10.20.99.0/24 | Router/switch management, Qorvaxis host |
| Attacker | 10.20.66.0/24 | Kali Linux |
