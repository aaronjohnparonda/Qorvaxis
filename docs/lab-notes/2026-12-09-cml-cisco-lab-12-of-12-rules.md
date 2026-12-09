# 2026-12-09 · Cisco CML lab: real router logs, all 12 detection rules proven

## Goal
Build a Cisco lab on the laptop with Cisco Modeling Labs (CML-Free), connect a real IOS router and switch to Qorvaxis, and prove the three detection rules that need Cisco devices: interface down, config session and critical message. Then back up and audit the router with Qorvaxis Device Config.

Lab: laptop 192.168.7.1 (Qorvaxis, VMware VMnet8) · CML controller 192.168.7.129 · R1 (IOL) 192.168.7.11 · SW1 (IOL-L2) 192.168.7.12.

## 1. Free disk space before installing a big VM
Laptop had 61 GB free. Cleaned up without deleting anything I hadn't reviewed first:
```
Settings → System → Storage → Temporary files            → 8.14 GB
Remove-Item "$env:USERPROFILE\Downloads\ubuntu-26.04.1-live-server-amd64.iso"
Clear-RecycleBin -DriveLetter C -Force
Uninstall: XAMPP, MySQL Shell/Router/Docs/Examples, old Packet Tracer 8.2.2, Apple support apps, games
Get-PSDrive C → Free_GB 84
```
Side findings:
- Dr.Fone and UltData were **orphan entries**: `Test-Path C:\gab_recovery` → False. The uninstaller was gone, so there was nothing on disk to free.
- "Copilot 2.88 GB" was the same number as Edge: it runs on Edge's files, so uninstalling it frees almost nothing.
- The XAMPP uninstaller "hung" with the buttons greyed out. Its window used 0 CPU, and `Stop-Process` said **Access is denied** because the uninstaller runs as Administrator. I saved both VMs (`VBoxManage controlvm … savestate`), killed it from an **Admin** PowerShell and reran `C:\xampp\uninstall.exe`, which finished in a few minutes.

**Learned:** check before you delete (orphans, shared sizes, user data folders). A non-admin process can't stop an admin one.

## 2. Accounts and downloads
- Cisco.com account → CML-Free sign-up form (a separate registration, same email) → completed the Cisco profile (Company **Self**, full address with ZIP). Downloads are blocked until the profile is complete. I did **not** pick a real company from the autocomplete list.
- Downloaded only what VMware needs: `cml2_f_2.11.0-4_amd64-4.ova` (1 GB) + `refplat-20261113-free-iso.zip` (2.6 GB). I skipped the bare-metal ISO and the upgrade package.
- VMware Workstation Pro 26H1u1 (free) from the Broadcom portal: new account → "Free Software Downloads" → trade compliance form → download.
- Installer: "Hyper-V is not detected on the host. Virtual machines will be run using VMware's hypervisor" (good: direct VT-x for nested virtualization).

## 3. Deploying CML, and my CPU mistake
Imported the OVA, then set: 8 GB RAM, VT-x/EPT ticked, refplat ISO on the CD drive, **NAT** network (bridged would have put the lab on the office Wi-Fi).
I lowered CPUs from 4 to 2 to save the laptop. CML refused to start:
```
This system does not have the minimum number of CPUs required (4). … The system will halt.
```
Fix: Halt → Processors 2 × 2 cores = 4 → power on. The next boot looked "stuck" on a purple screen. It wasn't: every service was `[ OK ]` and the wizard just hadn't redrawn. Pressing Enter showed it.
Wizard: EULA → hostname `cml-controller` → `sysadmin` (Linux/Cockpit) + `admin` (web UI) → DHCP → MTU 1500 → services: **OpenSSH on** (port 1122), **AuthRateLimiter on**, PATty and MCP off → grow the disk into lv_root 10 / lv_var 20.5 GiB.
```
Access the CML UI from https://192.168.7.129/
Web console: https://192.168.7.129:9090/
```
Chrome warned "Not secure" because CML uses a **self-signed certificate**. Expected on my own private VM.

**Learned:** read the vendor minimums. They're enforced. Two separate admin accounts (system vs application) is normal least-privilege design. A screen that looks frozen isn't always frozen: check the service status and the CPU before resetting.

## 4. Topology and networking
```
Laptop / Qorvaxis 192.168.7.1  (VMnet8, VMware NAT gateway .2, DHCP .128-.254)
        │
Internet-Bridge  (External Connector = System Bridge, bridge0)
        │ E0/0
       SW1  IOL-L2   Vlan1 192.168.7.12
        │ E0/1 ── E0/0
       R1   IOL      Ethernet0/0 192.168.7.11
```
- **System Bridge** instead of NAT on the external connector, so the routers sit on the same network as my laptop and Qorvaxis can reach them (NAT would hide them).
- Static IPs **below .128**, so they never collide with VMware's DHCP range.
- Day-0 configs pasted into each node's **Config** tab before starting, so there was no console typing: hostname, `clock timezone PHT 8 0`, `enable secret`, `username aaron privilege 15 secret …`, `crypto key generate rsa modulus 2048`, `ip ssh version 2`, `transport input ssh`, `logging host 192.168.7.1`, `archive / log config / notify syslog`.
- Windows Firewall: VMnet8 has no network profile (treated as Public), so I added a narrow rule:
```
New-NetFirewallRule -DisplayName "Qorvaxis Syslog - CML lab" -Direction Inbound -Protocol UDP -LocalPort 514 -RemoteAddress 192.168.7.0/24 -Action Allow -Profile Any
```
Verification:
```
ping 192.168.7.11 → Reply … TTL=255  (0% loss)
ping 192.168.7.12 → Reply … TTL=255
```
**Learned:** TTL is an OS fingerprint (Cisco 255, Windows 128, Linux 64). A firewall rule should allow the smallest scope that works: one port, one source subnet.

## 5. Cisco syslog into Qorvaxis: the last three rules
The first logs never arrived because the Qorvaxis listener was **stopped**. After **Start listening**, 16 messages arrived from R1 and SW1.

| Rule | How I triggered it | Evidence |
|---|---|---|
| **config-session** | `ssh aaron@192.168.7.11` → `configure terminal` … `end` | `%SYS-5-CONFIG_I: Configured from console by aaron on vty0 (192.168.7.1)`. Three sessions were grouped into one alert (×3, dedupe). |
| **interface-down** | `interface Loopback0` → `shutdown` | `%LINEPROTO-5-UPDOWN: Line protocol on Interface Loopback0, changed state to down`. The target field shows Loopback0. |
| **critical-message** | `send log 2 TEST critical alert from Aaron lab` | `%SYS-2-USERLOG_CRIT: … TEST critical alert from Aaron lab` → Medium alert |

I shut **Loopback0**, not Ethernet0/0, on purpose: shutting the interface you manage through cuts your own SSH and log path. I brought it back up afterwards.
Note: `%LINK-3-UPDOWN … changed state to up` shows as ERROR. Cisco tags every LINK-UPDOWN as severity 3, even "up". Read the message, not only the color.

**Learned:** `archive log config` records every command with the user who typed it, which is exactly what change management and incident investigation need.

## 6. Device Config on a real router, and a false positive in my own tool
Added R1 (password login, the host key pinned on first connect). First backup: **hardening 7 / 12**.
Fixed the real failures, then saved:
```
service password-encryption
login block-for 120 attempts 3 within 60
banner motd ^Authorized access only. Activity is monitored.^
ntp server 216.239.35.0          (time.google.com via VMware NAT)
write memory
```
Second backup: **11 / 12**. The diff showed exactly the lines I added.
The last FAIL, "SSH version 2 only", was wrong:
```
show running-config | include ip ssh   → (no "ip ssh version 2" line)
show ip ssh                            → SSH Enabled - version 2.0
```
IOS-XE 17.x removed SSHv1 and hides `ip ssh version 2`. Qorvaxis only read the running-config, so it couldn't know.
**Fix (code):** for Cisco devices, Qorvaxis now also runs `show ip ssh` and stores the answer in the backup as `! Qorvaxis: show ip ssh -> SSH Enabled - version 2.0`. The audit passes when the device reports **2.0**, still fails on **1.99** (v1 and v2 both accepted), and always fails if `ip ssh version 1` is configured. 3 new tests, **74 pass**.
Third backup: **12 / 12**.

**Learned:** a config file isn't always the full truth. Some defaults are hidden. When your tool disagrees with the device, verify on the device itself, then fix the tool and add a test so it stays fixed.

## 7. Remote-control lessons (Chrome Remote Desktop)
- Admin PowerShell accepts input now, because the Remote Access host service runs as SYSTEM. Earlier sessions couldn't type into admin windows (Windows UIPI blocks lower-privilege input).
- VirtualBox VM consoles still capture the mouse and keyboard badly over remote desktop, so I manage VMs over **SSH from PowerShell** and the **CML browser UI** instead.

## Results
- **All 12 of 12 Qorvaxis detection rules proven with real lab data** (9 on Linux/Kali, Dec 7–8 · 3 on Cisco, today).
- Cisco backup, audit and diff proven on a real IOS router: 7 → 11 → **12 / 12**.
- Code: Cisco SSH version is checked live with `show ip ssh` (false positive fixed). 74 tests pass.

## What I learned (interview answers)
- *How would you send a router's logs to a SIEM?* `logging host <collector>`, `logging trap informational`, `service timestamps … localtime`, and allow UDP 514 from the device subnet only.
- *How do you know who changed a router's config?* `archive log config` + `notify syslog`, which logs each command with the user. `%SYS-5-CONFIG_I` shows the user, the line (vty) and the source IP.
- *Why didn't you shut the interface you were testing on?* You'd cut your own management and logging path. Test on a loopback or an unused port.
- *What does TTL=255 in a ping tell you?* It's probably a Cisco device. Default TTLs fingerprint operating systems.
- *Tell me about a false positive you fixed.* My audit flagged "SSH v1 possible" on an IOS-XE router whose config hides the v2 line. I confirmed with `show ip ssh`, changed the tool to read the device's live answer, and added tests for the 2.0 / 1.99 / v1 cases.
- *Why NAT vs bridge in a lab?* NAT hides devices behind one address, which is safe but unreachable. A bridge puts them on the real segment, which is reachable but exposed. I bridged only into a private VMware network, never onto the office Wi-Fi.
