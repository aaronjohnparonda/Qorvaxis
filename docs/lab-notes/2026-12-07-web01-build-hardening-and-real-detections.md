# 2026-12-07 · web01: build, hardening and the first real detections

## Goal
Build the lab server (web01), connect it to the host-only lab network, then use every Qorvaxis module against it with real traffic: scan it, back it up, harden it to 9/9, forward its logs, attack it, and catch an intruder device.

Lab at the end of the day:

| Host | IP | MAC | Role |
| --- | --- | --- | --- |
| Laptop (Windows, runs Qorvaxis) | 10.20.20.1 | 0A:00:27:00:00:28 | Admin workstation + syslog server |
| web01 (Ubuntu Server 26.04.1 LTS) | 10.20.20.10 | 08:00:27:AE:37:CD | Server being protected |
| kali | 10.20.20.66 | 08:00:27:84:DB:AF | "Intruder" |

Network: VirtualBox host-only 10.20.20.0/24, no DHCP. web01 also has a NAT card (10.0.2.15) for updates only.

## 1. VM wouldn't start: `VERR_INTNET_FLT_IF_NOT_FOUND`
web01 aborted with *Failed to open/create the internal network 'HostInterfaceNetworking-VirtualBox Host-Only Ethernet Adapter'*.

Investigation (PowerShell, read-only first):
```
Get-NetAdapter | Format-Table Name, InterfaceDescription, Status
→ Ethernet 4  VirtualBox Host-Only Ethernet Adapter  Up        (has 10.20.20.1)
→ Ethernet 2  VirtualBox Host-Only Ethernet Adapter  Disabled  (old ghost)
VBoxManage list hostonlyifs                   → one adapter, 10.20.20.1, correct
VBoxManage showvminfo web01 --machinereadable → nic1=nat, nic2=hostonly (correct)
Get-NetAdapterBinding -Name "Ethernet 4"      → oracle_VBoxNetLwf  True
```
Cause: two adapters with the same name (a ghost from an earlier install) and a stale filter-driver binding.
Fix: uninstalled the ghost in Device Manager (Show hidden devices), then as admin:
```
Disable-NetAdapterBinding -Name "Ethernet 4" -ComponentID oracle_VBoxNetLwf
Enable-NetAdapterBinding  -Name "Ethernet 4" -ComponentID oracle_VBoxNetLwf
Restart-NetAdapter -Name "Ethernet 4"
# restart VirtualBox and its hidden service VBoxSVC, then:
VBoxManage startvm web01   → VM "web01" has been successfully started.
```
**Learned:** "configured correctly" and "working" are different. Compare what each layer believes (VirtualBox, the VM, the Windows driver), and remember that hidden background services keep old state.

## 2. Installing and addressing web01
- The installer had **Install OpenSSH server unticked**: caught on review, ticked.
- Static IP with netplan, `/etc/netplan/60-lab.yaml`:
```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      addresses: [10.20.20.10/24]
```
  First attempt had `version:2` (no space). nano's syntax colors showed it: the key wasn't highlighted.
- Checks: `ip a show enp0s8` → `inet 10.20.20.10/24`; from Windows `ping 10.20.20.10` → TTL=64 (Linux).
- SSH host key recorded at first boot: ED25519 `SHA256:tc1jvTdS54sDRdfcl+e0FdRF4iktQqdjn7/20SlQL88`. Verified it matched on the first `ssh` and in Qorvaxis.

## 3. First real scan: predict, then verify
Before scanning, `ss -tulpn` on web01 showed only SSH listening on `0.0.0.0:22` (everything else on 127.x).
Qorvaxis scan of 10.20.20.0/24 (64.7 s): 10.20.20.10 → **22 only**, MAC matched `ip a`. Prediction confirmed.

## 4. Risky-service alerts on my own laptop, and the vantage-point lesson
Qorvaxis flagged 139 (NetBIOS) and 445 (SMB) on 10.20.20.1.
- Removed file sharing from the lab adapter only: `Disable-NetAdapterBinding -Name "Ethernet 4" -ComponentID ms_server`.
- Re-scanned from the laptop: still "open". Reason: **scanning your own IP never leaves the machine and bypasses its firewall.**
- Verified from web01, the attacker's point of view:
```
nc -zv -w 2 10.20.20.1 445   → timed out
nc -zv -w 2 10.20.20.1 139   → timed out
nc -zv -w 2 10.20.20.1 135   → timed out
```
  succeeded = open · refused = closed · **timed out = filtered by a firewall**.
**Learned:** where you scan from changes what you see. Verify exposure from another host. (Qorvaxis now marks self-scans and explains this; see the code changes below.)

## 5. Hardening SSH from 2/9 to 9/9
Qorvaxis Device Config backed up web01 over SSH and scored **2/9**.
Banner + drop-in file (named `10-` so it beats Ubuntu's `50-cloud-init.conf`; sshd uses the first value it reads):
```
/etc/issue.net: Authorized access only. Activity on this system is monitored and logged.
/etc/ssh/sshd_config.d/10-hardening.conf:
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
Banner /etc/issue.net
AllowUsers aaron
```
Result **8/9**. "What changed" showed the 9 added lines, and a **config-changed** alert fired for my own (approved) change.

### Incident: I took SSH down
Typo `AloowUsers`, then `systemctl restart ssh` ran even though `sshd -t` had already reported the error → ssh.service failed.
Recovery through the VirtualBox console (out-of-band access):
- An orphaned nano from the dropped session held a lock (PID 2409).
- A second typo (`AlllowUsers`) was fixed with an exact replacement: `sudo sed -i '8s/.*/AllowUsers aaron/' …`.
- `sshd -t` then needed `/run/sshd`, which only exists while the service runs: `sudo mkdir -p /run/sshd`.
- `sudo sshd -t && sudo systemctl restart ssh` → active (running).
**Learned:** never restart without validating; `&&` makes the restart depend on the test. Always keep an out-of-band way in.

### Moving to SSH keys safely (9/9)
Order matters, so I never lock out myself or my monitoring tool:
1. `ssh-keygen -t ed25519 -C "aaron-laptop"` (with a passphrase).
2. Installed the public key: `type …id_ed25519.pub | ssh aaron@10.20.20.10 "mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"`.
3. Tested key login: prompt changed to *Enter passphrase for key*.
4. Switched Qorvaxis Device Config to **SSH key** login (new feature, v1.1) and confirmed a backup worked.
5. Only then: `PasswordAuthentication no` + `KbdInteractiveAuthentication no`, validated, restarted.
6. Verified both paths: `ssh -o PubkeyAuthentication=no …` → *Permission denied (publickey)*; key login works.

Qorvaxis: **9/9**. Snapshot `hardened` taken.

## 6. Central logging and a real brute-force attack
- Windows Firewall, least privilege: `New-NetFirewallRule … -Protocol UDP -LocalPort 514 -RemoteAddress 10.20.20.0/24 -Action Allow`.
- web01: `/etc/rsyslog.d/90-qorvaxis.conf` = `auth,authpriv.* @10.20.20.1:514`, validated with `rsyslogd -N1`, then a `logger` test message arrived in Qorvaxis. So did every `sudo` session: admin actions are now audited off-box.

### Detection engineering
On a key-only server, attacks never produce `Failed password` lines. They look like:
```
sshd-session: Invalid user attacker3 from 10.20.20.1 port 59279
sshd-session: Connection reset by invalid user attacker3 10.20.20.1 port 59279 [preauth]
```
The old rule would have missed the attack completely. I extended it to `Invalid user`, `not allowed because`, `Connection closed by authenticating user … [preauth]` and `Failed publickey`, and made it count one attempt once even when sshd logs it on two lines (de-duplicated by source IP + port).

Attack (8 fake users, like a bot):
```
1..8 | ForEach-Object { ssh -o BatchMode=yes -o ConnectTimeout=3 "attacker$_@10.20.20.10" exit }
```
Qorvaxis: **HIGH · SSH brute force against web01 · T1110 · 8 failed logins** (exactly 8, not 16).
Then a real key login from the same PC → **Successful login after repeated failures · T1078**.
Triage: **benign true positive** (authorized test). The alert said "the password may have been guessed", which can't be true for a key login on different usernames, so the rule was tuned (see below).

## 7. Catching an intruder device (Kali)
- Kali on the host-only network had no IPv4 (no DHCP). Its MAC was readable from its IPv6 link-local address (EUI-64): `fe80::a00:27ff:fe84:dbaf` → `08:00:27:84:db:af`.
- `ip addr add` worked for a few seconds, then NetworkManager reset the interface after DHCP failed: `ping` → *Network is unreachable*, `ip route` → empty.
- Fix: a persistent static profile:
```
sudo nmcli con add type ethernet ifname eth0 con-name lab ipv4.method manual ipv4.addresses 10.20.20.66/24
sudo nmcli con up lab
```
- Qorvaxis scan: **3 devices, 1 new** → 10.20.20.66 flagged *New · Unknown*, **New device alert (T1200)**.

## Code changes to Qorvaxis from this lab
| Change | Why |
| --- | --- |
| Device Config: SSH key login (Ed25519, passphrase stored with DPAPI, rejects .pub files) | Needed to reach 9/9 without breaking backups |
| Brute-force rule: key-only attack patterns + per-connection de-duplication | Hardening changed the log signatures; the old rule went blind |
| login-after-failures: key login for a different user → Medium with an explanation; same user or password → High | Tuning after a benign true positive |
| Scanner: rows for this PC say "self-scan, firewall bypassed"; risky ports found that way are Low, with the `nc -zv` command to verify | Lesson from section 4 |

Tests: 69 passing.

## What I learned (interview answers)
- *Tell me about a problem you troubleshot:* the `VERR_INTNET_FLT_IF_NOT_FOUND` case: compared every layer's view with read-only commands, found a duplicate adapter and a stale driver binding.
- *Tell me about a mistake:* I took SSH down with a typo by restarting without validating, recovered through the console, and now always run `sshd -t && systemctl restart ssh`.
- *How would you move a server to key-only SSH?* Create key → install → test → switch automation → disable passwords → verify both paths.
- *Why do detections need maintenance?* Hardening web01 changed what attacks look like in the logs; a rule written for `Failed password` stopped seeing them.
- *Open, closed, filtered?* succeeded / refused / timed out, and always check from the attacker's side.
