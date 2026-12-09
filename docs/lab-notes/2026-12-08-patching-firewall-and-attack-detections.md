# 2026-12-08 · Patching, firewall, and catching scans, spoofing and impersonation

## Goal
Patch web01, put a host firewall in front of it, then prove the remaining non-Cisco Qorvaxis detections with real attacks from Kali: port scan, MAC change (ARP spoofing signature) and SSH host-key change (impersonation / man-in-the-middle). Fix whatever the tool got wrong.

Lab: laptop 10.20.20.1 (Qorvaxis) · web01 10.20.20.10 (Ubuntu Server 26.04.1) · kali 10.20.20.66.

## 1. "Connection timed out": the server was simply off
```
ssh aaron@10.20.20.10   → Connection timed out
VBoxManage list runningvms   → (nothing)
VBoxManage startvm web01 --type headless
```
**Learned:** timed out = nothing answered. Check the obvious layer first: is the machine on? Headless start = no window, managed over SSH.

## 2. Patching failed because the clock was wrong
```
sudo apt update → Release file … is not valid yet (invalid for another 12h 19min)
timedatectl     → System clock synchronized: no   (Mon 2026-12-07 09:30 UTC, ~17 h behind)
sudo chronyc makestep
chronyc tracking → Reference ID … (ntp-nts-3.ps6.canonical.com), Stratum 3
date            → Tue Dec 8 02:15 UTC   ✔
```
The VM was restored from a saved state and its clock never caught up. Signed repository metadata looked like it came from the future.
**Learned:** time is security infrastructure. Wrong clocks break signatures and TLS, and they put wrong timestamps on logs (a login was recorded at the wrong time). Ubuntu 26.04 uses chrony with NTS (authenticated time).

## 3. Patch, reboot, verify
```
sudo apt update && sudo apt upgrade -y
→ Pending kernel upgrade! Running 7.0.0-44, expected 7.0.0-48 … consider rebooting
sudo reboot
ssh … → Connection refused   (host up, sshd not listening yet: wait)
uname -r                              → 7.0.0-48-generic
ip -br a show enp0s8                  → 10.20.20.10/24
systemctl is-active ssh rsyslog chrony → active ×3
```
Login banner after: **0 updates can be applied immediately.** Snapshot `patched`.
Two side lessons: `&&` is Linux shell syntax (it failed when typed into Windows PowerShell by mistake), and **`LoginGraceTime 30`** (my own hardening) disconnects a login that waits too long at the passphrase prompt.
**Learned:** a kernel patch isn't applied until reboot, and "the server is up" isn't the same as "the server is doing its job". Verify IP and services after every reboot.

## 4. Host firewall (UFW) with logging
Allow SSH **before** enabling, so I don't lock myself out:
```
sudo ufw allow from 10.20.20.0/24 to any port 22 proto tcp comment 'SSH from lab'
sudo ufw default deny incoming
sudo ufw logging low
sudo ufw --force enable
sudo ufw status verbose
→ Status: active · Default: deny (incoming), allow (outgoing) · 22/tcp ALLOW IN 10.20.20.0/24
```
Forward kernel (firewall) logs too: `/etc/rsyslog.d/90-qorvaxis.conf` = `auth,authpriv.*;kern.* @10.20.20.1:514`.
UFW only logs about 10 blocked packets and then 3 per minute, so I loosened the limit in the lab:
```
sudo sed -i 's/--limit 3\/min --limit-burst 10/--limit 300\/min --limit-burst 100/' $(sudo grep -rl "limit-burst 10" /etc/ufw)
sudo ufw reload
```

## 5. Port scan from Kali → detected (T1046)
```
nmap 10.20.20.10
→ Not shown: 999 filtered tcp ports (no-response)
  22/tcp open ssh
  MAC Address: 08:00:27:AE:37:CD (Oracle VirtualBox virtual NIC)
```
Qorvaxis Logs: `[UFW BLOCK] IN=enp0s8 … SRC=10.20.20.66 DST=10.20.20.10 … DPT=8080 … SYN` (the attacker's MAC is inside each line).
Qorvaxis Alerts: **MEDIUM · Port scan from 10.20.20.66 · T1046**.
Only about 19 of the ~999 blocked probes reached the log server, even after loosening the limit.
**Learned:** filtered = silently dropped by default deny. Logging pipelines drop data under load, so a detection should fire on a few events (here: 10 distinct ports in 60 s).

## 6. Tuning: my own scanner looked like an attacker
A Qorvaxis scan of web01 (15 ports) was blocked by UFW and came back as **"Port scan from 10.20.20.1"**, which is the Qorvaxis PC itself.
Fix in Qorvaxis (like a scanner allowlist in a real SOC): a port scan from this PC's own IP is now **Low**, titled "probably your own Qorvaxis scan", with steps to confirm. Attackers stay Medium.

## 7. Bug found: an alert kept its old severity
After yesterday's self-scan tuning, the open SMB and NetBIOS alerts showed the new wording but stayed **Medium**. Cause: when an open alert was updated, the engine refreshed its text but not its severity or response.
Fix: an updated alert now follows the rule's current verdict. Regression test added (71 tests total).

## 8. MAC change → ARP spoofing signature detected (T1557.002)
On Kali:
```
sudo nmcli con modify lab 802-3-ethernet.cloned-mac-address 08:00:27:66:66:66
sudo nmcli con up lab
```
Qorvaxis scan: 10.20.20.66 appeared as **New · Unknown** (Qorvaxis identifies devices by MAC) and
**HIGH · 10.20.20.66 now answers from a different MAC** with evidence `08:00:27:84:DB:AF → 08:00:27:66:66:66`.
Kali didn't answer ping right after the change, but **ARP still found it**: layer 2 can't be hidden on the local network.
Reverted with `cloned-mac-address ""` and checked: `ip -br link show eth0` → `08:00:27:84:db:af`.
**Learned:** same IP + different MAC is the tell-tale sign of ARP spoofing (man-in-the-middle). Defences on real switches: DHCP snooping + Dynamic ARP Inspection, and finding the port with `show mac address-table`.

## 9. SSH host key changed → impersonation detected (T1557)
Simulated "a different machine is answering as web01" by regenerating web01's host keys:
```
sudo rm /etc/ssh/ssh_host_*
sudo ssh-keygen -A
sudo sshd -t && sudo systemctl restart ssh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
→ 256 SHA256:9Jmpx45fVRR4CH74iDFXtzQdjJZxeUSFDxoyp/GZ38w root@web01 (ED25519)
```
- **Qorvaxis** refused to back up: *Stopped: the device's SSH host key changed* → **HIGH · SSH host key changed for web01**. Nothing secret was sent, because the host key is checked before authentication.
- **Windows OpenSSH** refused as well: `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! … Host key verification failed.`

Re-trusting it the right way:
1. Got the real fingerprint **out-of-band** (an already-open session / the console), above.
2. Compared it with the one the client was shown: `SHA256:9Jmpx45f…GZ38w`, which matched.
3. Windows: `ssh-keygen -R 10.20.20.10` (removed the old RSA/ECDSA/ED25519 lines, kept a `known_hosts.old` backup), reconnected, compared again, `yes`. (The first try was cut off by `LoginGraceTime 30` while I was comparing, so I just reconnected.)
4. Qorvaxis: **Trust new key** → Back up now → `hardening 9 / 9, no changes`, new key pinned.
5. Snapshot `hardened-v2`.

**Learned:** never type "yes" blindly to a changed host key. Verify the new fingerprint through a separate trusted channel first, because that one habit is what defeats SSH man-in-the-middle attacks.

## Results
Qorvaxis detection rules proven with real lab data: **9 of 12** (brute force, login after failures, risky service, config changed, hardening, new device, **port scan, MAC change, host key changed**). The last three (interface down, config session, critical message) need Cisco devices, which is the next phase (CML).

Code changes today: self-scan awareness, login-after-failures tuning, scanner allowlist, the alert severity bug fix, and clearer host-key wording. 71 tests pass on Windows.

## What I learned (interview answers)
- *How do you check what a scan reveals?* nmap from the attacker's side: open / closed / filtered, and why default deny shows "filtered".
- *Why does time sync matter for security?* Signatures, TLS, and log timestamps for correlation.
- *What's a false positive vs a benign true positive?* My own scanner tripped the port-scan rule: the detection was correct, the activity was authorized. Tune it (allowlist), don't delete the rule.
- *How do you detect ARP spoofing?* Same IP answering from a new MAC; prevent it with DHCP snooping + DAI.
- *What do you do when SSH says the host key changed?* Stop, verify the fingerprint out-of-band, then update known_hosts. Never just accept it.
- *How do you patch a Linux server safely?* Snapshot, apt upgrade, reboot for the kernel, verify services, snapshot again.
