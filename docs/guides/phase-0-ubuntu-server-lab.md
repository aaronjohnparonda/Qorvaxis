# Phase 0 · Build the first lab network (laptop)

Goal: a two-device network on your laptop — Windows (Qorvaxis) and an Ubuntu Server VM — then scan it with Qorvaxis and watch it in Wireshark.

```
[ Laptop · Windows ]  ── VirtualBox host-only network 10.20.20.0/24 ──  [ Ubuntu Server VM ]
  10.20.20.1 · Qorvaxis + Wireshark                                       10.20.20.10 · web01
```

Time: about 1.5–2 hours. Type every command yourself and save the output for your lab note.

---

## Step 1 · Get the project on the laptop (10 min)

1. Install the **.NET 10 SDK** (dotnet.microsoft.com/download) or Visual Studio Community with the ".NET desktop development" workload.
2. Clone and run:
   ```powershell
   git clone https://github.com/aaronjohnparonda/Qorvaxis.git
   cd Qorvaxis
   dotnet run --project src/Qorvaxis.App
   ```
3. Check: the Qorvaxis window opens. Scan `127.0.0.1` once.

## Step 2 · Create the lab network in VirtualBox (5 min)

1. VirtualBox → **File → Tools → Network Manager → Host-only Networks**.
2. Create (or edit) one adapter:
   - IPv4 address: **10.20.20.1**
   - Mask: **255.255.255.0**
   - **DHCP server: disabled** (we'll use static IPs, like real servers)
3. Check in PowerShell: `ipconfig` shows a "VirtualBox Host-Only" adapter with 10.20.20.1.

Concept: a host-only network is a private virtual switch shared by your laptop and the VMs only. Nothing on it reaches your home Wi-Fi or the internet. That's what keeps the lab safe.

## Step 3 · Create the Ubuntu Server VM (40 min, mostly waiting)

1. Download the latest **Ubuntu Server LTS** ISO from ubuntu.com/download/server.
2. VirtualBox → **New**:
   - Name: `web01` · ISO: the Ubuntu file · tick **Skip Unattended Installation**
   - Memory **2048 MB** · CPUs **2** · Disk **25 GB**
3. Before starting it: **Settings → Network**
   - **Adapter 1:** NAT (internet access for updates)
   - **Adapter 2:** Enable → **Host-only Adapter** → the 10.20.20.x network from Step 2
4. Start the VM and install with the defaults, except:
   - Your name / server name `web01` / username `aaron` and a strong password
   - **Tick "Install OpenSSH server"**
5. Reboot when asked (remove the ISO if it loops back into the installer).
6. **Take a snapshot** named `clean-install` (Machine → Take Snapshot). If you break something later, restore it in seconds.

## Step 4 · Give the server a static IP (15 min)

Log in on the VM console, then:

```bash
ip a
```
You'll see two network cards, usually `enp0s3` (NAT, has a 10.0.2.x address) and `enp0s8` (host-only, no address yet). Write down the exact names.

Create the config file (use your real second interface name if it isn't `enp0s8`):
```bash
sudo nano /etc/netplan/60-lab.yaml
```
Type exactly (spaces matter in YAML, no tabs):
```yaml
network:
  version: 2
  ethernets:
    enp0s8:
      addresses: [10.20.20.10/24]
```
Save (Ctrl+O, Enter) and exit (Ctrl+X). Then:
```bash
sudo chmod 600 /etc/netplan/60-lab.yaml
sudo netplan apply
ip a show enp0s8
ping -c 4 10.20.20.1
```
Check: `enp0s8` shows `10.20.20.10/24`, and the ping to your laptop works. (If Windows Firewall blocks it, test the other way instead: from PowerShell, `ping 10.20.20.10`.)

## Step 5 · Log in over SSH from Windows (5 min)

From PowerShell on the laptop:
```powershell
ssh aaron@10.20.20.10
```
Type `yes` to trust the key the first time, then your password. You're now managing the server remotely, the way it's done at work. Useful commands to try:
```bash
hostnamectl
ss -tulpn
sudo systemctl status ssh
```
`ss -tulpn` is Linux's version of the `netstat -ano` you ran today: what's listening, on which IP and port, owned by which process.

## Step 6 · Scan your lab with Qorvaxis (15 min)

1. Open **Wireshark**, capture on the **VirtualBox Host-Only** adapter, display filter:
   ```
   icmp || arp || tcp.flags.syn == 1
   ```
2. In Qorvaxis, target **`10.20.20.0/24`** (inside the safe scope, so no warning) → **Start scan**.
3. Expected results:
   - `10.20.20.1` — your laptop's own host-only adapter
   - `10.20.20.10` — web01, port **22 SSH** open, MAC starting **08:00:27** (VirtualBox's vendor prefix)
4. In Wireshark, find: the ARP request for 10.20.20.10 and its reply, the ICMP echo request/reply, and the SYN → SYN-ACK on port 22.

## Step 7 · The "new service" exercise (10 min)

On web01:
```bash
sudo apt update
sudo apt install -y nginx
ss -tulpn | grep :80
```
Scan again in Qorvaxis: port **80 HTTP** now appears on web01. You just watched your attack surface grow by one service, and confirmed it from both sides (scanner outside, `ss` inside).

Open `http://10.20.20.10` in the laptop's browser to see the nginx welcome page.

## Step 8 · Save your evidence

Create `docs/lab-notes/<date>-phase-0-first-lab-network.md` with:
- `ip a` and `ss -tulpn` output from web01
- the Qorvaxis scan before and after nginx (screenshots)
- one Wireshark screenshot of the SYN / SYN-ACK
- anything that broke and how you fixed it

Then:
```powershell
git add .
git commit -m "Phase 0: first lab network + scan"
git push
```

---

## If something goes wrong

| Problem | Check |
| --- | --- |
| No second interface in `ip a` | VM powered off → Settings → Network → Adapter 2 enabled as Host-only |
| `netplan apply` error | YAML spacing: 2 spaces per level, no tabs; interface name matches `ip a` |
| Ping from VM to 10.20.20.1 fails | Normal if Windows Firewall blocks ICMP; test `ping 10.20.20.10` from Windows instead |
| `ssh` refused | On the VM: `sudo systemctl status ssh`; if missing: `sudo apt install -y openssh-server` |
| Qorvaxis finds nothing | Target must be `10.20.20.0/24`; the VM must be running; check `ipconfig` shows 10.20.20.1 |
| Interface names differ (`enp0s3`/`enp0s8`) | Use the names from your own `ip a` everywhere |

Bring your notes and any error text to the office, and we'll review them together.
