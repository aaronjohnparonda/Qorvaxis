# 2026-12-02 · First scan and listening-port investigation

## Goal
Run Qorvaxis for the first time, see what my own PC exposes, then confirm it from the inside with Windows CLI tools and check that the process behind a port is genuine.

## 1. Qorvaxis scan of 127.0.0.1
- 1 device found: DESKTOP-8OG4EV2, ping reply < 1 ms, no MAC (loopback never touches a network card, so ARP doesn't apply).
- Open ports: **135 MSRPC**, **445 SMB** (flagged risky: SMB is a classic worm and ransomware target, e.g. WannaCry in 2017).
- First scan saved as the baseline.

## 2. Confirming from the inside: `netstat -ano | findstr LISTENING`
| Port | Bound to | PID | Notes |
| --- | --- | --- | --- |
| 135 | 0.0.0.0 | 600 | RPC Endpoint Mapper |
| 445 | 0.0.0.0 | 4 | SMB, run by the Windows kernel (PID 4 = System) |
| 139 | 120.98.12.8 | 4 | NetBIOS, bound only to the real network IP |
| 5040, 7680 | 0.0.0.0 | 4856, 13056 | Windows services |
| 49664–49673 | 0.0.0.0 | various | Dynamic RPC ports registered with the Endpoint Mapper |
| 6463, 57183 | 127.0.0.1 | 3392, 10264 | Local apps, reachable only from this PC |

Why Qorvaxis missed 139: it listens only on 120.98.12.8, not on 127.0.0.1. **A service answers only on the IP it's bound to.**

Note: 120.98.12.8 is outside the private RFC 1918 ranges (10/8, 172.16/12, 192.168/16). Question for IT, not something to scan.

## 3. Who owns port 135?
```
tasklist /svc /fi "PID eq 600"
→ svchost.exe  600  RpcEptMapper, RpcSs
```

## 4. Is that svchost genuine?
- `Get-Process -Id 600 | Select-Object Name, Id, Path` → Path was **blank**: a normal user can't read details of a SYSTEM process (least privilege).
- Checked the parent instead:
```
Get-CimInstance Win32_Process -Filter "ProcessId=600" | Select-Object Name, ProcessId, ParentProcessId
→ svchost.exe  600  780
Get-Process -Id 780 | Select-Object Name, Id
→ services  780
```
- Parent is **services.exe** (the Service Control Manager), so this svchost is genuine. PID 780 also appeared in netstat on port 49673.

## What broke
- Typed `<that number>` literally: PowerShell treats `<` as an operator. In documentation, `<...>` means "replace with your value".

## What I learned (interview answers)
- **Find the process behind a port:** `netstat -ano` for the PID, then `tasklist /svc` or `Get-Process`.
- **0.0.0.0 vs 127.0.0.1:** all interfaces (reachable from the network) vs this PC only.
- **Spotting a fake svchost:** the real one runs from C:\Windows\System32 and its parent is services.exe.
- **An open port isn't a vulnerability by itself.** What matters is who can reach it.
