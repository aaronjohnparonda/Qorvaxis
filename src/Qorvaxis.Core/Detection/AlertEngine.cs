using System.Text.RegularExpressions;
using Qorvaxis.Core.Common;
using Qorvaxis.Core.Devices;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Logging;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Detection;

/// <summary>
/// The detection engine: watches logs, scan results and configuration checks, and raises
/// alerts when a rule matches. Repeated matches update the same alert instead of flooding.
/// </summary>
/// <remarks>
/// Security concept: this is a tiny SIEM (Security Information and Event Management).
/// Real SOCs run the same idea at scale: collect events, correlate them with rules
/// ("5 failures from one IP in 60 seconds"), and give the analyst evidence plus a next step.
/// </remarks>
public sealed partial class AlertEngine
{
    public const int BruteForceThreshold = 5;
    public const int PortScanThreshold = 10;
    public const int MaxStoredAlerts = 500;
    private const int MaxEvidence = 50;

    public static readonly TimeSpan BruteForceWindow = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan PortScanWindow = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan SuccessAfterFailureWindow = TimeSpan.FromMinutes(10);

    private readonly string _path;
    private readonly List<Alert> _alerts;
    private readonly Lock _sync = new();
    private readonly Dictionary<string, List<(DateTime Time, string Line)>> _failedLogins = [];

    // ip:port of SSH connections already counted, so one attempt that sshd logs on two lines
    // ("Invalid user x" then "Failed password for invalid user x") is counted once.
    private readonly Dictionary<string, (DateTime Time, bool MarkerOnly)> _countedConnections = [];
    private readonly Dictionary<string, List<(DateTime Time, int Port, string Line)>> _deniedPackets = [];

    public AlertEngine(string? path = null)
    {
        _path = path ?? AppPaths.File("alerts.json");
        _alerts = JsonFile.Read<List<Alert>>(_path) ?? [];
    }

    /// <summary>Raised (on a background thread) whenever alerts are added or changed.</summary>
    public event EventHandler? AlertsChanged;

    public IReadOnlyList<Alert> Snapshot()
    {
        lock (_sync)
        {
            return _alerts.OrderByDescending(a => a.LastSeen).ToList();
        }
    }

    public int ActiveCount
    {
        get
        {
            lock (_sync)
            {
                return _alerts.Count(a => a.IsActive);
            }
        }
    }

    public bool HasActiveHigh
    {
        get
        {
            lock (_sync)
            {
                return _alerts.Any(a => a.IsActive && a.Severity == AlertSeverity.High);
            }
        }
    }

    // ------------------------------------------------------------------ log rules

    // One failed authentication attempt (password servers, wrong keys, PAM).
    [GeneratedRegex(@"Failed (?:password|publickey|keyboard-interactive/pam|none) for (?:invalid user )?(?<user>\S+) from (?<ip>\d{1,3}(?:\.\d{1,3}){3})(?: port (?<port>\d+))?")]
    private static partial Regex LinuxFailedLogin();

    // What attacks look like on a hardened, key-only server: no "Failed password" lines at all,
    // only the connection being rejected before authentication finished.
    [GeneratedRegex(@"(?:Invalid user (?<user>\S*) from (?<ip>\d{1,3}(?:\.\d{1,3}){3})|User (?<user>\S+) from (?<ip>\d{1,3}(?:\.\d{1,3}){3}) not allowed because|Connection closed by authenticating user (?<user>\S+) (?<ip>\d{1,3}(?:\.\d{1,3}){3})|Disconnecting authenticating user (?<user>\S+) (?<ip>\d{1,3}(?:\.\d{1,3}){3}))(?: port (?<port>\d+))?")]
    private static partial Regex LinuxPreauthFailure();

    [GeneratedRegex(@"%SEC_LOGIN-\d-LOGIN_FAILED: Login failed \[user: (?<user>[^\]]*)\] \[Source: (?<ip>\d{1,3}(?:\.\d{1,3}){3})\]")]
    private static partial Regex CiscoFailedLogin();

    [GeneratedRegex(@"Accepted (?:password|publickey|keyboard-interactive/pam) for (?<user>\S+) from (?<ip>\d{1,3}(?:\.\d{1,3}){3})")]
    private static partial Regex LinuxAcceptedLogin();

    [GeneratedRegex(@"%SEC_LOGIN-\d-LOGIN_SUCCESS: Login Success \[user: (?<user>[^\]]*)\] \[Source: (?<ip>\d{1,3}(?:\.\d{1,3}){3})\]")]
    private static partial Regex CiscoAcceptedLogin();

    [GeneratedRegex(@"%SEC-\d-IPACCESSLOGP: list (?<acl>\S+) denied (?:tcp|udp) (?<src>\d{1,3}(?:\.\d{1,3}){3})\(\d+\)\s*->\s*(?<dst>\d{1,3}(?:\.\d{1,3}){3})\((?<dport>\d+)\)")]
    private static partial Regex CiscoAclDeny();

    [GeneratedRegex(@"(?:BLOCK|DROP|DENY|REJECT).*?SRC=(?<src>\d{1,3}(?:\.\d{1,3}){3}).*?DST=(?<dst>\d{1,3}(?:\.\d{1,3}){3}).*?DPT=(?<dport>\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex FirewallDeny();

    [GeneratedRegex(@"%(?:LINK|LINEPROTO)-\d-UPDOWN: (?:Line protocol on )?Interface (?<if>[^,]+), changed state to (?:administratively )?down")]
    private static partial Regex InterfaceDown();

    [GeneratedRegex(@"%SYS-5-CONFIG_I: Configured from (?<via>.+)")]
    private static partial Regex CiscoConfigured();

    /// <summary>Runs every log rule against one syslog message.</summary>
    public void ProcessLog(SyslogMessage message)
    {
        string line = $"{message.ReceivedAt:HH:mm:ss}  {message.Source}  {message.Message}";
        DateTime now = message.ReceivedAt;

        if (Match(message.Message, LinuxFailedLogin(), CiscoFailedLogin()) is { } failed)
        {
            OnFailedLogin(failed.Groups["ip"].Value, failed.Groups["user"].Value, failed.Groups["port"].Value, isMarker: false, message.Source, now, line);
        }
        else if (LinuxPreauthFailure().Match(message.Message) is { Success: true } rejected)
        {
            OnFailedLogin(rejected.Groups["ip"].Value, rejected.Groups["user"].Value, rejected.Groups["port"].Value, isMarker: true, message.Source, now, line);
        }
        else if (Match(message.Message, LinuxAcceptedLogin(), CiscoAcceptedLogin()) is { } accepted)
        {
            OnAcceptedLogin(accepted.Groups["ip"].Value, accepted.Groups["user"].Value, message.Source, now, line);
        }

        if (Match(message.Message, CiscoAclDeny(), FirewallDeny()) is { } denied
            && int.TryParse(denied.Groups["dport"].Value, out int port))
        {
            OnDeniedPacket(denied.Groups["src"].Value, denied.Groups["dst"].Value, port, now, line);
        }

        if (InterfaceDown().Match(message.Message) is { Success: true } down)
        {
            string iface = down.Groups["if"].Value.Trim();
            Raise("interface-down", AlertSeverity.Low, $"Interface down on {message.Source}",
                message.Source, iface,
                $"{iface} on {message.Source} went down.",
                mitre: string.Empty,
                response: $"Check whether this was planned maintenance. On the device:\n  show interfaces {iface}\n  show logging | include {iface}\nIf unplanned: check the cable/peer, then look for errors (CRC, input errors) in the interface counters.",
                evidence: line, now, TimeSpan.FromMinutes(30));
        }

        if (CiscoConfigured().Match(message.Message) is { Success: true } configured)
        {
            Raise("config-session", AlertSeverity.Low, $"Configuration changed on {message.Source}",
                message.Source, string.Empty,
                $"Someone entered configuration mode on {message.Source} ({configured.Groups["via"].Value.Trim()}).",
                mitre: string.Empty,
                response: "Confirm the change was approved (change management). Then run Device Config → Back up now to see exactly what changed.",
                evidence: line, now, TimeSpan.FromMinutes(30));
        }

        if (message.Severity <= 2)
        {
            Raise("critical-message", AlertSeverity.Medium, $"Critical message from {message.Source}",
                message.Source, string.Empty,
                $"{message.Source} reported a {message.SeverityName} (severity {message.Severity}) event.",
                mitre: string.Empty,
                response: "Severities 0–2 mean the device itself considers the situation critical. Read the message, check the device's health (CPU, memory, power, interfaces) and its local log.",
                evidence: line, now, TimeSpan.FromMinutes(10));
        }
    }

    private void OnFailedLogin(string ip, string user, string port, bool isMarker, string target, DateTime now, string line)
    {
        int recent;
        lock (_sync)
        {
            List<(DateTime Time, string Line)> history = Window(_failedLogins, ip, now - SuccessAfterFailureWindow);
            if (CountsAsNewAttempt(ip, port, isMarker, now))
            {
                history.Add((now, line));
            }

            recent = history.Count(h => h.Time >= now - BruteForceWindow);
        }

        if (recent >= BruteForceThreshold)
        {
            Raise("ssh-brute-force", AlertSeverity.High, $"SSH brute force against {target}",
                ip, target,
                $"{recent} failed logins from {ip} in the last {BruteForceWindow.TotalSeconds:0} seconds (last user tried: {user}).",
                mitre: "T1110 · Brute Force",
                response: $"1. Confirm {ip} is not a legitimate admin who forgot a password.\n"
                          + $"2. Block it on the router:\n     ip access-list extended BLOCK-ATTACKER\n      deny ip host {ip} any log\n      permit ip any any\n     interface <inside-interface>\n      ip access-group BLOCK-ATTACKER in\n"
                          + $"   or on the Linux server:  sudo ufw deny from {ip}\n"
                          + "3. Check for a successful login from the same IP (that would mean a compromised account).\n"
                          + "4. Long term: SSH keys only, login block-for / fail2ban, MaxAuthTries 3.",
                evidence: line, now, TimeSpan.FromMinutes(30), initialCount: recent);
        }
    }

    /// <summary>
    /// Decides whether a failure line is a new attempt or the same attempt logged again.
    /// "Failed …" lines are always attempts, except the first one on a connection that was already
    /// counted by a marker line ("Invalid user …", "not allowed …", "Connection closed by authenticating user …").
    /// Marker lines only count if nothing on that connection was counted yet.
    /// </summary>
    private bool CountsAsNewAttempt(string ip, string port, bool isMarker, DateTime now)
    {
        if (string.IsNullOrEmpty(port))
        {
            return true; // no port in the message (Cisco): can't tell attempts apart, count each line
        }

        foreach (string stale in _countedConnections.Where(c => c.Value.Time < now - SuccessAfterFailureWindow).Select(c => c.Key).ToList())
        {
            _countedConnections.Remove(stale);
        }

        string connection = ip + ":" + port;
        bool seen = _countedConnections.TryGetValue(connection, out (DateTime Time, bool MarkerOnly) previous);

        if (isMarker)
        {
            if (seen)
            {
                return false;
            }

            _countedConnections[connection] = (now, true);
            return true;
        }

        _countedConnections[connection] = (now, false);
        return !(seen && previous.MarkerOnly);
    }

    private void OnAcceptedLogin(string ip, string user, string target, DateTime now, string line)
    {
        int failuresBefore;
        lock (_sync)
        {
            failuresBefore = Window(_failedLogins, ip, now - SuccessAfterFailureWindow).Count;
        }

        if (failuresBefore >= 3)
        {
            Raise("login-after-failures", AlertSeverity.High, $"Successful login after repeated failures on {target}",
                ip, target,
                $"{user} logged in from {ip} after {failuresBefore} failed attempts in the last {SuccessAfterFailureWindow.TotalMinutes:0} minutes. The password may have been guessed.",
                mitre: "T1078 · Valid Accounts",
                response: $"Treat as a possible compromise:\n1. Ask the owner of '{user}' whether it was them.\n2. If not: disable the account and kill its sessions (Linux: sudo pkill -KILL -u {user}).\n3. Change the password everywhere it's used.\n4. Review what the session did: last, /var/log/auth.log, bash history.\n5. Block {ip} as in the brute-force response.",
                evidence: line, now, TimeSpan.FromMinutes(30));
        }
    }

    private void OnDeniedPacket(string source, string destination, int port, DateTime now, string line)
    {
        int distinctPorts;
        lock (_sync)
        {
            List<(DateTime Time, int Port, string Line)> history = Window(_deniedPackets, source, now - PortScanWindow);
            history.Add((now, port, line));
            distinctPorts = history.Select(h => h.Port).Distinct().Count();
        }

        if (distinctPorts >= PortScanThreshold)
        {
            Raise("port-scan", AlertSeverity.Medium, $"Port scan from {source}",
                source, destination,
                $"{source} was blocked on {distinctPorts} different ports in {PortScanWindow.TotalSeconds:0} seconds. That pattern is reconnaissance: looking for open services.",
                mitre: "T1046 · Network Service Discovery",
                response: $"1. Identify {source}: is it an authorized scanner (like Qorvaxis or a vulnerability scanner)?\n2. If not, block it (see the brute-force response for the ACL) and check which ports were NOT blocked: those are what the attacker found.\n3. Watch for follow-up activity from {source}: logins, exploitation attempts.",
                evidence: line, now, TimeSpan.FromMinutes(30));
        }
    }

    private static List<(DateTime, string)> Window(Dictionary<string, List<(DateTime Time, string Line)>> map, string key, DateTime cutoff)
    {
        if (!map.TryGetValue(key, out List<(DateTime Time, string Line)>? list))
        {
            list = [];
            map[key] = list;
        }

        list.RemoveAll(e => e.Time < cutoff);
        return list;
    }

    private static List<(DateTime, int, string)> Window(Dictionary<string, List<(DateTime Time, int Port, string Line)>> map, string key, DateTime cutoff)
    {
        if (!map.TryGetValue(key, out List<(DateTime Time, int Port, string Line)>? list))
        {
            list = [];
            map[key] = list;
        }

        list.RemoveAll(e => e.Time < cutoff);
        return list;
    }

    private static Match? Match(string text, params Regex[] patterns)
    {
        foreach (Regex pattern in patterns)
        {
            Match match = pattern.Match(text);
            if (match.Success)
            {
                return match;
            }
        }

        return null;
    }

    // ------------------------------------------------------------------ scan rules

    /// <summary>Raises alerts for new devices, IP-to-MAC changes and risky open services.</summary>
    public void ProcessScan(InventoryReport report, DateTime now)
    {
        foreach (InventoryEntry entry in report.Entries.Where(e => e.IsNew))
        {
            string ip = entry.Host.Address.ToString();
            string mac = entry.Host.MacAddress ?? "unknown MAC";
            Raise("new-device", AlertSeverity.Low, $"New unknown device {ip}",
                ip, string.Empty,
                $"{ip} ({mac}) answered a scan for the first time.",
                mitre: "T1200 · Hardware Additions",
                response: $"1. Find out what it is: hostname, MAC vendor (first 3 bytes of {mac}), which switch port it's on (show mac address-table address <mac>).\n2. If it's expected, nothing to do: it's now in the inventory.\n3. If not, shut the switch port and investigate. Long term: switchport port-security or 802.1X.",
                evidence: $"{now:HH:mm:ss}  scan  {ip}  {mac}  {entry.Host.Hostname ?? "no hostname"}", now, TimeSpan.FromHours(24));
        }

        foreach (MacChange change in report.MacChangesOrEmpty)
        {
            Raise("mac-change", AlertSeverity.High, $"{change.IpAddress} now answers from a different MAC",
                change.IpAddress, string.Empty,
                $"{change.IpAddress} used to be {change.OldMac} and is now {change.NewMac}. If {change.IpAddress} is a gateway or server, this is the signature of ARP spoofing (a man-in-the-middle).",
                mitre: "T1557.002 · ARP Cache Poisoning",
                response: $"1. Rule out the harmless causes: DHCP gave the IP to another device, a NIC or VM was replaced.\n2. Check the ARP table on a few hosts: arp -a (Windows) / ip neigh (Linux). If several IPs map to the same MAC, suspect spoofing.\n3. Find where {change.NewMac} is connected: show mac address-table address {change.NewMac}\n4. Defend: DHCP snooping + Dynamic ARP Inspection on the switches.",
                evidence: $"{now:HH:mm:ss}  scan  {change.IpAddress}  {change.OldMac} → {change.NewMac}", now, TimeSpan.FromHours(24));
        }

        foreach (InventoryEntry entry in report.Entries)
        {
            foreach (PortInfo port in entry.Host.OpenPorts.Where(p => p.IsRisky))
            {
                string ip = entry.Host.Address.ToString();
                Raise("risky-service", AlertSeverity.Medium, $"{port.Service} exposed on {ip}",
                    ip, port.Port.ToString(),
                    $"{ip} accepts connections on port {port.Port} ({port.Service}). {port.RiskReason}",
                    mitre: "T1021 · Remote Services",
                    response: port.Port == 23
                        ? $"Disable Telnet and use SSH. On a Cisco device:\n  line vty 0 15\n   transport input ssh\nOn Linux: sudo systemctl disable --now telnet.socket (or remove the telnet server package)."
                        : $"Confirm the service is needed. If not, stop it or block port {port.Port} with a firewall rule so only the hosts that need it can reach it.",
                    evidence: $"{now:HH:mm:ss}  scan  {ip}:{port.Port} open ({port.Service})", now, TimeSpan.FromHours(24));
            }
        }
    }

    // ------------------------------------------------------------------ device rules

    /// <summary>Raises alerts after a configuration backup: changes and failed hardening checks.</summary>
    public void ProcessDeviceCheck(DeviceProfile device, AuditReport audit, DiffResult? diff, DateTime now)
    {
        if (diff is { HasChanges: true })
        {
            IEnumerable<string> changed = diff.Lines.Where(l => l.Kind is DiffKind.Added or DiffKind.Removed).Take(20).Select(l => l.Display);
            Raise("config-changed", AlertSeverity.Medium, $"Configuration of {device.Name} changed",
                device.Name, device.Host,
                $"{diff.Summary} since the previous backup.",
                mitre: string.Empty,
                response: "Check every changed line against an approved change request. Unexplained changes (new users, Telnet re-enabled, ACL lines removed) are a classic sign of an intruder making themselves at home. Restore from the previous backup if needed.",
                evidence: string.Join('\n', changed), now, TimeSpan.FromMinutes(1));
        }

        if (audit.FailedCount > 0)
        {
            Raise("hardening", AlertSeverity.Low, $"{device.Name} failed {audit.FailedCount} hardening check(s)",
                device.Name, device.Host,
                $"Hardening score {audit.Score}.",
                mitre: string.Empty,
                response: "Open Device Config, select the device, and apply the fix shown next to each failed check. Back up again afterwards to confirm the score improved.",
                evidence: string.Join('\n', audit.Findings.Where(f => !f.Passed).Select(f => $"FAIL  {f.Rule}  ({f.Detail})")),
                now, TimeSpan.FromHours(24), replaceEvidence: true);
        }
    }

    /// <summary>Raises a high alert when a device's SSH host key changes.</summary>
    public void ProcessHostKeyMismatch(DeviceProfile device, string expected, string actual, DateTime now) =>
        Raise("host-key-changed", AlertSeverity.High, $"SSH host key changed for {device.Name}",
            device.Name, device.Host,
            $"{device.Host} presented a different SSH host key. Qorvaxis did not send the password.",
            mitre: "T1557 · Adversary-in-the-Middle",
            response: "1. Ask whoever manages the device: was it replaced, reinstalled, or were its SSH keys regenerated (crypto key generate rsa)?\n2. If yes: in Device Config, choose 'Trust new key'.\n3. If nobody knows: treat it as a possible man-in-the-middle. Don't log in; check the ARP table and the switch port of the device's IP.",
            evidence: $"{now:HH:mm:ss}  expected {expected}\n{now:HH:mm:ss}  received {actual}", now, TimeSpan.FromHours(1));

    // ------------------------------------------------------------------ alert management

    public void SetStatus(Guid id, AlertStatus status)
    {
        lock (_sync)
        {
            Alert? alert = _alerts.FirstOrDefault(a => a.Id == id);
            if (alert is null)
            {
                return;
            }

            alert.Status = status;
            Save();
        }

        AppAuditLog.Write($"Alert {id:N} marked {status}");
        AlertsChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Deletes resolved and false-positive alerts.</summary>
    public void ClearClosed()
    {
        lock (_sync)
        {
            _alerts.RemoveAll(a => !a.IsActive);
            Save();
        }

        AppAuditLog.Write("Cleared closed alerts");
        AlertsChanged?.Invoke(this, EventArgs.Empty);
    }

    private void Raise(
        string ruleId,
        AlertSeverity severity,
        string title,
        string source,
        string target,
        string summary,
        string mitre,
        string response,
        string evidence,
        DateTime now,
        TimeSpan dedupeWindow,
        int initialCount = 1,
        bool replaceEvidence = false)
    {
        lock (_sync)
        {
            string key = $"{ruleId}|{source}|{target}";
            Alert? existing = _alerts.FirstOrDefault(a => a.IsActive && a.DedupeKey == key && now - a.LastSeen <= dedupeWindow);

            if (existing is not null)
            {
                existing.Count++;
                existing.LastSeen = now;
                existing.Summary = summary;
                existing.Title = title;
                if (replaceEvidence)
                {
                    existing.Evidence.Clear();
                }

                AddEvidence(existing, evidence);
            }
            else
            {
                var alert = new Alert
                {
                    RuleId = ruleId,
                    Title = title,
                    Severity = severity,
                    Source = source,
                    Target = target,
                    Summary = summary,
                    Mitre = mitre,
                    Response = response,
                    FirstSeen = now,
                    LastSeen = now,
                    Count = initialCount,
                };

                // For threshold rules, include the earlier events that led up to the alert.
                if (ruleId == "ssh-brute-force" && _failedLogins.TryGetValue(source, out List<(DateTime Time, string Line)>? history))
                {
                    foreach ((DateTime _, string earlier) in history.Where(h => h.Line != evidence))
                    {
                        AddEvidence(alert, earlier);
                    }
                }
                else if (ruleId == "port-scan" && _deniedPackets.TryGetValue(source, out List<(DateTime Time, int Port, string Line)>? packets))
                {
                    foreach ((DateTime _, int _, string earlier) in packets.Where(p => p.Line != evidence))
                    {
                        AddEvidence(alert, earlier);
                    }
                }

                AddEvidence(alert, evidence);
                _alerts.Add(alert);
                Trim();
            }

            Save();
        }

        AlertsChanged?.Invoke(this, EventArgs.Empty);
    }

    private static void AddEvidence(Alert alert, string evidence)
    {
        foreach (string line in evidence.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            alert.Evidence.Add(line);
        }

        if (alert.Evidence.Count > MaxEvidence)
        {
            alert.Evidence.RemoveRange(0, alert.Evidence.Count - MaxEvidence);
        }
    }

    private void Trim()
    {
        if (_alerts.Count <= MaxStoredAlerts)
        {
            return;
        }

        // Drop the oldest closed alerts first, then the oldest of any kind.
        foreach (Alert old in _alerts.Where(a => !a.IsActive).OrderBy(a => a.LastSeen).ToList())
        {
            if (_alerts.Count <= MaxStoredAlerts)
            {
                return;
            }

            _alerts.Remove(old);
        }

        _alerts.Sort((a, b) => a.LastSeen.CompareTo(b.LastSeen));
        _alerts.RemoveRange(0, _alerts.Count - MaxStoredAlerts);
    }

    private void Save() => JsonFile.Write(_path, _alerts);
}
