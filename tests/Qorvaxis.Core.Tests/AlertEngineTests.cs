using System.Net;
using Qorvaxis.Core.Detection;
using Qorvaxis.Core.Devices;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Logging;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Tests;

public sealed class AlertEngineTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 2, 14, 0, 0);
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "qorvaxis-alerts-" + Guid.NewGuid().ToString("N"));

    private AlertEngine NewEngine() => new(Path.Combine(_folder, "alerts.json"));

    private static SyslogMessage Log(string text, DateTime at, string source = "10.20.20.10", int severity = 6) =>
        new(at, source, 4, severity, "web01", "sshd", text, text);

    [Fact]
    public void Attack_on_a_key_only_server_is_detected_without_any_failed_password_lines()
    {
        // OpenSSH 9.8+ logs from "sshd-session"; on a key-only server attackers never reach a password prompt.
        AlertEngine engine = NewEngine();
        string[] lines =
        [
            "Invalid user admin from 10.20.20.1 port 50001",
            "Connection closed by invalid user admin 10.20.20.1 port 50001 [preauth]",
            "User root from 10.20.20.1 not allowed because not listed in AllowUsers",
            "Invalid user oracle from 10.20.20.1 port 50003",
            "Connection closed by authenticating user aaron 10.20.20.1 port 50004 [preauth]",
            "Invalid user test from 10.20.20.1 port 50005",
        ];
        for (int i = 0; i < lines.Length; i++)
        {
            engine.ProcessLog(Log(lines[i], T0.AddSeconds(i)));
        }

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "ssh-brute-force");
        Assert.Equal("10.20.20.1", alert.Source);
    }

    [Fact]
    public void One_attempt_logged_on_two_lines_is_counted_once()
    {
        // Password servers log "Invalid user x" and then "Failed password for invalid user x" for the same try.
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 4; i++)
        {
            int port = 40000 + i;
            engine.ProcessLog(Log($"Invalid user guest{i} from 10.20.66.5 port {port}", T0.AddSeconds(i * 2)));
            engine.ProcessLog(Log($"Failed password for invalid user guest{i} from 10.20.66.5 port {port} ssh2", T0.AddSeconds((i * 2) + 1)));
        }

        Assert.DoesNotContain(engine.Snapshot(), a => a.RuleId == "ssh-brute-force"); // 4 attempts, not 8

        engine.ProcessLog(Log("Invalid user guest9 from 10.20.66.5 port 40009", T0.AddSeconds(20)));
        Assert.Contains(engine.Snapshot(), a => a.RuleId == "ssh-brute-force");
    }

    [Fact]
    public void Four_failed_logins_are_not_an_attack_yet()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 4; i++)
        {
            engine.ProcessLog(Log("Failed password for root from 10.20.66.5 port 5000 ssh2", T0.AddSeconds(i)));
        }

        Assert.Empty(engine.Snapshot());
    }

    [Fact]
    public void Five_failed_logins_in_a_minute_raise_one_high_alert()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 8; i++)
        {
            engine.ProcessLog(Log("Failed password for root from 10.20.66.5 port 5000 ssh2", T0.AddSeconds(i)));
        }

        Alert alert = Assert.Single(engine.Snapshot());
        Assert.Equal("ssh-brute-force", alert.RuleId);
        Assert.Equal(AlertSeverity.High, alert.Severity);
        Assert.Equal("10.20.66.5", alert.Source);
        Assert.Equal(8, alert.Count);
        Assert.Contains("T1110", alert.Mitre);
        Assert.Contains("deny ip host 10.20.66.5", alert.Response);
    }

    [Fact]
    public void Slow_failures_spread_over_minutes_do_not_trigger()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 6; i++)
        {
            engine.ProcessLog(Log("Failed password for root from 10.20.66.5 port 5000 ssh2", T0.AddSeconds(i * 30)));
        }

        Assert.DoesNotContain(engine.Snapshot(), a => a.RuleId == "ssh-brute-force");
    }

    [Fact]
    public void Cisco_failed_logins_are_recognized()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 5; i++)
        {
            engine.ProcessLog(Log("%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: admin] [Source: 10.20.66.5] [localport: 22] [Reason: Login Authentication Failed]", T0.AddSeconds(i), "10.20.99.1"));
        }

        Assert.Contains(engine.Snapshot(), a => a.RuleId == "ssh-brute-force" && a.Source == "10.20.66.5");
    }

    [Fact]
    public void Success_after_failures_is_a_possible_compromise()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 3; i++)
        {
            engine.ProcessLog(Log("Failed password for aaron from 10.20.66.5 port 5000 ssh2", T0.AddSeconds(i * 20)));
        }

        engine.ProcessLog(Log("Accepted password for aaron from 10.20.66.5 port 5001 ssh2", T0.AddMinutes(2)));

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "login-after-failures");
        Assert.Equal(AlertSeverity.High, alert.Severity);
    }

    [Fact]
    public void Key_login_after_failures_for_other_users_is_medium()
    {
        // Yesterday's real lab case: attacker1..8 failed, then the admin logged in with his key from the same PC.
        AlertEngine engine = NewEngine();
        for (int i = 1; i <= 8; i++)
        {
            engine.ProcessLog(Log($"Invalid user attacker{i} from 10.20.20.1 port {50000 + i}", T0.AddSeconds(i)));
        }

        engine.ProcessLog(Log("Accepted publickey for aaron from 10.20.20.1 port 50100 ssh2: ED25519 SHA256:abc", T0.AddMinutes(2)));

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "login-after-failures");
        Assert.Equal(AlertSeverity.Medium, alert.Severity);
        Assert.Contains("other usernames", alert.Summary);
        Assert.Contains("attacker1", alert.Summary);
    }

    [Fact]
    public void Key_login_after_failures_for_the_same_user_stays_high()
    {
        AlertEngine engine = NewEngine();
        for (int i = 0; i < 3; i++)
        {
            engine.ProcessLog(Log($"Connection closed by authenticating user aaron 10.20.66.5 port {40000 + i} [preauth]", T0.AddSeconds(i)));
        }

        engine.ProcessLog(Log("Accepted publickey for aaron from 10.20.66.5 port 40100 ssh2", T0.AddMinutes(1)));

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "login-after-failures");
        Assert.Equal(AlertSeverity.High, alert.Severity);
        Assert.Contains("same account", alert.Summary);
    }

    [Fact]
    public void Risky_port_found_by_scanning_this_pc_is_low_and_explains_the_self_scan()
    {
        AlertEngine engine = NewEngine();
        var me = IPAddress.Parse("10.20.20.1");
        var host = new DiscoveredHost { Address = me, OpenPorts = [PortCatalog.Describe(445)] };
        var report = new InventoryReport(false, [new InventoryEntry(host, false, T0)]);

        engine.ProcessScan(report, T0, new HashSet<IPAddress> { me });

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "risky-service");
        Assert.Equal(AlertSeverity.Low, alert.Severity);
        Assert.Contains("self-scan", alert.Summary);
        Assert.Contains("nc -zv -w 2 10.20.20.1 445", alert.Response);
    }

    [Fact]
    public void An_open_alert_takes_the_new_severity_when_the_rule_re_evaluates()
    {
        // Real case: a Medium "SMB exposed" alert from an old build stayed Medium after the self-scan tuning.
        AlertEngine engine = NewEngine();
        var me = IPAddress.Parse("10.20.20.1");
        var report = new InventoryReport(false, [new InventoryEntry(new DiscoveredHost { Address = me, OpenPorts = [PortCatalog.Describe(445)] }, false, T0)]);

        engine.ProcessScan(report, T0);                                        // not known as this PC → Medium
        engine.ProcessScan(report, T0.AddMinutes(5), new HashSet<IPAddress> { me }); // now known as a self-scan → Low

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "risky-service");
        Assert.Equal(AlertSeverity.Low, alert.Severity);
        Assert.Contains("nc -zv", alert.Response);
    }

    [Fact]
    public void Firewall_blocks_from_this_pc_are_a_low_self_scan_not_an_attack()
    {
        // Real case: a Qorvaxis scan of web01 (15 ports) was blocked by UFW and came back as "Port scan from 10.20.20.1".
        AlertEngine engine = new(Path.Combine(_folder, "alerts.json")) { ThisPcAddresses = () => new HashSet<IPAddress> { IPAddress.Parse("10.20.20.1") } };
        for (int port = 1; port <= 12; port++)
        {
            engine.ProcessLog(Log($"[UFW BLOCK] IN=enp0s8 OUT= SRC=10.20.20.1 DST=10.20.20.10 LEN=52 PROTO=TCP SPT=50000 DPT={port} SYN", T0.AddSeconds(port), severity: 4));
        }

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "port-scan");
        Assert.Equal(AlertSeverity.Low, alert.Severity);
        Assert.Contains("your own Qorvaxis scan", alert.Title);
    }

    [Fact]
    public void Denied_packets_on_many_ports_are_a_port_scan()
    {
        AlertEngine engine = NewEngine();
        for (int port = 20; port < 32; port++)
        {
            engine.ProcessLog(Log($"%SEC-6-IPACCESSLOGP: list 110 denied tcp 10.20.66.5(40112) -> 10.20.20.10({port}), 1 packet", T0.AddSeconds(port - 20), "10.20.99.1"));
        }

        Alert alert = Assert.Single(engine.Snapshot(), a => a.RuleId == "port-scan");
        Assert.Equal("10.20.66.5", alert.Source);
        Assert.Contains("T1046", alert.Mitre);
    }

    [Fact]
    public void Ufw_blocks_are_recognized_as_a_port_scan()
    {
        AlertEngine engine = NewEngine();
        for (int port = 1000; port < 1010; port++)
        {
            engine.ProcessLog(Log($"[UFW BLOCK] IN=enp0s8 OUT= MAC=08:00 SRC=10.20.66.5 DST=10.20.20.10 LEN=44 PROTO=TCP SPT=40000 DPT={port} SYN", T0.AddSeconds(port - 1000)));
        }

        Assert.Contains(engine.Snapshot(), a => a.RuleId == "port-scan");
    }

    [Fact]
    public void Interface_down_raises_a_low_alert()
    {
        AlertEngine engine = NewEngine();

        engine.ProcessLog(Log("%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down", T0, "10.20.99.1", 3));

        Alert alert = Assert.Single(engine.Snapshot());
        Assert.Equal("interface-down", alert.RuleId);
        Assert.Equal("GigabitEthernet0/1", alert.Target);
    }

    [Fact]
    public void Scan_alerts_new_devices_mac_changes_and_telnet()
    {
        AlertEngine engine = NewEngine();
        var host = new DiscoveredHost
        {
            Address = IPAddress.Parse("10.20.66.5"),
            MacAddress = "08:00:27:C4:7E:91",
            OpenPorts = [PortCatalog.Describe(23)],
        };
        var report = new InventoryReport(false, [new InventoryEntry(host, true, T0)], [new MacChange("10.20.20.1", "0A:00:27:00:00:01", "08:00:27:C4:7E:91")]);

        engine.ProcessScan(report, T0);

        IReadOnlyList<Alert> alerts = engine.Snapshot();
        Assert.Contains(alerts, a => a.RuleId == "new-device");
        Assert.Contains(alerts, a => a.RuleId == "mac-change" && a.Severity == AlertSeverity.High);
        Assert.Contains(alerts, a => a.RuleId == "risky-service" && a.Target == "23");
    }

    [Fact]
    public void Repeated_scans_update_instead_of_duplicating()
    {
        AlertEngine engine = NewEngine();
        var host = new DiscoveredHost { Address = IPAddress.Parse("10.20.20.10"), OpenPorts = [PortCatalog.Describe(23)] };
        var report = new InventoryReport(false, [new InventoryEntry(host, false, T0)]);

        engine.ProcessScan(report, T0);
        engine.ProcessScan(report, T0.AddMinutes(5));

        Alert alert = Assert.Single(engine.Snapshot());
        Assert.Equal(2, alert.Count);
    }

    [Fact]
    public void Resolved_alert_is_not_updated_and_a_new_one_opens()
    {
        AlertEngine engine = NewEngine();
        engine.ProcessLog(Log("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", T0, "10.20.99.1"));
        engine.SetStatus(engine.Snapshot()[0].Id, AlertStatus.Resolved);

        engine.ProcessLog(Log("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", T0.AddMinutes(1), "10.20.99.1"));

        Assert.Equal(2, engine.Snapshot().Count);
        Assert.Equal(1, engine.ActiveCount);
    }

    [Fact]
    public void Alerts_survive_a_restart()
    {
        AlertEngine engine = NewEngine();
        engine.ProcessLog(Log("%LINK-3-UPDOWN: Interface Gi0/1, changed state to down", T0, "10.20.99.1"));

        AlertEngine reopened = NewEngine();

        Assert.Single(reopened.Snapshot());
    }

    [Fact]
    public void Config_change_and_failed_hardening_raise_alerts()
    {
        AlertEngine engine = NewEngine();
        var device = new DeviceProfile { Name = "R1", Host = "10.20.99.1" };
        AuditReport audit = HardeningAuditor.AuditCiscoIos("hostname R1\nline vty 0 4\n transport input telnet ssh\n");
        DiffResult diff = ConfigDiff.Compare("hostname R1\n", "hostname R1\nusername backup privilege 15 password 0 x\n");

        engine.ProcessDeviceCheck(device, audit, diff, T0);

        Assert.Contains(engine.Snapshot(), a => a.RuleId == "config-changed");
        Assert.Contains(engine.Snapshot(), a => a.RuleId == "hardening");
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }
}
