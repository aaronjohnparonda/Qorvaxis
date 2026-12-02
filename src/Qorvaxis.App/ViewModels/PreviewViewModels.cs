namespace Qorvaxis.App.ViewModels;

// These three modules are previews: they show sample data so you can see where the project
// is heading. Each one becomes live in its own phase, after you've learned the concept by hand.

public sealed record LogLine(string Time, string Severity, string Source, string Message);

/// <summary>Logs module preview. Goes live in Phase 2 (Syslog server on UDP 514).</summary>
public sealed class LogsViewModel
{
    public IReadOnlyList<LogLine> Lines { get; } =
    [
        new("14:02:31", "ERROR", "web01", "sshd: Failed password for root from 10.20.66.5 port 51244 ssh2"),
        new("14:02:30", "ERROR", "web01", "sshd: Failed password for root from 10.20.66.5 port 51242 ssh2"),
        new("14:02:29", "ERROR", "web01", "sshd: Failed password for admin from 10.20.66.5 port 51240 ssh2"),
        new("14:01:52", "WARNING", "R1", "%SEC-6-IPACCESSLOGP: list 110 denied tcp 10.20.66.5(40112) -> 10.20.99.1(23)"),
        new("13:58:04", "NOTICE", "SW1", "%LINK-3-UPDOWN: Interface Gi0/3, changed state to up"),
        new("13:41:17", "INFO", "web01", "sshd: Accepted publickey for aaron from 10.20.99.50 port 50311 ssh2"),
        new("13:30:00", "INFO", "R1", "%SYS-5-CONFIG_I: Configured from console by aaron on vty0 (10.20.99.50)"),
        new("13:12:45", "NOTICE", "R1", "%NTP-5-PEERSYNC: NTP synced to peer 10.20.99.50"),
    ];
}

public sealed record AuditCheck(string Rule, string Command, bool Passed)
{
    public string Result => Passed ? "PASS" : "FAIL";
}

/// <summary>Device Config module preview. Goes live in Phase 3 (SSH backups and hardening audit).</summary>
public sealed class DeviceConfigViewModel
{
    public IReadOnlyList<AuditCheck> Checks { get; } =
    [
        new("SSH version 2 only", "ip ssh version 2", true),
        new("Telnet disabled on VTY lines", "transport input ssh", false),
        new("Passwords encrypted", "service password-encryption", true),
        new("Enable secret (not enable password)", "enable secret", true),
        new("Login brute-force protection", "login block-for", false),
        new("Warning banner set", "banner motd", true),
        new("Logging to Qorvaxis syslog", "logging host", true),
        new("NTP time source configured", "ntp server", true),
        new("Idle sessions time out", "exec-timeout", false),
        new("HTTP server disabled", "no ip http server", true),
    ];

    public string Score => $"{Checks.Count(c => c.Passed)} / {Checks.Count}";
}

public sealed record AlertItem(string Severity, string Title, string Detail, string Time);

/// <summary>Alerts module preview. Goes live in Phase 4 (detection rules and red vs. blue exercises).</summary>
public sealed class AlertsViewModel
{
    public IReadOnlyList<AlertItem> Items { get; } =
    [
        new("HIGH", "SSH brute force", "25 failed logins on web01 from 10.20.66.5 in 60 s", "14:02"),
        new("MEDIUM", "Port scan", "10.20.66.5 probed 500 ports on 10.20.20.10", "14:00"),
        new("LOW", "New unknown device", "10.20.66.5 joined the network", "13:58"),
    ];
}
