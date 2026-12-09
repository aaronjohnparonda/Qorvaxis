using System.Text.RegularExpressions;

namespace Qorvaxis.Core.Devices;

/// <summary>One hardening check and its result.</summary>
public sealed record AuditFinding(string Rule, bool Passed, string Detail, string Fix, string Why);

public sealed record AuditReport(IReadOnlyList<AuditFinding> Findings)
{
    public int PassedCount => Findings.Count(f => f.Passed);

    public int FailedCount => Findings.Count - PassedCount;

    public string Score => $"{PassedCount} / {Findings.Count}";
}

/// <summary>
/// Checks a configuration against a hardening checklist, like the CIS Benchmarks used in
/// real audits. Each finding explains why it matters and the exact command to fix it.
/// </summary>
public static partial class HardeningAuditor
{
    public static AuditReport Audit(DeviceKind kind, string config) => kind switch
    {
        DeviceKind.CiscoIos => AuditCiscoIos(config),
        _ => AuditLinuxSsh(config),
    };

    // ------------------------------------------------------------------ Cisco IOS

    [GeneratedRegex(@"^username\s+\S+.*\spassword\s", RegexOptions.Multiline)]
    private static partial Regex CiscoUserPasswordPattern();

    [GeneratedRegex(@"^logging\s+(host\s+)?\d{1,3}(\.\d{1,3}){3}", RegexOptions.Multiline)]
    private static partial Regex CiscoLoggingHostPattern();

    [GeneratedRegex(@"^\s*exec-timeout\s+0(\s+0)?\s*$", RegexOptions.Multiline)]
    private static partial Regex CiscoNoTimeoutPattern();

    /// <summary>The line Qorvaxis adds to Cisco backups with the result of "show ip ssh".</summary>
    public const string CiscoSshStatusPrefix = "! Qorvaxis: show ip ssh -> ";

    // "version 2.0" only: "version 1.99" means both v1 and v2 are accepted.
    [GeneratedRegex(@"^! Qorvaxis: show ip ssh -> SSH Enabled - version 2\.0\s*$")]
    private static partial Regex CiscoSshV2StatusPattern();

    public static AuditReport AuditCiscoIos(string config)
    {
        List<string> lines = ConfigDiff.Normalize(config).ToList();
        bool Has(string exact) => lines.Any(l => l.Trim() == exact);
        bool StartsWith(string prefix) => lines.Any(l => l.TrimStart().StartsWith(prefix, StringComparison.Ordinal));

        // VTY (remote login) sections and the transport they allow.
        var vtySections = Sections(lines, "line vty").ToList();
        var vtyAllowingTelnet = vtySections
            .Where(s => !s.Body.Any(l => l.Trim() == "transport input ssh"))
            .Select(s => s.Header)
            .ToList();

        bool hasUserWithPassword = CiscoUserPasswordPattern().IsMatch(string.Join('\n', lines));

        // SSH version: older IOS shows "ip ssh version 2"; newer IOS-XE removed SSHv1 and hides
        // that line, so Qorvaxis also records the device's own "show ip ssh" answer in the backup.
        bool sshV1Configured = Has("ip ssh version 1");
        bool sshV2Configured = Has("ip ssh version 2");
        bool sshV2Reported = lines.Any(l => CiscoSshV2StatusPattern().IsMatch(l));
        bool sshV2Only = !sshV1Configured && (sshV2Configured || sshV2Reported);

        return new AuditReport(
        [
            new("SSH version 2 only", sshV2Only,
                sshV1Configured ? "ip ssh version 1 is configured." :
                sshV2Configured ? "ip ssh version 2 is set." :
                sshV2Reported ? "The device reports SSH version 2.0 only (show ip ssh). Newer IOS-XE hides 'ip ssh version 2' because SSHv1 was removed." :
                "SSH version 1 may still be accepted.",
                "ip ssh version 2",
                "SSHv1 has known cryptographic weaknesses."),

            new("Telnet disabled on VTY lines", vtySections.Count > 0 && vtyAllowingTelnet.Count == 0,
                vtySections.Count == 0
                    ? "No line vty sections found in the configuration."
                    : vtyAllowingTelnet.Count == 0
                        ? "All VTY lines accept SSH only."
                        : $"Not SSH-only: {string.Join(", ", vtyAllowingTelnet)}.",
                "line vty 0 15\n transport input ssh",
                "Telnet sends usernames and passwords in plain text that anyone on the path can capture."),

            new("Passwords encrypted in the config", Has("service password-encryption"),
                Has("service password-encryption") ? "service password-encryption is on." : "Type-0 passwords would be visible in show run.",
                "service password-encryption",
                "Stops passwords being readable by anyone who sees the configuration or a backup of it."),

            new("Enable secret (not enable password)", StartsWith("enable secret") && !StartsWith("enable password"),
                StartsWith("enable password") ? "An 'enable password' (weak, reversible) is configured." :
                StartsWith("enable secret") ? "enable secret is set." : "No enable secret is configured.",
                "no enable password\nenable secret <strong-password>",
                "'enable secret' is stored as a one-way hash; 'enable password' is easily reversed."),

            new("Local users stored as secret", !hasUserWithPassword,
                hasUserWithPassword ? "At least one 'username … password' line uses a weak password type." : "Local user passwords use 'secret'.",
                "username <name> privilege 15 secret <strong-password>",
                "'password' types 0 and 7 can be decoded in seconds; 'secret' uses a strong hash."),

            new("Login brute-force protection", StartsWith("login block-for"),
                StartsWith("login block-for") ? "login block-for is configured." : "Unlimited login attempts are allowed.",
                "login block-for 120 attempts 3 within 60",
                "Blocks password-guessing attacks against SSH after a few failures."),

            new("Warning banner set", StartsWith("banner motd") || StartsWith("banner login"),
                StartsWith("banner motd") || StartsWith("banner login") ? "A login banner is configured." : "No banner is shown before login.",
                "banner motd ^Authorized access only. Activity is monitored.^",
                "A legal warning supports prosecution of unauthorized access in many countries."),

            new("Logs sent to a syslog server", CiscoLoggingHostPattern().IsMatch(string.Join('\n', lines)),
                CiscoLoggingHostPattern().IsMatch(string.Join('\n', lines)) ? "A remote logging host is configured." : "Logs stay only on the device and are lost on reboot.",
                "logging host <qorvaxis-ip>\nlogging trap informational",
                "Central logs survive a reboot or a wiped device, and feed detection (Qorvaxis Alerts)."),

            new("NTP time source configured", StartsWith("ntp server"),
                StartsWith("ntp server") ? "An NTP server is configured." : "The clock is not synchronized.",
                "ntp server <ntp-server-ip>",
                "Without correct time, logs from different devices can't be lined up as evidence."),

            new("Timestamps on log messages", StartsWith("service timestamps log datetime"),
                StartsWith("service timestamps log datetime") ? "Log messages carry date and time." : "Log messages show uptime instead of real time.",
                "service timestamps log datetime msec localtime show-timezone",
                "Real timestamps make log investigation possible."),

            new("Idle sessions time out", !CiscoNoTimeoutPattern().IsMatch(string.Join('\n', lines)),
                CiscoNoTimeoutPattern().IsMatch(string.Join('\n', lines)) ? "exec-timeout 0 disables the idle timeout." : "Idle sessions are disconnected (default 10 minutes or configured).",
                "line vty 0 15\n exec-timeout 10 0",
                "An abandoned logged-in session is an open door."),

            new("HTTP server disabled", !Has("ip http server"),
                Has("ip http server") ? "The unencrypted HTTP management server is on." : "The plain HTTP server is off.",
                "no ip http server",
                "The web interface over plain HTTP exposes credentials and adds attack surface."),
        ]);
    }

    private static IEnumerable<(string Header, List<string> Body)> Sections(List<string> lines, string headerPrefix)
    {
        for (int i = 0; i < lines.Count; i++)
        {
            if (!lines[i].StartsWith(headerPrefix, StringComparison.Ordinal))
            {
                continue;
            }

            var body = new List<string>();
            int j = i + 1;
            while (j < lines.Count && lines[j].StartsWith(' '))
            {
                body.Add(lines[j]);
                j++;
            }

            yield return (lines[i].Trim(), body);
        }
    }

    // ------------------------------------------------------------------ Linux sshd_config

    /// <summary>
    /// Audits OpenSSH server settings. Like sshd itself, the first value found for each keyword
    /// wins, and settings inside "Match" blocks are ignored.
    /// </summary>
    public static AuditReport AuditLinuxSsh(string config)
    {
        Dictionary<string, string> settings = ParseSshd(config);
        string Get(string key, string fallback) => settings.TryGetValue(key.ToLowerInvariant(), out string? v) ? v : fallback;

        string rootLogin = Get("PermitRootLogin", "prohibit-password");
        string passwordAuth = Get("PasswordAuthentication", "yes");
        string emptyPasswords = Get("PermitEmptyPasswords", "no");
        int maxAuthTries = int.TryParse(Get("MaxAuthTries", "6"), out int tries) ? tries : 6;
        int graceSeconds = ParseSshTime(Get("LoginGraceTime", "120"));
        int aliveInterval = int.TryParse(Get("ClientAliveInterval", "0"), out int alive) ? alive : 0;
        string x11 = Get("X11Forwarding", "no");
        string banner = Get("Banner", "none");
        bool restrictsUsers = settings.ContainsKey("allowusers") || settings.ContainsKey("allowgroups");

        return new AuditReport(
        [
            new("Root can't log in with a password", !rootLogin.Equals("yes", StringComparison.OrdinalIgnoreCase),
                $"PermitRootLogin {rootLogin}",
                "PermitRootLogin no",
                "root is the first account every attacker tries."),

            new("Password logins disabled (SSH keys only)", passwordAuth.Equals("no", StringComparison.OrdinalIgnoreCase),
                $"PasswordAuthentication {passwordAuth}",
                "PasswordAuthentication no   # set up SSH keys first, or you'll lock yourself out",
                "Keys can't be guessed; passwords can be brute-forced."),

            new("Empty passwords refused", !emptyPasswords.Equals("yes", StringComparison.OrdinalIgnoreCase),
                $"PermitEmptyPasswords {emptyPasswords}",
                "PermitEmptyPasswords no",
                "An account with no password must never be reachable over the network."),

            new("Login attempts limited", maxAuthTries <= 4,
                $"MaxAuthTries {maxAuthTries}",
                "MaxAuthTries 3",
                "Fewer guesses per connection slows brute-force attacks."),

            new("Short login grace time", graceSeconds is > 0 and <= 60,
                $"LoginGraceTime {graceSeconds}s",
                "LoginGraceTime 30",
                "Unauthenticated connections held open can be used to exhaust the server."),

            new("Idle sessions time out", aliveInterval > 0,
                $"ClientAliveInterval {aliveInterval}",
                "ClientAliveInterval 300\nClientAliveCountMax 2",
                "Abandoned sessions are disconnected instead of staying logged in forever."),

            new("X11 forwarding disabled", !x11.Equals("yes", StringComparison.OrdinalIgnoreCase),
                $"X11Forwarding {x11}",
                "X11Forwarding no",
                "A server doesn't need graphical forwarding; it's extra attack surface."),

            new("Warning banner set", !banner.Equals("none", StringComparison.OrdinalIgnoreCase),
                $"Banner {banner}",
                "Banner /etc/issue.net",
                "A legal warning before login supports action against unauthorized access."),

            new("Allowed users restricted", restrictsUsers,
                restrictsUsers ? "AllowUsers/AllowGroups is set." : "Any local account may log in over SSH.",
                "AllowUsers aaron",
                "Limits SSH to the accounts that actually need it."),
        ]);
    }

    private static Dictionary<string, string> ParseSshd(string config)
    {
        var settings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string rawLine in ConfigDiff.Normalize(config))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] parts = line.Split([' ', '\t', '='], 2, StringSplitOptions.RemoveEmptyEntries);
            string key = parts[0].ToLowerInvariant();
            if (key == "match")
            {
                break; // everything after the first Match applies only to specific users/hosts
            }

            if (parts.Length == 2 && !settings.ContainsKey(key))
            {
                settings[key] = parts[1].Trim();
            }
        }

        return settings;
    }

    /// <summary>Converts sshd time values like "120", "30s", "2m" or "1m30s" to seconds.</summary>
    public static int ParseSshTime(string value)
    {
        int total = 0;
        int number = 0;
        bool any = false;
        foreach (char c in value.Trim().ToLowerInvariant())
        {
            if (char.IsDigit(c))
            {
                number = number * 10 + (c - '0');
                any = true;
                continue;
            }

            total += c switch
            {
                's' => number,
                'm' => number * 60,
                'h' => number * 3600,
                _ => 0,
            };
            number = 0;
        }

        return any ? total + number : 0;
    }
}
