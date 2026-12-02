namespace Qorvaxis.Core.Logging;

/// <summary>One syslog message received from a device.</summary>
/// <remarks>
/// Networking concept: every syslog message starts with a priority, &lt;PRI&gt;, where
/// PRI = facility × 8 + severity. Severity runs from 0 (Emergency) to 7 (Debug): the lower
/// the number, the more serious the message. Cisco's "%LINK-3-UPDOWN" carries the same
/// severity in its middle number (3 = Error).
/// </remarks>
public sealed record SyslogMessage(
    DateTime ReceivedAt,
    string SourceIp,
    int Facility,
    int Severity,
    string Hostname,
    string AppName,
    string Message,
    string Raw)
{
    public static readonly string[] SeverityNames =
        ["EMERG", "ALERT", "CRIT", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"];

    public static readonly string[] SeverityDescriptions =
    [
        "Emergency: system is unusable",
        "Alert: action must be taken immediately",
        "Critical: critical conditions",
        "Error: error conditions",
        "Warning: warning conditions",
        "Notice: normal but significant",
        "Informational: normal messages",
        "Debug: debugging detail",
    ];

    public static readonly string[] FacilityNames =
    [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
        "authpriv", "ftp", "ntp", "audit", "alert", "clock",
        "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
    ];

    public string SeverityName => SeverityNames[Math.Clamp(Severity, 0, 7)];

    public string FacilityName => Facility is >= 0 and < 24 ? FacilityNames[Facility] : Facility.ToString();

    /// <summary>The device name if the message carried one, else its IP.</summary>
    public string Source => string.IsNullOrWhiteSpace(Hostname) ? SourceIp : Hostname;
}
