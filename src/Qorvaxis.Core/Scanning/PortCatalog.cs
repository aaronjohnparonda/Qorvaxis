namespace Qorvaxis.Core.Scanning;

/// <summary>A TCP port and what normally listens on it.</summary>
public sealed record PortInfo(int Port, string Service, bool IsRisky = false, string? RiskReason = null)
{
    public string Label => $"{Port} {Service}";
}

/// <summary>
/// The "common ports" Qorvaxis checks. These are the services you'll meet most often
/// on a CCNA / Security+ exam and on real networks.
/// </summary>
public static class PortCatalog
{
    public static IReadOnlyList<PortInfo> Common { get; } =
    [
        new(21, "FTP", true, "FTP sends usernames and passwords in plain text."),
        new(22, "SSH"),
        new(23, "Telnet", true, "Telnet sends everything, including passwords, in plain text. Use SSH instead."),
        new(25, "SMTP"),
        new(53, "DNS"),
        new(80, "HTTP"),
        new(110, "POP3"),
        new(135, "MSRPC"),
        new(139, "NetBIOS", true, "Legacy Windows file sharing, often abused for reconnaissance."),
        new(143, "IMAP"),
        new(443, "HTTPS"),
        new(445, "SMB", true, "Windows file sharing. A frequent ransomware and worm target if exposed."),
        new(3389, "RDP", true, "Remote Desktop. A top brute-force target when reachable."),
        new(5985, "WinRM"),
        new(8080, "HTTP-Alt"),
    ];

    private static readonly Dictionary<int, PortInfo> ByPort = Common.ToDictionary(p => p.Port);

    public static PortInfo Describe(int port) =>
        ByPort.TryGetValue(port, out PortInfo? info) ? info : new PortInfo(port, "Unknown");
}
