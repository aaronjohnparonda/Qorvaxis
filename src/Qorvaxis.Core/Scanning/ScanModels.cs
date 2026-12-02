using System.Net;

namespace Qorvaxis.Core.Scanning;

public enum ScanMode
{
    /// <summary>Only find which hosts are alive (ICMP ping + ARP).</summary>
    PingSweep,

    /// <summary>Find live hosts, then check the common TCP ports on each.</summary>
    PingAndCommonPorts,
}

/// <summary>A device found during a scan.</summary>
public sealed class DiscoveredHost
{
    public required IPAddress Address { get; init; }

    /// <summary>Hardware (MAC) address learned through ARP. Only available on your own subnet.</summary>
    public string? MacAddress { get; init; }

    /// <summary>Name from a reverse DNS (PTR) lookup, if the network has one.</summary>
    public string? Hostname { get; init; }

    public bool RepliedToPing { get; init; }

    public long? RoundTripMs { get; init; }

    public IReadOnlyList<PortInfo> OpenPorts { get; init; } = [];
}

/// <summary>Progress report while a scan runs.</summary>
public sealed record ScanProgress(int Completed, int Total, int Found)
{
    public double Percent => Total == 0 ? 0 : 100.0 * Completed / Total;
}
