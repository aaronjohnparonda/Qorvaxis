using System.Net;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.App.ViewModels;

/// <summary>An open port shown as a small chip. Risky ones are shown in red.</summary>
public sealed record PortChip(string Label, bool IsRisky, string Tooltip);

/// <summary>One row in the Scanner results table.</summary>
public sealed class HostRowViewModel
{
    public HostRowViewModel(InventoryEntry entry, bool portsChecked, bool isThisPc = false)
    {
        DiscoveredHost host = entry.Host;

        Ip = host.Address.ToString();
        Mac = host.MacAddress ?? "—";
        DeviceName = host.Hostname
            ?? (IPAddress.IsLoopback(host.Address) ? "This PC (loopback)" : isThisPc ? "This PC" : "Unknown host");
        Reachability = isThisPc
            ? "this PC · self-scan, firewall bypassed"
            : host.RepliedToPing
                ? $"ping reply · {(host.RoundTripMs is null or 0 ? "<1" : host.RoundTripMs.ToString())} ms"
                : "no ping reply · found by ARP";

        IsNew = entry.IsNew;
        StatusLabel = IsNew ? "New · Unknown" : "Online";

        Ports = host.OpenPorts
            .Select(p => new PortChip(
                p.Label,
                p.IsRisky,
                p.RiskReason ?? $"{p.Service} is open: the host completed a TCP handshake on port {p.Port}."))
            .ToList();
        PortsEmptyText = Ports.Count > 0 ? string.Empty : portsChecked ? "none open" : "not checked";

        DateTime firstSeen = entry.FirstSeenUtc.ToLocalTime();
        FirstSeen = firstSeen.Date == DateTime.Today ? $"Today {firstSeen:HH:mm}" : firstSeen.ToString("MMM d");
    }

    public string Ip { get; }

    public string Mac { get; }

    public string DeviceName { get; }

    public string Reachability { get; }

    public bool IsNew { get; }

    public string StatusLabel { get; }

    public IReadOnlyList<PortChip> Ports { get; }

    public string PortsEmptyText { get; }

    public string FirstSeen { get; }
}
