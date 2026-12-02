using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Qorvaxis.Core.Networking;

namespace Qorvaxis.Core.Scanning;

/// <summary>
/// Finds live hosts in an IPv4 range and checks which common TCP ports they have open.
/// </summary>
/// <remarks>
/// What happens on the wire for each address:
/// 1. ICMP Echo Request (ping). An Echo Reply means the host is up.
/// 2. ARP request for its MAC address (local subnet only). Catches hosts whose firewall blocks ping.
/// 3. For live hosts: a TCP connect to each common port. SYN → SYN-ACK means open;
///    RST or no answer means closed or filtered. The connection is closed straight away.
/// 4. Reverse DNS (PTR) lookup for a hostname.
/// </remarks>
public sealed class HostScanner
{
    private static readonly byte[] PingPayload = "QORVAXIS-PING"u8.ToArray();

    public TimeSpan PingTimeout { get; init; } = TimeSpan.FromMilliseconds(1000);

    public TimeSpan PortTimeout { get; init; } = TimeSpan.FromMilliseconds(600);

    public TimeSpan HostnameTimeout { get; init; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>How many addresses are probed at the same time.</summary>
    public int MaxParallelHosts { get; init; } = 64;

    public IReadOnlyList<PortInfo> PortsToCheck { get; init; } = PortCatalog.Common;

    public async Task<IReadOnlyList<DiscoveredHost>> ScanAsync(
        Ipv4Range range,
        ScanMode mode,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(range);
        if (range.HostCount > Ipv4Range.MaxScanHosts)
        {
            throw new ArgumentException(
                $"{range} has {range.HostCount:N0} addresses. Qorvaxis scans at most {Ipv4Range.MaxScanHosts:N0} (a /20) at a time.",
                nameof(range));
        }

        List<IPAddress> addresses = range.Hosts().ToList();
        var found = new ConcurrentBag<DiscoveredHost>();
        int completed = 0;
        using var gate = new SemaphoreSlim(MaxParallelHosts);

        progress?.Report(new ScanProgress(0, addresses.Count, 0));

        IEnumerable<Task> probes = addresses.Select(async address =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                DiscoveredHost? host = await ProbeHostAsync(address, mode, cancellationToken).ConfigureAwait(false);
                if (host is not null)
                {
                    found.Add(host);
                }
            }
            finally
            {
                gate.Release();
                int done = Interlocked.Increment(ref completed);
                progress?.Report(new ScanProgress(done, addresses.Count, found.Count));
            }
        });

        await Task.WhenAll(probes).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        return found.OrderBy(h => Ipv4Range.ToUInt(h.Address)).ToList();
    }

    /// <summary>Probes one address. Returns null when nothing answered.</summary>
    public async Task<DiscoveredHost?> ProbeHostAsync(IPAddress address, ScanMode mode, CancellationToken cancellationToken)
    {
        (bool replied, long? roundTrip) = await PingAsync(address, cancellationToken).ConfigureAwait(false);

        // ARP blocks for a few seconds when nobody answers, so run it off the calling thread.
        string? mac = await Task.Run(() => ArpResolver.TryResolve(address), cancellationToken).ConfigureAwait(false);

        if (!replied && mac is null)
        {
            return null;
        }

        IReadOnlyList<PortInfo> openPorts = mode == ScanMode.PingAndCommonPorts
            ? await FindOpenPortsAsync(address, cancellationToken).ConfigureAwait(false)
            : [];

        string? hostname = await ResolveHostnameAsync(address, cancellationToken).ConfigureAwait(false);

        return new DiscoveredHost
        {
            Address = address,
            MacAddress = mac,
            Hostname = hostname,
            RepliedToPing = replied,
            RoundTripMs = roundTrip,
            OpenPorts = openPorts,
        };
    }

    public async Task<IReadOnlyList<PortInfo>> FindOpenPortsAsync(IPAddress address, CancellationToken cancellationToken)
    {
        bool[] open = await Task.WhenAll(PortsToCheck.Select(p => IsPortOpenAsync(address, p.Port, cancellationToken)))
            .ConfigureAwait(false);

        return PortsToCheck.Where((_, i) => open[i]).ToList();
    }

    /// <summary>TCP connect check: true when the three-way handshake completes.</summary>
    public async Task<bool> IsPortOpenAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        using var client = new TcpClient(AddressFamily.InterNetwork);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(PortTimeout);

        try
        {
            await client.ConnectAsync(address, port, timeout.Token).ConfigureAwait(false);
            return true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false; // no answer in time: filtered by a firewall, or nothing there
        }
        catch (SocketException)
        {
            return false; // RST: the host is up but nothing listens on this port
        }
    }

    private async Task<(bool Replied, long? RoundTripMs)> PingAsync(IPAddress address, CancellationToken cancellationToken)
    {
        try
        {
            using var ping = new Ping();
            PingReply reply = await ping.SendPingAsync(address, PingTimeout, PingPayload, null, cancellationToken)
                .ConfigureAwait(false);
            return reply.Status == IPStatus.Success ? (true, reply.RoundtripTime) : (false, null);
        }
        catch (PingException)
        {
            return (false, null);
        }
    }

    private async Task<string?> ResolveHostnameAsync(IPAddress address, CancellationToken cancellationToken)
    {
        try
        {
            IPHostEntry entry = await Dns.GetHostEntryAsync(address.ToString(), cancellationToken)
                .WaitAsync(HostnameTimeout, cancellationToken)
                .ConfigureAwait(false);

            return string.IsNullOrWhiteSpace(entry.HostName) || entry.HostName == address.ToString()
                ? null
                : entry.HostName;
        }
        catch (Exception ex) when (ex is SocketException or TimeoutException or ArgumentException)
        {
            return null;
        }
    }
}
