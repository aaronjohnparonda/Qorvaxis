using System.Net;
using System.Net.Sockets;
using Qorvaxis.Core.Networking;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Tests;

public class HostScannerTests
{
    [Fact]
    public async Task Listening_port_is_reported_open()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        bool open = await new HostScanner().IsPortOpenAsync(IPAddress.Loopback, port, CancellationToken.None);

        Assert.True(open);
    }

    [Fact]
    public async Task Closed_port_is_reported_closed()
    {
        // Grab a free port, then release it so nothing listens there.
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        bool open = await new HostScanner().IsPortOpenAsync(IPAddress.Loopback, port, CancellationToken.None);

        Assert.False(open);
    }

    [Fact]
    public async Task Oversized_range_is_refused()
    {
        var scanner = new HostScanner();

        await Assert.ThrowsAsync<ArgumentException>(
            () => scanner.ScanAsync(Ipv4Range.Parse("10.0.0.0/16"), ScanMode.PingSweep));
    }

    [Fact]
    public async Task Cancelled_scan_stops()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => new HostScanner().ScanAsync(Ipv4Range.Parse("10.20.20.0/24"), ScanMode.PingSweep, null, cts.Token));
    }

    [Fact]
    public void Risky_ports_are_flagged()
    {
        Assert.True(PortCatalog.Describe(23).IsRisky);
        Assert.False(PortCatalog.Describe(22).IsRisky);
        Assert.Equal("Unknown", PortCatalog.Describe(49152).Service);
    }
}
