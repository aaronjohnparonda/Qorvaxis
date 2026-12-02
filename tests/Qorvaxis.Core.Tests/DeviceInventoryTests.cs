using System.Net;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Tests;

public sealed class DeviceInventoryTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "qorvaxis-tests-" + Guid.NewGuid().ToString("N"));

    private string InventoryPath => Path.Combine(_folder, "known-devices.json");

    private static DiscoveredHost Host(string ip, string? mac = null) =>
        new() { Address = IPAddress.Parse(ip), MacAddress = mac };

    [Fact]
    public void First_scan_is_a_baseline_with_nothing_new()
    {
        var inventory = new DeviceInventory(InventoryPath);

        InventoryReport report = inventory.Reconcile([Host("10.20.20.10", "08:00:27:9F:21:0A")], DateTime.UtcNow);

        Assert.True(report.IsBaseline);
        Assert.Equal(0, report.NewCount);
    }

    [Fact]
    public void Unknown_device_on_a_later_scan_is_new()
    {
        var inventory = new DeviceInventory(InventoryPath);
        inventory.Reconcile([Host("10.20.20.10", "08:00:27:9F:21:0A")], DateTime.UtcNow);

        InventoryReport report = inventory.Reconcile(
            [Host("10.20.20.10", "08:00:27:9F:21:0A"), Host("10.20.66.5", "08:00:27:C4:7E:91")],
            DateTime.UtcNow);

        Assert.False(report.IsBaseline);
        Assert.Equal(1, report.NewCount);
        Assert.Equal("10.20.66.5", report.Entries.Single(e => e.IsNew).Host.Address.ToString());
    }

    [Fact]
    public void Same_mac_with_a_new_ip_is_not_new()
    {
        var inventory = new DeviceInventory(InventoryPath);
        inventory.Reconcile([Host("10.20.20.10", "08:00:27:9F:21:0A")], DateTime.UtcNow);

        InventoryReport report = inventory.Reconcile([Host("10.20.20.11", "08:00:27:9F:21:0A")], DateTime.UtcNow);

        Assert.Equal(0, report.NewCount);
    }

    [Fact]
    public void Inventory_survives_a_restart()
    {
        DateTime firstSeen = new(2026, 11, 28, 1, 0, 0, DateTimeKind.Utc);
        new DeviceInventory(InventoryPath).Reconcile([Host("10.20.20.10", "08:00:27:9F:21:0A")], firstSeen);

        var reopened = new DeviceInventory(InventoryPath);
        InventoryReport report = reopened.Reconcile([Host("10.20.20.10", "08:00:27:9F:21:0A")], DateTime.UtcNow);

        Assert.Equal(1, reopened.Count);
        Assert.Equal(firstSeen, report.Entries.Single().FirstSeenUtc);
    }

    [Fact]
    public void Corrupt_file_starts_a_fresh_baseline()
    {
        Directory.CreateDirectory(_folder);
        File.WriteAllText(InventoryPath, "{ not json");

        InventoryReport report = new DeviceInventory(InventoryPath).Reconcile([Host("127.0.0.1")], DateTime.UtcNow);

        Assert.True(report.IsBaseline);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }
}
