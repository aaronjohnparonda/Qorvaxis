using System.Text.Json;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Inventory;

/// <summary>A device Qorvaxis has seen before.</summary>
public sealed record KnownDevice(string Key, string LastIp, string? MacAddress, DateTime FirstSeenUtc, DateTime LastSeenUtc);

/// <summary>One scanned host, matched against the inventory.</summary>
public sealed record InventoryEntry(DiscoveredHost Host, bool IsNew, DateTime FirstSeenUtc);

/// <summary>An IP address that now answers with a different MAC address than before.</summary>
public sealed record MacChange(string IpAddress, string OldMac, string NewMac);

/// <summary>The result of comparing a scan with the inventory.</summary>
public sealed record InventoryReport(bool IsBaseline, IReadOnlyList<InventoryEntry> Entries, IReadOnlyList<MacChange>? MacChanges = null)
{
    public int NewCount => Entries.Count(e => e.IsNew);

    public IReadOnlyList<MacChange> MacChangesOrEmpty => MacChanges ?? [];
}

/// <summary>
/// Remembers every device ever seen, so the next scan can flag new, unknown ones.
/// </summary>
/// <remarks>
/// Security concept: an asset inventory. You can't protect what you don't know exists, so
/// "a device we've never seen just joined the network" is one of the most useful alerts there is.
/// The very first scan becomes the baseline: everything found then counts as known.
/// Devices are matched by MAC address when available, because IPs from DHCP can change.
/// </remarks>
public sealed class DeviceInventory
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly string _path;
    private readonly Dictionary<string, KnownDevice> _devices;
    private readonly Lock _sync = new();

    public DeviceInventory(string path)
    {
        _path = path;
        _devices = Load(path).ToDictionary(d => d.Key);
    }

    public static string DefaultPath => Common.AppPaths.File("known-devices.json");

    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _devices.Count;
            }
        }
    }

    public static string KeyFor(DiscoveredHost host) =>
        host.MacAddress is { Length: > 0 } mac ? $"mac:{mac.ToUpperInvariant()}" : $"ip:{host.Address}";

    /// <summary>Compares a scan with the inventory, records new devices and saves.</summary>
    public InventoryReport Reconcile(IEnumerable<DiscoveredHost> hosts, DateTime nowUtc)
    {
        lock (_sync)
        {
            bool isBaseline = _devices.Count == 0;
            var entries = new List<InventoryEntry>();
            var macChanges = new List<MacChange>();

            foreach (DiscoveredHost host in hosts)
            {
                string key = KeyFor(host);

                // Same IP, different MAC than last time: the IP "moved" to another device.
                // Normal after a DHCP change or NIC swap, but also exactly what ARP spoofing looks like.
                if (host.MacAddress is { Length: > 0 } newMac)
                {
                    string ip = host.Address.ToString();
                    KnownDevice? previous = _devices.Values.FirstOrDefault(d =>
                        d.LastIp == ip
                        && d.MacAddress is { Length: > 0 }
                        && !string.Equals(d.MacAddress, newMac, StringComparison.OrdinalIgnoreCase));
                    if (previous is not null)
                    {
                        macChanges.Add(new MacChange(ip, previous.MacAddress!, newMac));
                        _devices[previous.Key] = previous with { LastIp = string.Empty }; // report each move once
                    }
                }

                bool known = _devices.TryGetValue(key, out KnownDevice? existing);
                DateTime firstSeen = known ? existing!.FirstSeenUtc : nowUtc;

                _devices[key] = new KnownDevice(key, host.Address.ToString(), host.MacAddress, firstSeen, nowUtc);
                entries.Add(new InventoryEntry(host, IsNew: !known && !isBaseline, firstSeen));
            }

            Save();
            return new InventoryReport(isBaseline, entries, macChanges);
        }
    }

    /// <summary>Forgets every known device. The next scan becomes a new baseline.</summary>
    public void Clear()
    {
        lock (_sync)
        {
            _devices.Clear();
            Save();
        }
    }

    private void Save()
    {
        string? folder = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(folder))
        {
            Directory.CreateDirectory(folder);
        }

        // Write to a temp file first so a crash mid-write can't corrupt the inventory.
        string temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(_devices.Values.OrderBy(d => d.Key), JsonOptions));
        File.Move(temp, _path, overwrite: true);
    }

    private static List<KnownDevice> Load(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        try
        {
            return JsonSerializer.Deserialize<List<KnownDevice>>(File.ReadAllText(path)) ?? [];
        }
        catch (JsonException)
        {
            return []; // unreadable file: start a fresh baseline rather than crash
        }
    }
}
