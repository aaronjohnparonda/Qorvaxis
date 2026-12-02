using System.Net;
using System.Net.Sockets;

namespace Qorvaxis.Core.Networking;

/// <summary>
/// An IPv4 address range written in CIDR notation, e.g. "10.20.20.0/24".
/// A plain address such as "127.0.0.1" is treated as a /32 (one host).
/// </summary>
/// <remarks>
/// Networking concept: the prefix length (/24) says how many leading bits are the
/// network part. /24 = 255.255.255.0 = 256 addresses, of which the first (network
/// address) and last (broadcast) are not usable hosts, leaving 254.
/// </remarks>
public sealed class Ipv4Range
{
    /// <summary>The largest range Qorvaxis will scan in one go (a /20).</summary>
    public const int MaxScanHosts = 4096;

    private readonly uint _network;
    private readonly uint _broadcast;
    private readonly uint _firstHost;
    private readonly uint _lastHost;

    private Ipv4Range(uint network, int prefixLength)
    {
        PrefixLength = prefixLength;
        uint mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        _network = network & mask;
        _broadcast = _network | ~mask;

        if (prefixLength >= 31)
        {
            // /31 (point-to-point links) and /32 (single host) have no network/broadcast addresses.
            _firstHost = _network;
            _lastHost = _broadcast;
        }
        else
        {
            _firstHost = _network + 1;
            _lastHost = _broadcast - 1;
        }
    }

    public int PrefixLength { get; }

    public IPAddress NetworkAddress => FromUInt(_network);

    public IPAddress BroadcastAddress => FromUInt(_broadcast);

    /// <summary>Number of usable host addresses in the range.</summary>
    public long HostCount => (long)_lastHost - _firstHost + 1;

    public bool IsSingleHost => PrefixLength == 32;

    public static bool TryParse(string? text, out Ipv4Range? range, out string? error)
    {
        range = null;
        error = null;

        if (string.IsNullOrWhiteSpace(text))
        {
            error = "Enter an IP address or subnet, e.g. 10.20.20.0/24.";
            return false;
        }

        string[] parts = text.Trim().Split('/');
        if (parts.Length > 2)
        {
            error = "Use the format 10.20.20.0/24.";
            return false;
        }

        string addressText = parts[0].Trim();
        if (addressText.Count(c => c == '.') != 3
            || !IPAddress.TryParse(addressText, out IPAddress? address)
            || address.AddressFamily != AddressFamily.InterNetwork)
        {
            error = $"\"{addressText}\" is not a valid IPv4 address.";
            return false;
        }

        int prefix = 32;
        if (parts.Length == 2 && (!int.TryParse(parts[1].Trim(), out prefix) || prefix < 0 || prefix > 32))
        {
            error = "The prefix after / must be a number from 0 to 32.";
            return false;
        }

        range = new Ipv4Range(ToUInt(address), prefix);
        return true;
    }

    public static Ipv4Range Parse(string text) =>
        TryParse(text, out Ipv4Range? range, out string? error)
            ? range!
            : throw new FormatException(error);

    /// <summary>All usable host addresses, in order.</summary>
    public IEnumerable<IPAddress> Hosts()
    {
        for (ulong value = _firstHost; value <= _lastHost; value++)
        {
            yield return FromUInt((uint)value);
        }
    }

    public bool Contains(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork
        && ToUInt(address) >= _network
        && ToUInt(address) <= _broadcast;

    /// <summary>True when every address of <paramref name="other"/> lies inside this range.</summary>
    public bool Contains(Ipv4Range other) => other._network >= _network && other._broadcast <= _broadcast;

    public override string ToString() => IsSingleHost ? NetworkAddress.ToString() : $"{NetworkAddress}/{PrefixLength}";

    /// <summary>Converts an IPv4 address to a number so ranges can be compared and sorted.</summary>
    public static uint ToUInt(IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static IPAddress FromUInt(uint value) =>
        new([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
}
