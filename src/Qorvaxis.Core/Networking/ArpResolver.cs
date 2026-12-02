using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace Qorvaxis.Core.Networking;

/// <summary>
/// Looks up a device's MAC address with ARP, using the Windows IP Helper API.
/// </summary>
/// <remarks>
/// Networking concept: ARP ("who has 10.20.20.10? tell 10.20.20.1") maps an IP address
/// to a MAC address. It is a Layer 2 broadcast, so it only works for devices on your own
/// subnet. A device that blocks ping usually still answers ARP, which makes ARP a reliable
/// way to find hosts on the local network.
/// </remarks>
public static class ArpResolver
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int physicalAddrLen);

    /// <summary>Returns the MAC address as "08:00:27:9F:21:0A", or null if nothing answered.</summary>
    public static string? TryResolve(IPAddress address)
    {
        if (!OperatingSystem.IsWindows() || IPAddress.IsLoopback(address))
        {
            return null;
        }

        return Resolve(address);
    }

    [SupportedOSPlatform("windows")]
    private static string? Resolve(IPAddress address)
    {
        // SendARP expects the address in network byte order, which is the raw byte layout.
        uint destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0);
        byte[] mac = new byte[6];
        int length = mac.Length;

        try
        {
            if (SendARP(destination, 0, mac, ref length) != 0 || length == 0)
            {
                return null;
            }
        }
        catch (DllNotFoundException)
        {
            return null;
        }

        return string.Join(":", mac.Take(length).Select(b => b.ToString("X2")));
    }
}
