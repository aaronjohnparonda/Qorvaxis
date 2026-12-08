using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Qorvaxis.Core.Networking;

/// <summary>
/// The IPv4 addresses that belong to this PC. Scanning one of them from this PC is a "self-scan":
/// the traffic never leaves the machine, so its own firewall is bypassed and the result shows what is
/// listening, not what the network can actually reach.
/// </summary>
public static class LocalAddresses
{
    public static IReadOnlySet<IPAddress> Current()
    {
        var addresses = new HashSet<IPAddress>();
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        addresses.Add(unicast.Address);
                    }
                }
            }
        }
        catch (NetworkInformationException)
        {
            // Can't enumerate adapters: treat nothing as local except loopback.
        }

        return addresses;
    }

    public static bool IsThisPc(IPAddress address, IReadOnlySet<IPAddress>? local) =>
        IPAddress.IsLoopback(address) || (local is not null && local.Contains(address));
}
