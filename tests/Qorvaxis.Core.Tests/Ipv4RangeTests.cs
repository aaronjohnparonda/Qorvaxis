using System.Net;
using Qorvaxis.Core.Networking;

namespace Qorvaxis.Core.Tests;

public class Ipv4RangeTests
{
    [Fact]
    public void Slash24_has_254_usable_hosts()
    {
        Ipv4Range range = Ipv4Range.Parse("10.20.20.0/24");

        Assert.Equal(254, range.HostCount);
        Assert.Equal("10.20.20.1", range.Hosts().First().ToString());
        Assert.Equal("10.20.20.254", range.Hosts().Last().ToString());
        Assert.Equal("10.20.20.255", range.BroadcastAddress.ToString());
    }

    [Fact]
    public void Host_bits_in_input_are_normalized_to_the_network()
    {
        Ipv4Range range = Ipv4Range.Parse("10.20.20.77/24");

        Assert.Equal("10.20.20.0", range.NetworkAddress.ToString());
    }

    [Fact]
    public void Plain_address_is_a_single_host()
    {
        Ipv4Range range = Ipv4Range.Parse("127.0.0.1");

        Assert.True(range.IsSingleHost);
        Assert.Equal(1, range.HostCount);
        Assert.Equal("127.0.0.1", range.ToString());
    }

    [Theory]
    [InlineData("10.0.0.96/28", 14)]   // the Paronda VLAN 99 block size
    [InlineData("10.0.0.0/27", 30)]
    [InlineData("10.0.0.0/30", 2)]
    [InlineData("10.0.0.0/31", 2)]
    public void Host_count_matches_subnetting_rules(string cidr, long expected)
    {
        Assert.Equal(expected, Ipv4Range.Parse(cidr).HostCount);
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.20.20")]
    [InlineData("10.20.20.0/33")]
    [InlineData("300.1.1.1")]
    [InlineData("hello")]
    [InlineData("10.20.20.0/24/1")]
    public void Invalid_input_is_rejected_with_a_message(string text)
    {
        Assert.False(Ipv4Range.TryParse(text, out _, out string? error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void Contains_works_for_addresses_and_ranges()
    {
        Ipv4Range lab = Ipv4Range.Parse("10.20.0.0/16");

        Assert.True(lab.Contains(IPAddress.Parse("10.20.66.5")));
        Assert.False(lab.Contains(IPAddress.Parse("10.21.0.1")));
        Assert.True(lab.Contains(Ipv4Range.Parse("10.20.20.0/24")));
        Assert.False(lab.Contains(Ipv4Range.Parse("10.0.0.0/8")));
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.20.20.0/24", true)]
    [InlineData("192.168.1.0/24", false)]
    [InlineData("10.0.0.0/8", false)]
    public void Scan_scope_allows_only_this_pc_and_the_lab(string target, bool expected)
    {
        Assert.Equal(expected, ScanScope.IsInSafeScope(Ipv4Range.Parse(target)));
    }
}
