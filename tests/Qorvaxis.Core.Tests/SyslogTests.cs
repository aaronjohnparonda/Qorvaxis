using System.Net;
using System.Net.Sockets;
using System.Text;
using Qorvaxis.Core.Logging;

namespace Qorvaxis.Core.Tests;

public class SyslogTests
{
    private static readonly DateTime Now = new(2026, 12, 2, 14, 2, 31);

    [Fact]
    public void Linux_rsyslog_message_is_parsed()
    {
        SyslogMessage m = SyslogParser.Parse(
            "<38>Dec  2 14:02:31 web01 sshd[1234]: Failed password for root from 10.20.66.5 port 51244 ssh2",
            "10.20.20.10", Now);

        Assert.Equal(4, m.Facility);   // auth
        Assert.Equal(6, m.Severity);   // info
        Assert.Equal("web01", m.Hostname);
        Assert.Equal("sshd", m.AppName);
        Assert.Equal("Failed password for root from 10.20.66.5 port 51244 ssh2", m.Message);
        Assert.Equal("INFO", m.SeverityName);
    }

    [Fact]
    public void Cisco_message_with_sequence_and_timestamp_is_parsed()
    {
        SyslogMessage m = SyslogParser.Parse(
            "<187>45: *Dec  2 06:01:52.123: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down",
            "10.20.99.1", Now);

        Assert.Equal(23, m.Facility);  // local7, Cisco's default
        Assert.Equal(3, m.Severity);   // error, same as the 3 in %LINK-3-UPDOWN
        Assert.Equal("LINK", m.AppName);
        Assert.StartsWith("%LINK-3-UPDOWN", m.Message);
        Assert.Equal("10.20.99.1", m.Source); // no hostname in the message, so the IP is used
    }

    [Fact]
    public void Rfc5424_message_is_parsed()
    {
        SyslogMessage m = SyslogParser.Parse(
            "<13>1 2026-12-02T14:02:31.000+08:00 web01 aaron - - [timeQuality tzKnown=\"1\" isSynced=\"1\"] hello from logger",
            "10.20.20.10", Now);

        Assert.Equal(5, m.Severity);
        Assert.Equal("web01", m.Hostname);
        Assert.Equal("aaron", m.AppName);
        Assert.Equal("hello from logger", m.Message);
    }

    [Fact]
    public void Message_without_priority_gets_the_default()
    {
        SyslogMessage m = SyslogParser.Parse("just some text", "10.20.20.10", Now);

        Assert.Equal(5, m.Severity);
        Assert.Equal("just some text", m.Message);
    }

    [Fact]
    public void Garbage_and_control_characters_never_crash()
    {
        byte[] garbage = [0x3C, 0xFF, 0x00, 0x1B, 0x5B, 0x32, 0x4A, 0x0A, 0x0D, 0x3E, 0x41];

        SyslogMessage m = SyslogParser.Parse(garbage, "10.20.66.5", Now);

        Assert.DoesNotContain('\u001b', m.Raw);
        Assert.DoesNotContain('\n', m.Raw);
    }

    [Fact]
    public void Oversized_packet_is_truncated()
    {
        byte[] huge = Encoding.UTF8.GetBytes("<13>" + new string('A', 100_000));

        SyslogMessage m = SyslogParser.Parse(huge, "10.20.66.5", Now);

        Assert.True(m.Raw.Length <= SyslogParser.MaxMessageBytes);
    }

    [Fact]
    public void Format_produces_a_parseable_message()
    {
        string text = SyslogParser.Format(1, 4, "PC1", "qorvaxis-test", "hello", Now);
        SyslogMessage m = SyslogParser.Parse(text, "127.0.0.1", Now);

        Assert.Equal("<12>Dec  2 14:02:31 PC1 qorvaxis-test: hello", text);
        Assert.Equal(4, m.Severity);
        Assert.Equal("PC1", m.Hostname);
        Assert.Equal("hello", m.Message);
    }

    [Fact]
    public async Task Listener_receives_a_real_udp_message()
    {
        int port = FreeUdpPort();
        await using var listener = new SyslogListener();
        var received = new TaskCompletionSource<SyslogMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
        listener.MessageReceived += m => received.TrySetResult(m);
        listener.Start(port, IPAddress.Loopback);

        await SyslogListener.SendAsync("127.0.0.1", port, 3, "listener test");
        SyslogMessage message = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal("listener test", message.Message);
        Assert.Equal(3, message.Severity);
        Assert.Equal("127.0.0.1", message.SourceIp);
    }

    [Fact]
    public void Port_in_use_gives_a_friendly_error()
    {
        using var blocker = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)blocker.Client.LocalEndPoint!).Port;
        var listener = new SyslogListener();

        var error = Assert.Throws<SyslogListenerException>(() => listener.Start(port, IPAddress.Loopback));
        Assert.Contains("already in use", error.Message);
    }

    private static int FreeUdpPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)probe.Client.LocalEndPoint!).Port;
    }
}
