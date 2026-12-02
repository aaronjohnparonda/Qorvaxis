using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Qorvaxis.Core.Logging;

/// <summary>
/// A syslog server: listens for UDP packets on a port (514 by default) and raises an event
/// for every message received.
/// </summary>
/// <remarks>
/// Networking concept: syslog over UDP is "fire and forget". Devices send each message once,
/// with no handshake and no confirmation, so if the server is down or a packet is lost the
/// message is simply gone. That's why real networks often add TCP or TLS syslog for
/// important logs, and why accurate clocks (NTP) matter: the timestamp is the evidence.
/// </remarks>
public sealed class SyslogListener : IAsyncDisposable
{
    private UdpClient? _udp;
    private CancellationTokenSource? _cancellation;
    private Task? _loop;

    public event Action<SyslogMessage>? MessageReceived;

    public event Action<Exception>? Faulted;

    public bool IsRunning => _loop is { IsCompleted: false };

    public int Port { get; private set; }

    /// <summary>Starts listening. Throws a <see cref="SyslogListenerException"/> with a clear message if the port can't be opened.</summary>
    public void Start(int port, IPAddress? bindAddress = null)
    {
        if (IsRunning)
        {
            throw new InvalidOperationException("The syslog listener is already running.");
        }

        if (port is < 1 or > 65535)
        {
            throw new SyslogListenerException($"Port {port} is not valid. Use 1–65535.");
        }

        try
        {
            _udp = new UdpClient(new IPEndPoint(bindAddress ?? IPAddress.Any, port));
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            throw new SyslogListenerException($"UDP port {port} is already in use by another program. Try port 5514.", ex);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
        {
            throw new SyslogListenerException($"Windows denied access to UDP port {port}. Try port 5514.", ex);
        }

        Port = port;
        _cancellation = new CancellationTokenSource();
        CancellationToken token = _cancellation.Token;
        UdpClient udp = _udp;
        _loop = Task.Run(() => ReceiveLoopAsync(udp, token), token);
    }

    public async Task StopAsync()
    {
        if (_cancellation is null)
        {
            return;
        }

        await _cancellation.CancelAsync().ConfigureAwait(false);
        _udp?.Dispose();

        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // expected on stop
            }
        }

        _cancellation.Dispose();
        _cancellation = null;
        _udp = null;
        _loop = null;
    }

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);

    private async Task ReceiveLoopAsync(UdpClient udp, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await udp.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
            {
                continue; // Windows reports ICMP "port unreachable" this way on UDP; harmless here
            }
            catch (SocketException ex)
            {
                Faulted?.Invoke(ex);
                return;
            }

            SyslogMessage message = SyslogParser.Parse(result.Buffer, result.RemoteEndPoint.Address.ToString(), DateTime.Now);
            MessageReceived?.Invoke(message);
        }
    }

    /// <summary>Sends one syslog message over UDP. Used by the "Send test message" button.</summary>
    public static async Task SendAsync(string host, int port, int severity, string message, CancellationToken cancellationToken = default)
    {
        string text = SyslogParser.Format(facility: 1, severity, Environment.MachineName, "qorvaxis-test", message, DateTime.Now);
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        using var udp = new UdpClient();
        await udp.SendAsync(bytes, host, port, cancellationToken).ConfigureAwait(false);
    }
}

public sealed class SyslogListenerException(string message, Exception? inner = null) : Exception(message, inner);
