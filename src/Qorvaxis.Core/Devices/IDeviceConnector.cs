namespace Qorvaxis.Core.Devices;

/// <summary>What Qorvaxis needs to log into a device (decrypted just before connecting).</summary>
/// <param name="Password">Login password (password auth only).</param>
/// <param name="EnableSecret">Cisco enable secret, if the login lands in user mode.</param>
/// <param name="KeyPassphrase">Passphrase for the private key (key auth only; empty if the key has none).</param>
public sealed record DeviceCredentials(string Password, string EnableSecret, string KeyPassphrase = "");

/// <summary>The configuration pulled from a device, plus the SSH host key it presented.</summary>
public sealed record FetchResult(string Config, string HostKeyFingerprint);

/// <summary>Logs into a device and retrieves its configuration (implemented over SSH).</summary>
public interface IDeviceConnector
{
    /// <summary>Connects, verifies the host key, and returns the device's configuration.</summary>
    /// <exception cref="HostKeyMismatchException">The device presented a different host key than the trusted one.</exception>
    Task<FetchResult> FetchConfigAsync(DeviceProfile device, DeviceCredentials credentials, CancellationToken cancellationToken);
}

/// <summary>A connection or login problem, with a message that can be shown to the user.</summary>
public sealed class DeviceConnectionException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Thrown when a device's SSH host key no longer matches the one trusted before.
/// </summary>
/// <remarks>
/// Security concept: the host key is the server's identity. If it suddenly changes, either
/// the device was rebuilt or someone is impersonating it (a man-in-the-middle attack).
/// Qorvaxis refuses to send the password until a human confirms which one it is.
/// </remarks>
public sealed class HostKeyMismatchException(string expected, string actual)
    : Exception($"The SSH host key changed. Expected {expected}, got {actual}.")
{
    public string Expected { get; } = expected;

    public string Actual { get; } = actual;
}
