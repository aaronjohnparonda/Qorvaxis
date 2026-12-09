using System.Net.Sockets;
using System.Text.RegularExpressions;
using Qorvaxis.Core.Devices;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Qorvaxis.Ssh;

/// <summary>
/// Logs into devices over SSH and pulls their configuration.
/// Cisco IOS: interactive shell → (enable) → terminal length 0 → show running-config.
/// Linux: runs one command to read the SSH server configuration.
/// Logs in with a password or with a private key (public key authentication).
/// </summary>
/// <remarks>
/// Security concept: "trust on first use" (TOFU). The first time Qorvaxis connects, it saves
/// the device's host key fingerprint, exactly like the "Are you sure you want to continue
/// connecting (yes/no)?" prompt in the ssh command. Every later connection must present the
/// same key, otherwise Qorvaxis stops before sending the password.
/// </remarks>
public sealed partial class SshDeviceConnector : IDeviceConnector
{
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(15);

    public TimeSpan ShowRunTimeout { get; init; } = TimeSpan.FromSeconds(60);

    [GeneratedRegex(@"[\w\-\.\(\)/]+[>#]\s*$")]
    private static partial Regex CiscoPrompt();

    [GeneratedRegex(@"(?:[Pp]assword:\s*$|[>#]\s*$)")]
    private static partial Regex EnablePasswordOrPrompt();

    [GeneratedRegex(@"\r?\nend\s*\r?\n[\s\S]*#\s*$")]
    private static partial Regex EndOfRunningConfig();

    [GeneratedRegex(@"\x1B\[[0-9;?]*[A-Za-z]")]
    private static partial Regex AnsiEscape();

    public Task<FetchResult> FetchConfigAsync(DeviceProfile device, DeviceCredentials credentials, CancellationToken cancellationToken) =>
        Task.Run(() => Fetch(device, credentials, cancellationToken), cancellationToken);

    private FetchResult Fetch(DeviceProfile device, DeviceCredentials credentials, CancellationToken cancellationToken)
    {
        using PrivateKeyFile? keyFile = device.AuthMethod == SshAuthMethod.PrivateKey ? LoadKey(device, credentials) : null;

        AuthenticationMethod[] methods;
        if (keyFile is not null)
        {
            // Public key authentication: the server sends a challenge, we sign it with the private key,
            // the server checks the signature against ~/.ssh/authorized_keys. The key never leaves this PC.
            methods = [new PrivateKeyAuthenticationMethod(device.Username, keyFile)];
        }
        else
        {
            var passwordAuth = new PasswordAuthenticationMethod(device.Username, credentials.Password);
            var keyboardAuth = new KeyboardInteractiveAuthenticationMethod(device.Username);
            keyboardAuth.AuthenticationPrompt += (_, e) =>
            {
                foreach (AuthenticationPrompt prompt in e.Prompts)
                {
                    prompt.Response = credentials.Password;
                }
            };
            methods = [passwordAuth, keyboardAuth];
        }

        var connection = new ConnectionInfo(device.Host, device.Port, device.Username, methods)
        {
            Timeout = Timeout,
        };

        using var client = new SshClient(connection);
        string? presentedKey = null;
        client.HostKeyReceived += (_, e) =>
        {
            presentedKey = "SHA256:" + e.FingerPrintSHA256;
            e.CanTrust = device.HostKeyFingerprint is null || device.HostKeyFingerprint == presentedKey;
        };

        try
        {
            client.Connect();
        }
        catch (Exception) when (presentedKey is not null && device.HostKeyFingerprint is not null && presentedKey != device.HostKeyFingerprint)
        {
            throw new HostKeyMismatchException(device.HostKeyFingerprint, presentedKey);
        }
        catch (SshAuthenticationException ex) when (device.AuthMethod == SshAuthMethod.PrivateKey)
        {
            throw new DeviceConnectionException(
                $"{device.Host} refused the SSH key for '{device.Username}'. Check that the matching .pub line is in ~/.ssh/authorized_keys on the server, " +
                "that ~/.ssh is mode 700 and authorized_keys is 600, and that sshd allows PubkeyAuthentication.", ex);
        }
        catch (SshAuthenticationException ex)
        {
            throw new DeviceConnectionException($"Login to {device.Host} failed: wrong username or password, or the account isn't allowed to use SSH.", ex);
        }
        catch (SocketException ex)
        {
            throw new DeviceConnectionException($"Could not reach {device.Host}:{device.Port} ({ex.SocketErrorCode}). Is the device on, reachable (ping), and is SSH enabled?", ex);
        }
        catch (SshOperationTimeoutException ex)
        {
            throw new DeviceConnectionException($"{device.Host} did not answer within {Timeout.TotalSeconds:0} seconds.", ex);
        }
        catch (SshConnectionException ex)
        {
            throw new DeviceConnectionException($"SSH connection to {device.Host} failed: {ex.Message}", ex);
        }

        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            string config = device.Kind == DeviceKind.CiscoIos
                ? ReadCiscoRunningConfig(client, credentials, cancellationToken)
                : ReadLinuxSshConfig(client);

            return new FetchResult(config, presentedKey ?? string.Empty);
        }
        finally
        {
            if (client.IsConnected)
            {
                client.Disconnect();
            }
        }
    }

    /// <summary>Opens the private key file, turning the library's errors into messages a person can act on.</summary>
    private static PrivateKeyFile LoadKey(DeviceProfile device, DeviceCredentials credentials)
    {
        string path = device.PrivateKeyPath ?? string.Empty;
        if (!File.Exists(path))
        {
            throw new DeviceConnectionException($"SSH key file not found: '{path}'. Edit the device and pick your private key (for example %USERPROFILE%\\.ssh\\id_ed25519, not the .pub file).");
        }

        try
        {
            return string.IsNullOrEmpty(credentials.KeyPassphrase)
                ? new PrivateKeyFile(path)
                : new PrivateKeyFile(path, credentials.KeyPassphrase);
        }
        catch (SshPassPhraseNullOrEmptyException ex)
        {
            throw new DeviceConnectionException("This SSH key is protected with a passphrase. Edit the device and enter the key passphrase.", ex);
        }
        catch (SshException ex)
        {
            throw new DeviceConnectionException($"Could not open the SSH key '{Path.GetFileName(path)}': {ex.Message} (wrong passphrase, or not a private key file?)", ex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or NotSupportedException)
        {
            throw new DeviceConnectionException($"Could not read the SSH key '{Path.GetFileName(path)}': {ex.Message}", ex);
        }
    }

    private string ReadCiscoRunningConfig(SshClient client, DeviceCredentials credentials, CancellationToken cancellationToken)
    {
        using ShellStream shell = client.CreateShellStream("vt100", 200, 48, 800, 600, 65536);

        string prompt = shell.Expect(CiscoPrompt(), Timeout)
            ?? throw new DeviceConnectionException("Logged in, but the device never showed a prompt.");

        if (prompt.TrimEnd().EndsWith('>'))
        {
            // User EXEC mode: show running-config needs privileged mode (#).
            if (string.IsNullOrEmpty(credentials.EnableSecret))
            {
                throw new DeviceConnectionException("The device opened in user mode (>). Add the enable secret to this device, or give the account privilege 15.");
            }

            shell.WriteLine("enable");
            string? answer = shell.Expect(EnablePasswordOrPrompt(), Timeout);
            if (answer is not null && answer.Contains("assword", StringComparison.Ordinal))
            {
                shell.WriteLine(credentials.EnableSecret);
                answer = shell.Expect(CiscoPrompt(), Timeout);
            }

            if (answer is null || !answer.TrimEnd().EndsWith('#'))
            {
                throw new DeviceConnectionException("'enable' failed: the enable secret is probably wrong.");
            }
        }

        cancellationToken.ThrowIfCancellationRequested();

        shell.WriteLine("terminal length 0"); // no "--More--" paging
        _ = shell.Expect(CiscoPrompt(), Timeout);

        shell.WriteLine("show running-config");
        string output = shell.Expect(EndOfRunningConfig(), ShowRunTimeout)
            ?? throw new DeviceConnectionException("show running-config did not finish in time.");

        string config = CleanCiscoOutput(output);
        string sshStatus = ReadCiscoSshStatus(shell);
        return sshStatus.Length == 0 ? config : $"{HardeningAuditor.CiscoSshStatusPrefix}{sshStatus}\n{config}";
    }

    /// <summary>
    /// Returns the "SSH Enabled - version x.y" line of "show ip ssh", or empty if it can't be read.
    /// Newer IOS-XE hides "ip ssh version 2" from the running-config, so the audit needs the live answer.
    /// </summary>
    private string ReadCiscoSshStatus(ShellStream shell)
    {
        shell.WriteLine("show ip ssh");
        string? output = shell.Expect(CiscoPrompt(), Timeout);
        if (output is null)
        {
            return string.Empty;
        }

        return AnsiEscape().Replace(output, string.Empty)
            .Replace("\r", string.Empty)
            .Split('\n')
            .Select(l => l.Trim())
            .FirstOrDefault(l => l.StartsWith("SSH Enabled", StringComparison.Ordinal) || l.StartsWith("SSH Disabled", StringComparison.Ordinal))
            ?? string.Empty;
    }

    private static string CleanCiscoOutput(string output)
    {
        string text = AnsiEscape().Replace(output, string.Empty).Replace("\r", string.Empty);
        List<string> lines = text.Split('\n').ToList();

        // Drop the echoed command at the top and the prompt after "end" at the bottom.
        int first = lines.FindIndex(l => l.Contains("show running-config", StringComparison.Ordinal));
        if (first >= 0)
        {
            lines.RemoveRange(0, first + 1);
        }

        int end = lines.FindLastIndex(l => l.Trim() == "end");
        if (end >= 0 && end < lines.Count - 1)
        {
            lines.RemoveRange(end + 1, lines.Count - end - 1);
        }

        return string.Join('\n', lines).Trim() + "\n";
    }

    private static string ReadLinuxSshConfig(SshClient client)
    {
        // sshd reads drop-in files first (Include at the top of sshd_config), so list them first.
        using SshCommand command = client.RunCommand("cat /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null");
        string result = command.Result;
        if (string.IsNullOrWhiteSpace(result))
        {
            throw new DeviceConnectionException("Logged in, but /etc/ssh/sshd_config could not be read.");
        }

        return result.Replace("\r", string.Empty);
    }
}
