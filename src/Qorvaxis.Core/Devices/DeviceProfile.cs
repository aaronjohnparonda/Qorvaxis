namespace Qorvaxis.Core.Devices;

public enum DeviceKind
{
    /// <summary>Cisco router or switch running IOS. Qorvaxis backs up "show running-config".</summary>
    CiscoIos,

    /// <summary>Linux server. Qorvaxis backs up the SSH server configuration (sshd_config).</summary>
    LinuxServer,
}

/// <summary>A managed device: where it is, how to log in, and what Qorvaxis last saw.</summary>
public sealed class DeviceProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string Name { get; set; } = string.Empty;

    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = 22;

    public DeviceKind Kind { get; set; } = DeviceKind.CiscoIos;

    public string Username { get; set; } = string.Empty;

    /// <summary>Password encrypted with Windows DPAPI. Never stored in plain text.</summary>
    public string ProtectedPassword { get; set; } = string.Empty;

    /// <summary>Cisco enable secret, encrypted with DPAPI. Empty if not needed.</summary>
    public string ProtectedEnableSecret { get; set; } = string.Empty;

    /// <summary>The SSH host key fingerprint trusted on first connection (SHA-256).</summary>
    public string? HostKeyFingerprint { get; set; }

    public DateTime? LastBackupUtc { get; set; }

    public string? LastAuditScore { get; set; }

    public string KindLabel => Kind == DeviceKind.CiscoIos ? "Cisco IOS" : "Linux server";
}
