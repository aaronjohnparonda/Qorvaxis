using System.Net;
using Qorvaxis.Core.Devices;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.Core.Tests;

public sealed class DeviceTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "qorvaxis-devices-" + Guid.NewGuid().ToString("N"));

    private const string WeakCisco = """
        Building configuration...
        Current configuration : 1234 bytes
        ! Last configuration change at 13:30:00 UTC Wed Dec 2 2026
        hostname R1
        enable password cisco
        username admin privilege 15 password 0 admin
        ip http server
        line vty 0 4
         exec-timeout 0 0
         transport input telnet ssh
        end
        """;

    private const string StrongCisco = """
        hostname R1
        service timestamps log datetime msec localtime show-timezone
        service password-encryption
        enable secret 9 $9$abc
        username aaron privilege 15 secret 9 $9$def
        ip ssh version 2
        login block-for 120 attempts 3 within 60
        no ip http server
        logging host 10.20.99.50
        ntp server 10.20.99.50
        banner motd ^Authorized access only^
        line vty 0 15
         exec-timeout 10 0
         transport input ssh
        end
        """;

    [Fact]
    public void Weak_cisco_config_fails_every_check()
    {
        AuditReport report = HardeningAuditor.AuditCiscoIos(WeakCisco);

        Assert.Equal(0, report.PassedCount);
        Assert.Equal(12, report.Findings.Count);
    }

    [Fact]
    public void Hardened_cisco_config_passes_every_check()
    {
        AuditReport report = HardeningAuditor.AuditCiscoIos(StrongCisco);

        Assert.All(report.Findings, f => Assert.True(f.Passed, f.Rule));
        Assert.Equal("12 / 12", report.Score);
    }

    [Theory]
    [InlineData("SSH Enabled - version 2.0", true)]
    [InlineData("SSH Enabled - version 1.99", false)]
    public void Cisco_ssh_v2_check_trusts_show_ip_ssh_when_the_config_hides_it(string status, bool expected)
    {
        // IOS-XE 17.x (CML IOL) removed SSHv1 and no longer shows "ip ssh version 2" in show run.
        string config = $"{HardeningAuditor.CiscoSshStatusPrefix}{status}\nhostname R1\nend\n";

        AuditFinding finding = HardeningAuditor.AuditCiscoIos(config).Findings.Single(f => f.Rule == "SSH version 2 only");

        Assert.Equal(expected, finding.Passed);
    }

    [Fact]
    public void Cisco_ssh_v1_in_config_fails_even_if_status_line_says_v2()
    {
        string config = $"{HardeningAuditor.CiscoSshStatusPrefix}SSH Enabled - version 2.0\nip ssh version 1\nend\n";

        Assert.False(HardeningAuditor.AuditCiscoIos(config).Findings.Single(f => f.Rule == "SSH version 2 only").Passed);
    }

    [Fact]
    public void Ubuntu_default_sshd_config_shows_typical_gaps()
    {
        const string ubuntuDefault = """
            Include /etc/ssh/sshd_config.d/*.conf
            #PermitRootLogin prohibit-password
            KbdInteractiveAuthentication no
            UsePAM yes
            X11Forwarding yes
            PrintMotd no
            AcceptEnv LANG LC_*
            Subsystem sftp /usr/lib/openssh/sftp-server
            """;

        AuditReport report = HardeningAuditor.AuditLinuxSsh(ubuntuDefault);

        Assert.True(report.Findings.Single(f => f.Rule.StartsWith("Root")).Passed);
        Assert.False(report.Findings.Single(f => f.Rule.StartsWith("Password logins")).Passed);
        Assert.False(report.Findings.Single(f => f.Rule.StartsWith("X11")).Passed);
    }

    [Fact]
    public void Sshd_first_value_wins_and_match_blocks_are_ignored()
    {
        const string config = """
            PasswordAuthentication no
            PasswordAuthentication yes
            Match User guest
                X11Forwarding yes
            """;

        AuditReport report = HardeningAuditor.AuditLinuxSsh(config);

        Assert.True(report.Findings.Single(f => f.Rule.StartsWith("Password logins")).Passed);
        Assert.True(report.Findings.Single(f => f.Rule.StartsWith("X11")).Passed);
    }

    [Theory]
    [InlineData("120", 120)]
    [InlineData("30s", 30)]
    [InlineData("2m", 120)]
    [InlineData("1m30s", 90)]
    public void Ssh_time_values_are_converted(string value, int seconds)
    {
        Assert.Equal(seconds, HardeningAuditor.ParseSshTime(value));
    }

    [Fact]
    public void Diff_shows_added_and_removed_lines_and_ignores_volatile_ones()
    {
        string before = "! Last configuration change at 10:00\nhostname R1\nline vty 0 4\n transport input ssh\nend";
        string after = "! Last configuration change at 13:30\nhostname R1\nusername backup privilege 15 secret 9 x\nline vty 0 4\n transport input telnet ssh\nend";

        DiffResult diff = ConfigDiff.Compare(before, after);

        Assert.Equal(2, diff.Added);
        Assert.Equal(1, diff.Removed);
        Assert.Contains(diff.Lines, l => l.Kind == DiffKind.Added && l.Text.StartsWith("username backup"));
        Assert.Contains(diff.Lines, l => l.Kind == DiffKind.Removed && l.Text == " transport input ssh");
        Assert.DoesNotContain(diff.Lines, l => l.Text.Contains("Last configuration change"));
    }

    [Fact]
    public void Identical_configs_have_no_changes()
    {
        Assert.False(ConfigDiff.Compare(StrongCisco, StrongCisco.Replace("\n", "\r\n")).HasChanges);
    }

    [Fact]
    public void Secrets_round_trip_and_are_not_stored_as_plain_text()
    {
        string stored = SecretProtector.Protect("S3cret!");

        Assert.DoesNotContain("S3cret!", stored);
        Assert.Equal("S3cret!", SecretProtector.Unprotect(stored));
        Assert.Equal(string.Empty, SecretProtector.Protect(string.Empty));
    }

    [Fact]
    public void Devices_and_backups_are_saved()
    {
        var store = new DeviceStore(Path.Combine(_folder, "devices.json"));
        var device = new DeviceProfile { Name = "R1 core", Host = "10.20.99.1", ProtectedPassword = SecretProtector.Protect("x") };
        store.Save(device);

        var backups = new ConfigBackupStore(Path.Combine(_folder, "backups"));
        backups.Save(device, "v1", new DateTime(2026, 12, 1, 9, 0, 0));
        backups.Save(device, "v2", new DateTime(2026, 12, 2, 9, 0, 0));

        Assert.Single(new DeviceStore(Path.Combine(_folder, "devices.json")).All);
        IReadOnlyList<ConfigBackup> list = backups.List(device);
        Assert.Equal(2, list.Count);
        Assert.Equal("v2", list[0].ReadText());
    }

    [Fact]
    public void Ssh_key_login_settings_are_saved_and_old_files_default_to_password()
    {
        string path = Path.Combine(_folder, "devices.json");

        // A devices.json written by v1.0, before key login existed.
        Directory.CreateDirectory(_folder);
        File.WriteAllText(path, "[{\"Name\":\"old\",\"Host\":\"10.20.20.10\",\"Kind\":1,\"Username\":\"aaron\"}]");
        DeviceProfile old = Assert.Single(new DeviceStore(path).All);
        Assert.Equal(SshAuthMethod.Password, old.AuthMethod);
        Assert.Equal("password", old.AuthLabel);

        var store = new DeviceStore(path);
        old = Assert.Single(store.All);
        old.AuthMethod = SshAuthMethod.PrivateKey;
        old.PrivateKeyPath = @"C:\Users\HP\.ssh\id_ed25519";
        old.ProtectedKeyPassphrase = SecretProtector.Protect("correct horse");
        store.Save(old);

        DeviceProfile reloaded = Assert.Single(new DeviceStore(path).All);
        Assert.Equal(SshAuthMethod.PrivateKey, reloaded.AuthMethod);
        Assert.Equal(@"C:\Users\HP\.ssh\id_ed25519", reloaded.PrivateKeyPath);
        Assert.Equal("correct horse", SecretProtector.Unprotect(reloaded.ProtectedKeyPassphrase));
        Assert.DoesNotContain("correct horse", File.ReadAllText(path), StringComparison.Ordinal);
        Assert.Equal("SSH key", reloaded.AuthLabel);
    }

    [Fact]
    public void Inventory_reports_an_ip_that_moved_to_another_mac_once()
    {
        var inventory = new DeviceInventory(Path.Combine(_folder, "known.json"));
        DiscoveredHost Gateway(string mac) => new() { Address = IPAddress.Parse("10.20.20.1"), MacAddress = mac };

        inventory.Reconcile([Gateway("0A:00:27:00:00:01")], DateTime.UtcNow);
        InventoryReport spoofed = inventory.Reconcile([Gateway("08:00:27:C4:7E:91")], DateTime.UtcNow);
        InventoryReport again = inventory.Reconcile([Gateway("08:00:27:C4:7E:91")], DateTime.UtcNow);

        MacChange change = Assert.Single(spoofed.MacChangesOrEmpty);
        Assert.Equal("0A:00:27:00:00:01", change.OldMac);
        Assert.Empty(again.MacChangesOrEmpty);
    }

    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }
}
