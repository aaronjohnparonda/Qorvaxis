using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Input;
using Qorvaxis.Core.Common;
using Qorvaxis.Core.Detection;
using Qorvaxis.Core.Devices;

namespace Qorvaxis.App.ViewModels;

/// <summary>A device in the left-hand list.</summary>
public sealed class DeviceRowViewModel(DeviceProfile profile)
{
    public DeviceProfile Profile { get; } = profile;

    public string Name => Profile.Name;

    public string Subtitle => $"{Profile.Host} · {Profile.KindLabel} · {Profile.AuthLabel}" + (Profile.LastAuditScore is null ? string.Empty : $" · {Profile.LastAuditScore}");
}

/// <summary>One hardening check shown in the audit list.</summary>
public sealed class FindingViewModel(AuditFinding finding)
{
    public string Rule { get; } = finding.Rule;

    public bool Passed { get; } = finding.Passed;

    public string Result { get; } = finding.Passed ? "PASS" : "FAIL";

    public string Detail { get; } = finding.Detail;

    public string Fix { get; } = finding.Fix;

    public string Tooltip { get; } = $"Why it matters: {finding.Why}\n\nFix:\n{finding.Fix}";
}

/// <summary>The Device Config screen: SSH backups, change detection and hardening audits.</summary>
public sealed class DeviceConfigViewModel : ObservableObject
{
    private readonly DeviceStore _store = new();
    private readonly ConfigBackupStore _backups = new();
    private readonly IDeviceConnector _connector;
    private readonly AlertEngine _engine;

    private DeviceRowViewModel? _selected;
    private bool _isBusy;
    private string _statusText = "Add a device to get started. Tonight's Ubuntu VM (web01) works as a Linux server; Cisco routers come in the Phase 3 lab.";
    private string _score = "—";
    private string _diffSummary = string.Empty;
    private string _lastBackupText = string.Empty;
    private string _hostKeyText = string.Empty;
    private string? _pendingHostKey;

    private bool _isEditing;
    private Guid? _editingId;
    private string _editName = string.Empty;
    private string _editHost = string.Empty;
    private string _editPort = "22";
    private bool _editIsCisco = true;
    private string _editUsername = string.Empty;
    private bool _editUseKey;
    private string _editKeyPath = string.Empty;
    private string _editorError = string.Empty;

    public DeviceConfigViewModel(IDeviceConnector connector, AlertEngine engine)
    {
        _connector = connector;
        _engine = engine;

        AddDeviceCommand = new RelayCommand(_ => OpenEditor(null), _ => !IsBusy);
        EditDeviceCommand = new RelayCommand(_ => OpenEditor(Selected?.Profile), _ => Selected is not null && !IsBusy);
        SaveDeviceCommand = new RelayCommand(_ => SaveDevice());
        CancelEditCommand = new RelayCommand(_ => IsEditing = false);
        DeleteDeviceCommand = new RelayCommand(_ => DeleteDevice(), _ => Selected is not null && !IsBusy);
        BackupCommand = new AsyncRelayCommand(BackupAsync, () => Selected is not null && !IsBusy);
        TrustNewKeyCommand = new RelayCommand(_ => TrustNewKey(), _ => HasHostKeyWarning);
        OpenBackupFolderCommand = new RelayCommand(_ => OpenBackupFolder(), _ => Selected is not null);
        OpenLatestConfigCommand = new RelayCommand(_ => OpenLatestConfig(), _ => Selected is not null);

        LoadDevices();
    }

    public ObservableCollection<DeviceRowViewModel> Devices { get; } = [];

    public ObservableCollection<FindingViewModel> Findings { get; } = [];

    public ObservableCollection<DiffLine> DiffLines { get; } = [];

    public ICommand AddDeviceCommand { get; }

    public ICommand EditDeviceCommand { get; }

    public ICommand SaveDeviceCommand { get; }

    public ICommand CancelEditCommand { get; }

    public ICommand DeleteDeviceCommand { get; }

    public ICommand BackupCommand { get; }

    public ICommand TrustNewKeyCommand { get; }

    public ICommand OpenBackupFolderCommand { get; }

    public ICommand OpenLatestConfigCommand { get; }

    public DeviceRowViewModel? Selected
    {
        get => _selected;
        set
        {
            if (SetProperty(ref _selected, value))
            {
                OnPropertyChanged(nameof(HasSelection));
                OnPropertyChanged(nameof(SelectedTitle));
                _pendingHostKey = null;
                OnPropertyChanged(nameof(HasHostKeyWarning));
                LoadDetails();
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelection => Selected is not null;

    public bool HasDevices => Devices.Count > 0;

    public string SelectedTitle => Selected is null ? string.Empty : $"{Selected.Profile.Name} · {Selected.Profile.Host}";

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string Score
    {
        get => _score;
        private set => SetProperty(ref _score, value);
    }

    public string DiffSummary
    {
        get => _diffSummary;
        private set => SetProperty(ref _diffSummary, value);
    }

    public string LastBackupText
    {
        get => _lastBackupText;
        private set => SetProperty(ref _lastBackupText, value);
    }

    public string HostKeyText
    {
        get => _hostKeyText;
        private set => SetProperty(ref _hostKeyText, value);
    }

    public bool HasHostKeyWarning => _pendingHostKey is not null;

    public bool HasFindings => Findings.Count > 0;

    // ----- editor -----

    public bool IsEditing
    {
        get => _isEditing;
        private set => SetProperty(ref _isEditing, value);
    }

    public string EditorTitle => _editingId is null ? "Add device" : "Edit device";

    public string EditName
    {
        get => _editName;
        set => SetProperty(ref _editName, value);
    }

    public string EditHost
    {
        get => _editHost;
        set
        {
            if (SetProperty(ref _editHost, value))
            {
                OnPropertyChanged(nameof(KeySetupHelp));
            }
        }
    }

    public string EditPort
    {
        get => _editPort;
        set => SetProperty(ref _editPort, value);
    }

    /// <summary>Bound to the "Cisco IOS" option. Setting false is ignored so radio buttons stay consistent.</summary>
    public bool EditIsCisco
    {
        get => _editIsCisco;
        set
        {
            if (value && SetProperty(ref _editIsCisco, true))
            {
                OnPropertyChanged(nameof(EditIsLinux));
            }
        }
    }

    /// <summary>Bound to the "Linux server" option.</summary>
    public bool EditIsLinux
    {
        get => !_editIsCisco;
        set
        {
            if (value && _editIsCisco)
            {
                _editIsCisco = false;
                OnPropertyChanged();
                OnPropertyChanged(nameof(EditIsCisco));
            }
        }
    }

    public string EditUsername
    {
        get => _editUsername;
        set
        {
            if (SetProperty(ref _editUsername, value))
            {
                OnPropertyChanged(nameof(KeySetupHelp));
            }
        }
    }

    /// <summary>Bound to the "SSH key" login option.</summary>
    public bool EditUseKey
    {
        get => _editUseKey;
        set
        {
            if (value && !_editUseKey)
            {
                _editUseKey = true;
                RaiseAuthModeChanged();
            }
        }
    }

    /// <summary>Bound to the "Password" login option.</summary>
    public bool EditUsePassword
    {
        get => !_editUseKey;
        set
        {
            if (value && _editUseKey)
            {
                _editUseKey = false;
                RaiseAuthModeChanged();
            }
        }
    }

    /// <summary>Full path of the private key file. Filled by typing or by the Browse button.</summary>
    public string EditKeyPath
    {
        get => _editKeyPath;
        set => SetProperty(ref _editKeyPath, value);
    }

    /// <summary>Set from the passphrase PasswordBox in code-behind.</summary>
    public string EditKeyPassphrase { get; set; } = string.Empty;

    public string PassphraseHint => _editingId is not null && HasStoredPassphrase
        ? "Key passphrase (leave empty to keep the current one)"
        : "Key passphrase (empty if the key has none)";

    /// <summary>The commands to create a key and install it on a Linux server, shown in key mode.</summary>
    public string KeySetupHelp =>
        "1 · On this PC (PowerShell), create a key pair and give it a passphrase:\n" +
        "     ssh-keygen -t ed25519 -C \"qorvaxis\"\n" +
        "2 · Copy the PUBLIC half to the server (one line):\n" +
        "     type $env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh " + (string.IsNullOrWhiteSpace(EditUsername) ? "user" : EditUsername.Trim()) + "@" + (string.IsNullOrWhiteSpace(EditHost) ? "host" : EditHost.Trim()) +
        " \"mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys\"\n" +
        "3 · Here, pick the PRIVATE key: %USERPROFILE%\\.ssh\\id_ed25519 (not the .pub file).";

    private bool HasStoredPassphrase => _editingId is not null && !string.IsNullOrEmpty(_store.All.FirstOrDefault(d => d.Id == _editingId)?.ProtectedKeyPassphrase);

    /// <summary>Set from the PasswordBox in code-behind (PasswordBox can't be data-bound, on purpose).</summary>
    public string EditPassword { get; set; } = string.Empty;

    public string EditEnableSecret { get; set; } = string.Empty;

    public string EditorError
    {
        get => _editorError;
        private set => SetProperty(ref _editorError, value);
    }

    public string PasswordHint => _editingId is not null && HasStoredPassword ? "Password (leave empty to keep the current one)" : "Password";

    private bool HasStoredPassword => _editingId is not null && !string.IsNullOrEmpty(_store.All.FirstOrDefault(d => d.Id == _editingId)?.ProtectedPassword);

    private void RaiseAuthModeChanged()
    {
        OnPropertyChanged(nameof(EditUseKey));
        OnPropertyChanged(nameof(EditUsePassword));
        OnPropertyChanged(nameof(KeySetupHelp));
    }

    private void LoadDevices(Guid? select = null)
    {
        Devices.Clear();
        foreach (DeviceProfile device in _store.All)
        {
            Devices.Add(new DeviceRowViewModel(device));
        }

        OnPropertyChanged(nameof(HasDevices));
        _selected = null;
        Selected = Devices.FirstOrDefault(d => d.Profile.Id == select) ?? Devices.FirstOrDefault();
        if (Selected is null)
        {
            LoadDetails();
        }
    }

    private void LoadDetails()
    {
        Findings.Clear();
        DiffLines.Clear();
        Score = "—";
        DiffSummary = string.Empty;
        LastBackupText = string.Empty;
        HostKeyText = string.Empty;

        if (Selected is null)
        {
            OnPropertyChanged(nameof(HasFindings));
            return;
        }

        DeviceProfile device = Selected.Profile;
        HostKeyText = device.HostKeyFingerprint is null
            ? "Host key: not trusted yet (saved on first connection)"
            : $"Host key: {device.HostKeyFingerprint}";

        IReadOnlyList<ConfigBackup> backups = _backups.List(device);
        if (backups.Count == 0)
        {
            LastBackupText = "No backup yet. Press Back up now.";
            OnPropertyChanged(nameof(HasFindings));
            return;
        }

        LastBackupText = $"Last backup {backups[0].TakenAt:MMM d, HH:mm} · {backups.Count} stored";
        string latest = backups[0].ReadText();
        ShowAudit(HardeningAuditor.Audit(device.Kind, latest));

        if (backups.Count > 1)
        {
            ShowDiff(ConfigDiff.Compare(backups[1].ReadText(), latest), backups[1].TakenAt);
        }
        else
        {
            DiffSummary = "Only one backup so far. Changes appear here after the next one.";
        }
    }

    private void ShowAudit(AuditReport report)
    {
        Findings.Clear();
        foreach (AuditFinding finding in report.Findings.OrderBy(f => f.Passed))
        {
            Findings.Add(new FindingViewModel(finding));
        }

        Score = report.Score;
        OnPropertyChanged(nameof(HasFindings));
    }

    private void ShowDiff(DiffResult diff, DateTime previousTakenAt)
    {
        DiffLines.Clear();
        foreach (DiffLine line in diff.Lines.Take(400))
        {
            DiffLines.Add(line);
        }

        DiffSummary = diff.HasChanges
            ? $"{diff.Summary} since {previousTakenAt:MMM d, HH:mm}"
            : $"No changes since {previousTakenAt:MMM d, HH:mm}";
    }

    private async Task BackupAsync()
    {
        if (Selected is null)
        {
            return;
        }

        DeviceProfile device = Selected.Profile;
        IsBusy = true;
        StatusText = $"Connecting to {device.Host}:{device.Port} over SSH ({device.AuthLabel} login)…";
        AppAuditLog.Write($"Backup started: {device.Name} ({device.Host})");

        try
        {
            var credentials = new DeviceCredentials(
                SecretProtector.Unprotect(device.ProtectedPassword),
                SecretProtector.Unprotect(device.ProtectedEnableSecret),
                SecretProtector.Unprotect(device.ProtectedKeyPassphrase));

            FetchResult fetched = await _connector.FetchConfigAsync(device, credentials, CancellationToken.None);

            string trustNote = string.Empty;
            if (device.HostKeyFingerprint is null)
            {
                device.HostKeyFingerprint = fetched.HostKeyFingerprint;
                trustNote = $" First connection: host key {fetched.HostKeyFingerprint} is now trusted.";
            }

            ConfigBackup? previous = _backups.List(device).FirstOrDefault();
            DateTime now = DateTime.Now;
            _backups.Save(device, fetched.Config, now);

            AuditReport audit = HardeningAuditor.Audit(device.Kind, fetched.Config);
            DiffResult? diff = previous is null ? null : ConfigDiff.Compare(previous.ReadText(), fetched.Config);

            device.LastBackupUtc = now.ToUniversalTime();
            device.LastAuditScore = audit.Score;
            _store.Save(device);
            _engine.ProcessDeviceCheck(device, audit, diff, now);

            StatusText = $"Backed up {device.Name}: hardening {audit.Score}" + (diff is null ? string.Empty : $", {diff.Summary.ToLowerInvariant()}") + "." + trustNote;
            AppAuditLog.Write($"Backup OK: {device.Name} score {audit.Score}" + (diff is { HasChanges: true } ? $", {diff.Summary}" : string.Empty));
            LoadDevices(device.Id);
        }
        catch (HostKeyMismatchException ex)
        {
            _pendingHostKey = ex.Actual;
            OnPropertyChanged(nameof(HasHostKeyWarning));
            _engine.ProcessHostKeyMismatch(device, ex.Expected, ex.Actual, DateTime.Now);
            StatusText = "Stopped: the device's SSH host key changed. Qorvaxis checks the key before logging in, so no password or key signature was sent. See Alerts.";
            AppAuditLog.Write($"Backup blocked: host key mismatch for {device.Name}");
        }
        catch (DeviceConnectionException ex)
        {
            StatusText = ex.Message;
            AppAuditLog.Write($"Backup failed: {device.Name}: {ex.Message}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or FormatException)
        {
            StatusText = $"Backup failed: {ex.Message}";
            AppAuditLog.Write($"Backup failed: {device.Name}: {ex.Message}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void TrustNewKey()
    {
        if (Selected is null || _pendingHostKey is null)
        {
            return;
        }

        DeviceProfile device = Selected.Profile;
        AppAuditLog.Write($"Host key for {device.Name} changed from {device.HostKeyFingerprint} to {_pendingHostKey} (trusted by user)");
        device.HostKeyFingerprint = _pendingHostKey;
        _store.Save(device);
        _pendingHostKey = null;
        OnPropertyChanged(nameof(HasHostKeyWarning));
        StatusText = "New host key trusted. Press Back up now again.";
        LoadDetails();
    }

    private void OpenEditor(DeviceProfile? device)
    {
        _editingId = device?.Id;
        EditName = device?.Name ?? string.Empty;
        EditHost = device?.Host ?? string.Empty;
        EditPort = (device?.Port ?? 22).ToString();
        if (device?.Kind == DeviceKind.LinuxServer)
        {
            EditIsLinux = true;
        }
        else
        {
            EditIsCisco = true;
        }

        EditUsername = device?.Username ?? string.Empty;
        _editUseKey = device?.AuthMethod == SshAuthMethod.PrivateKey;
        RaiseAuthModeChanged();
        EditKeyPath = device?.PrivateKeyPath ?? string.Empty;
        EditKeyPassphrase = string.Empty;
        EditPassword = string.Empty;
        EditEnableSecret = string.Empty;
        EditorError = string.Empty;
        OnPropertyChanged(nameof(EditorTitle));
        OnPropertyChanged(nameof(PasswordHint));
        OnPropertyChanged(nameof(PassphraseHint));
        IsEditing = true;
    }

    private void SaveDevice()
    {
        DeviceProfile? existing = _editingId is null ? null : _store.All.FirstOrDefault(d => d.Id == _editingId);

        if (string.IsNullOrWhiteSpace(EditName) || string.IsNullOrWhiteSpace(EditHost) || string.IsNullOrWhiteSpace(EditUsername))
        {
            EditorError = "Name, host and username are required.";
            return;
        }

        if (!int.TryParse(EditPort, out int port) || port is < 1 or > 65535)
        {
            EditorError = "Port must be a number from 1 to 65535 (SSH uses 22).";
            return;
        }

        string keyPath = Environment.ExpandEnvironmentVariables(EditKeyPath.Trim().Trim('"'));
        if (EditUseKey)
        {
            string? keyProblem = CheckKeyFile(keyPath);
            if (keyProblem is not null)
            {
                EditorError = keyProblem;
                return;
            }
        }
        else if (string.IsNullOrEmpty(EditPassword) && string.IsNullOrEmpty(existing?.ProtectedPassword))
        {
            EditorError = "Enter the password for this account.";
            return;
        }

        DeviceProfile device = existing ?? new DeviceProfile();
        bool hostChanged = existing is not null && !string.Equals(existing.Host, EditHost.Trim(), StringComparison.OrdinalIgnoreCase);

        device.Name = EditName.Trim();
        device.Host = EditHost.Trim();
        device.Port = port;
        device.Kind = EditIsCisco ? DeviceKind.CiscoIos : DeviceKind.LinuxServer;
        device.Username = EditUsername.Trim();
        if (EditUseKey)
        {
            device.AuthMethod = SshAuthMethod.PrivateKey;
            device.PrivateKeyPath = keyPath;
            if (!string.IsNullOrEmpty(EditKeyPassphrase))
            {
                device.ProtectedKeyPassphrase = SecretProtector.Protect(EditKeyPassphrase);
            }

            device.ProtectedPassword = string.Empty; // least privilege: don't keep a secret we no longer use
        }
        else
        {
            device.AuthMethod = SshAuthMethod.Password;
            device.PrivateKeyPath = null;
            device.ProtectedKeyPassphrase = string.Empty;
            if (!string.IsNullOrEmpty(EditPassword))
            {
                device.ProtectedPassword = SecretProtector.Protect(EditPassword);
            }
        }

        if (!string.IsNullOrEmpty(EditEnableSecret))
        {
            device.ProtectedEnableSecret = SecretProtector.Protect(EditEnableSecret);
        }

        if (hostChanged)
        {
            device.HostKeyFingerprint = null; // a different host has a different key
        }

        _store.Save(device);
        AppAuditLog.Write($"{(existing is null ? "Device added" : "Device edited")}: {device.Name} ({device.Host}, {device.KindLabel}, {device.AuthLabel} login)");

        EditPassword = string.Empty;
        EditEnableSecret = string.Empty;
        EditKeyPassphrase = string.Empty;
        IsEditing = false;
        StatusText = device.AuthMethod == SshAuthMethod.PrivateKey
            ? $"Saved {device.Name} with SSH key {Path.GetFileName(device.PrivateKeyPath)}. The passphrase (if any) is encrypted with Windows DPAPI. Press Back up now to connect."
            : $"Saved {device.Name}. The password is encrypted with Windows DPAPI. Press Back up now to connect.";
        LoadDevices(device.Id);
    }

    /// <summary>Catches the common key mistakes before the first connection. Returns null if the file looks usable.</summary>
    internal static string? CheckKeyFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return "Pick your private key file (Browse…).";
        }

        if (path.EndsWith(".pub", StringComparison.OrdinalIgnoreCase))
        {
            return "That's the PUBLIC key (.pub). It goes on the server; pick the private key next to it (same name, no .pub).";
        }

        if (!File.Exists(path))
        {
            return "Key file not found. Check the path.";
        }

        try
        {
            using var reader = new StreamReader(path);
            string firstLine = reader.ReadLine() ?? string.Empty;
            bool looksPrivate = firstLine.Contains("PRIVATE KEY", StringComparison.Ordinal) || firstLine.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal);
            return looksPrivate ? null : "That file doesn't look like a private key (it should start with -----BEGIN OPENSSH PRIVATE KEY-----).";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"Can't read the key file: {ex.Message}";
        }
    }

    private void DeleteDevice()
    {
        if (Selected is null)
        {
            return;
        }

        DeviceProfile device = Selected.Profile;
        _store.Remove(device.Id);
        AppAuditLog.Write($"Device removed: {device.Name} ({device.Host})");
        StatusText = $"Removed {device.Name}. Its backups are kept in {_backups.FolderFor(device)}.";
        LoadDevices();
    }

    private void OpenBackupFolder()
    {
        if (Selected is not null)
        {
            LogsViewModel.OpenFolder(_backups.FolderFor(Selected.Profile));
        }
    }

    private void OpenLatestConfig()
    {
        ConfigBackup? latest = Selected is null ? null : _backups.List(Selected.Profile).FirstOrDefault();
        if (latest is null)
        {
            StatusText = "No backup yet.";
            return;
        }

        Process.Start(new ProcessStartInfo("notepad.exe", $"\"{latest.Path}\"") { UseShellExecute = true });
    }
}
