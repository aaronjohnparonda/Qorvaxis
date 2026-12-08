using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Net;
using System.Windows.Input;
using Qorvaxis.Core.Common;
using Qorvaxis.Core.Detection;
using Qorvaxis.Core.Inventory;
using Qorvaxis.Core.Networking;
using Qorvaxis.Core.Scanning;

namespace Qorvaxis.App.ViewModels;

/// <summary>The Scanner screen: discovers hosts and open ports, and flags unknown devices.</summary>
public sealed class ScannerViewModel : ObservableObject
{
    private readonly HostScanner _scanner = new();
    private readonly DeviceInventory _inventory = new(DeviceInventory.DefaultPath);
    private readonly AlertEngine _engine;
    private readonly AppSettings _settings;
    private CancellationTokenSource? _cancellation;

    private string _target = "127.0.0.1";
    private bool _includePorts = true;
    private bool _isAuthorized;
    private bool _isScanning;
    private string _activeTarget = string.Empty;
    private double _progressPercent;
    private string _progressCounter = string.Empty;
    private string _progressText = "Ready. Start with 127.0.0.1 (this PC) to see how a scan works.";
    private int _devicesFound;
    private int _newDevices;
    private int _openPortCount;
    private string _lastScan = "—";
    private string _newDeviceBanner = string.Empty;

    public ScannerViewModel(AlertEngine engine, AppSettings settings)
    {
        _engine = engine;
        _settings = settings;
        _target = string.IsNullOrWhiteSpace(settings.LastScanTarget) ? "127.0.0.1" : settings.LastScanTarget;
        StartScanCommand = new AsyncRelayCommand(StartScanAsync, CanStartScan);
        StopScanCommand = new RelayCommand(_ => _cancellation?.Cancel(), _ => IsScanning);
        ResetBaselineCommand = new RelayCommand(_ => ResetBaseline(), _ => !IsScanning);
        Results.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasResults));
    }

    public ObservableCollection<HostRowViewModel> Results { get; } = [];

    public ICommand StartScanCommand { get; }

    public ICommand StopScanCommand { get; }

    public ICommand ResetBaselineCommand { get; }

    public string Target
    {
        get => _target;
        set
        {
            if (SetProperty(ref _target, value))
            {
                IsAuthorized = false; // permission is per target, so ask again when it changes
                OnPropertyChanged(nameof(TargetError));
                OnPropertyChanged(nameof(TargetSummary));
                OnPropertyChanged(nameof(NeedsAuthorization));
            }
        }
    }

    public bool IncludePorts
    {
        get => _includePorts;
        set => SetProperty(ref _includePorts, value);
    }

    public bool IsAuthorized
    {
        get => _isAuthorized;
        set => SetProperty(ref _isAuthorized, value);
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string ActiveTarget
    {
        get => _activeTarget;
        private set => SetProperty(ref _activeTarget, value);
    }

    public double ProgressPercent
    {
        get => _progressPercent;
        private set => SetProperty(ref _progressPercent, value);
    }

    public string ProgressCounter
    {
        get => _progressCounter;
        private set => SetProperty(ref _progressCounter, value);
    }

    public string ProgressText
    {
        get => _progressText;
        private set => SetProperty(ref _progressText, value);
    }

    public int DevicesFound
    {
        get => _devicesFound;
        private set => SetProperty(ref _devicesFound, value);
    }

    public int NewDevices
    {
        get => _newDevices;
        private set
        {
            if (SetProperty(ref _newDevices, value))
            {
                OnPropertyChanged(nameof(HasNewDevices));
            }
        }
    }

    public bool HasNewDevices => NewDevices > 0;

    public int OpenPortCount
    {
        get => _openPortCount;
        private set => SetProperty(ref _openPortCount, value);
    }

    public string LastScan
    {
        get => _lastScan;
        private set => SetProperty(ref _lastScan, value);
    }

    public string NewDeviceBanner
    {
        get => _newDeviceBanner;
        private set => SetProperty(ref _newDeviceBanner, value);
    }

    public bool HasResults => Results.Count > 0;

    public string SafeScopeText => ScanScope.SafeRangesText;

    public int CommonPortCount => PortCatalog.Common.Count;

    /// <summary>Empty when the target is valid; otherwise explains what's wrong.</summary>
    public string TargetError
    {
        get
        {
            if (!Ipv4Range.TryParse(Target, out Ipv4Range? range, out string? error))
            {
                return error ?? "Invalid target.";
            }

            return range!.HostCount > Ipv4Range.MaxScanHosts
                ? $"That range has {range.HostCount:N0} addresses. Scan a /20 ({Ipv4Range.MaxScanHosts:N0}) or smaller at a time."
                : string.Empty;
        }
    }

    /// <summary>A subnetting summary of the target, e.g. "254 hosts · network 10.20.20.0 · broadcast 10.20.20.255".</summary>
    public string TargetSummary
    {
        get
        {
            if (!Ipv4Range.TryParse(Target, out Ipv4Range? range, out _) || range is null)
            {
                return string.Empty;
            }

            return range.IsSingleHost
                ? "1 host"
                : $"{range.HostCount:N0} hosts · network {range.NetworkAddress} · broadcast {range.BroadcastAddress}";
        }
    }

    /// <summary>True when the target is outside this PC and the home lab.</summary>
    public bool NeedsAuthorization =>
        Ipv4Range.TryParse(Target, out Ipv4Range? range, out _) && !ScanScope.IsInSafeScope(range!);

    private bool CanStartScan() =>
        !IsScanning && TargetError.Length == 0 && (!NeedsAuthorization || IsAuthorized);

    private async Task StartScanAsync()
    {
        if (!Ipv4Range.TryParse(Target, out Ipv4Range? range, out _) || range is null)
        {
            return;
        }

        ScanMode mode = IncludePorts ? ScanMode.PingAndCommonPorts : ScanMode.PingSweep;
        var cancellation = new CancellationTokenSource();
        _cancellation = cancellation;
        ActiveTarget = range.ToString();
        IsScanning = true;

        Results.Clear();
        DevicesFound = 0;
        NewDevices = 0;
        OpenPortCount = 0;
        NewDeviceBanner = string.Empty;
        ProgressPercent = 0;
        ProgressCounter = string.Empty;
        ProgressText = mode == ScanMode.PingAndCommonPorts
            ? $"Pinging {range.HostCount:N0} address(es), then checking {CommonPortCount} common TCP ports on every live host…"
            : $"Pinging {range.HostCount:N0} address(es)…";

        // Progress<T> reports back on the UI thread, so it's safe to update bindings here.
        var progress = new Progress<ScanProgress>(p =>
        {
            ProgressPercent = p.Percent;
            ProgressCounter = $"{p.Completed:N0}/{p.Total:N0} · {p.Found} found";
        });

        Stopwatch stopwatch = Stopwatch.StartNew();
        AppAuditLog.Write($"Scan started: {range} ({mode})" + (NeedsAuthorization ? " [outside safe scope, user confirmed authorization]" : string.Empty));
        _settings.LastScanTarget = Target;
        _settings.Save();
        try
        {
            IReadOnlyList<DiscoveredHost> hosts = await _scanner.ScanAsync(range, mode, progress, cancellation.Token);
            IReadOnlySet<IPAddress> thisPc = LocalAddresses.Current();
            InventoryReport report = await Task.Run(() =>
            {
                InventoryReport r = _inventory.Reconcile(hosts, DateTime.UtcNow);
                _engine.ProcessScan(r, DateTime.Now, thisPc); // new devices, MAC changes, risky services → Alerts
                return r;
            });

            foreach (InventoryEntry entry in report.Entries)
            {
                Results.Add(new HostRowViewModel(entry, portsChecked: mode == ScanMode.PingAndCommonPorts,
                    isThisPc: LocalAddresses.IsThisPc(entry.Host.Address, thisPc)));
            }

            List<string> selfScanned = report.Entries
                .Where(e => e.Host.OpenPorts.Count > 0 && LocalAddresses.IsThisPc(e.Host.Address, thisPc))
                .Select(e => e.Host.Address.ToString())
                .ToList();

            DevicesFound = report.Entries.Count;
            NewDevices = report.NewCount;
            OpenPortCount = report.Entries.Sum(e => e.Host.OpenPorts.Count);
            LastScan = DateTime.Now.ToString("HH:mm");
            ProgressPercent = 100;

            List<string> newAddresses = report.Entries.Where(e => e.IsNew).Select(e => e.Host.Address.ToString()).ToList();
            NewDeviceBanner = newAddresses.Count == 0
                ? string.Empty
                : $"{newAddresses.Count} device(s) never seen before: {string.Join(", ", newAddresses)}. "
                  + "Is each one expected? An unknown device is one of the first signs of an intruder.";

            ProgressText = $"Done in {stopwatch.Elapsed.TotalSeconds:0.0} s. {DevicesFound} device(s) answered.";
            AppAuditLog.Write($"Scan finished: {range}, {DevicesFound} device(s), {NewDevices} new, {OpenPortCount} open port(s)");
            if (report.IsBaseline && DevicesFound > 0)
            {
                ProgressText += " This first scan is now your baseline: future scans will flag any device not seen before.";
            }

            if (selfScanned.Count > 0 && mode == ScanMode.PingAndCommonPorts)
            {
                ProgressText += $" Note: {string.Join(", ", selfScanned)} is this PC. Its ports were checked from itself, which bypasses its own firewall: confirm real exposure from another host.";
            }

            if (DevicesFound == 0)
            {
                ProgressText += " Nothing answered: the hosts may be off, or a firewall blocks ping and they're outside your subnet, so ARP can't see them either.";
            }
        }
        catch (OperationCanceledException)
        {
            ProgressText = "Scan stopped. Nothing was saved.";
        }
        catch (Exception ex)
        {
            ProgressText = $"Scan failed: {ex.Message}";
        }
        finally
        {
            stopwatch.Stop();
            _cancellation = null;
            cancellation.Dispose();
            IsScanning = false;
        }
    }

    private void ResetBaseline()
    {
        _inventory.Clear();
        AppAuditLog.Write("Device inventory cleared (new baseline on next scan)");
        NewDevices = 0;
        NewDeviceBanner = string.Empty;
        ProgressText = "Known devices cleared. Your next scan becomes the new baseline.";
    }
}
