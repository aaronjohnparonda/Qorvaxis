using System.ComponentModel;
using System.Windows.Input;
using System.Windows.Threading;
using Qorvaxis.Core.Common;
using Qorvaxis.Core.Detection;
using Qorvaxis.Core.Networking;
using Qorvaxis.Ssh;

namespace Qorvaxis.App.ViewModels;

/// <summary>
/// The main window: creates the shared services, switches between modules, and shows the
/// overall status (scanning, threat level, syslog listener) in the header.
/// </summary>
public sealed class MainViewModel : ObservableObject
{
    private readonly DispatcherTimer _clockTimer;
    private object _currentPage;
    private string _clock = DateTime.Now.ToString("HH:mm:ss");

    public MainViewModel()
    {
        Settings = AppSettings.Load();
        Engine = new AlertEngine();

        Scanner = new ScannerViewModel(Engine, Settings);
        Logs = new LogsViewModel(Engine, Settings);
        DeviceConfig = new DeviceConfigViewModel(new SshDeviceConnector(), Engine);
        Alerts = new AlertsViewModel(Engine);

        _currentPage = Scanner;

        NavigateCommand = new RelayCommand(page => CurrentPage = (page as string) switch
        {
            "Logs" => Logs,
            "DeviceConfig" => DeviceConfig,
            "Alerts" => Alerts,
            _ => Scanner,
        });

        Scanner.PropertyChanged += OnChildChanged;
        Logs.PropertyChanged += OnChildChanged;
        Alerts.PropertyChanged += OnChildChanged;

        _clockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _clockTimer.Tick += (_, _) => Clock = DateTime.Now.ToString("HH:mm:ss");
        _clockTimer.Start();

        AppAuditLog.Write("Qorvaxis started");
    }

    public AppSettings Settings { get; }

    public AlertEngine Engine { get; }

    public ScannerViewModel Scanner { get; }

    public LogsViewModel Logs { get; }

    public DeviceConfigViewModel DeviceConfig { get; }

    public AlertsViewModel Alerts { get; }

    public ICommand NavigateCommand { get; }

    public object CurrentPage
    {
        get => _currentPage;
        set => SetProperty(ref _currentPage, value);
    }

    public string Clock
    {
        get => _clock;
        private set => SetProperty(ref _clock, value);
    }

    /// <summary>"Busy", "Danger" or "Ready": drives the colour of the status pill.</summary>
    public string StatusKind =>
        Scanner.IsScanning ? "Busy" :
        Alerts.HasActiveHigh ? "Danger" :
        "Ready";

    public string StatusText =>
        Scanner.IsScanning ? $"Scanning {Scanner.ActiveTarget}…" :
        Alerts.HasActiveHigh ? $"Threat level · Elevated · {Alerts.HighCount} high alert(s)" :
        Logs.IsListening ? $"Ready · Syslog on UDP {Logs.PortText} · Safe scope {ScanScope.SafeRangesText}" :
        $"Ready · Safe scope {ScanScope.SafeRangesText}";

    public int AlertBadge => Alerts.ActiveCount;

    public bool HasAlertBadge => Alerts.ActiveCount > 0;

    public bool IsListening => Logs.IsListening;

    public void Shutdown()
    {
        Logs.Shutdown();
        AppAuditLog.Write("Qorvaxis closed");
    }

    private void OnChildChanged(object? sender, PropertyChangedEventArgs e)
    {
        switch (e.PropertyName)
        {
            case nameof(ScannerViewModel.IsScanning):
            case nameof(ScannerViewModel.ActiveTarget):
            case nameof(AlertsViewModel.HighCount):
            case nameof(LogsViewModel.IsListening):
                OnPropertyChanged(nameof(StatusKind));
                OnPropertyChanged(nameof(StatusText));
                OnPropertyChanged(nameof(IsListening));
                break;
            case nameof(AlertsViewModel.ActiveCount):
                OnPropertyChanged(nameof(AlertBadge));
                OnPropertyChanged(nameof(HasAlertBadge));
                break;
        }
    }
}
