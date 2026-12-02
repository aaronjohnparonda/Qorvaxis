using System.ComponentModel;
using System.Windows.Input;
using System.Windows.Threading;
using Qorvaxis.Core.Networking;

namespace Qorvaxis.App.ViewModels;

/// <summary>The main window: navigation between modules, the status pill and the clock.</summary>
public sealed class MainViewModel : ObservableObject
{
    private readonly DispatcherTimer _clockTimer;
    private object _currentPage;
    private string _clock = DateTime.Now.ToString("HH:mm:ss");

    public MainViewModel()
    {
        _currentPage = Scanner;

        NavigateCommand = new RelayCommand(page => CurrentPage = (page as string) switch
        {
            "Logs" => Logs,
            "DeviceConfig" => DeviceConfig,
            "Alerts" => Alerts,
            _ => Scanner,
        });

        Scanner.PropertyChanged += OnScannerChanged;

        _clockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _clockTimer.Tick += (_, _) => Clock = DateTime.Now.ToString("HH:mm:ss");
        _clockTimer.Start();
    }

    public ScannerViewModel Scanner { get; } = new();

    public LogsViewModel Logs { get; } = new();

    public DeviceConfigViewModel DeviceConfig { get; } = new();

    public AlertsViewModel Alerts { get; } = new();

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

    public bool IsBusy => Scanner.IsScanning;

    public string StatusText => Scanner.IsScanning
        ? $"Scanning {Scanner.ActiveTarget}…"
        : $"Ready · Safe scope {ScanScope.SafeRangesText}";

    private void OnScannerChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ScannerViewModel.IsScanning) or nameof(ScannerViewModel.ActiveTarget))
        {
            OnPropertyChanged(nameof(IsBusy));
            OnPropertyChanged(nameof(StatusText));
        }
    }
}
