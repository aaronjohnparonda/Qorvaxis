using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using Qorvaxis.Core.Detection;

namespace Qorvaxis.App.ViewModels;

/// <summary>One alert in the list and the detail panel.</summary>
public sealed class AlertRowViewModel(Alert alert)
{
    public Guid Id { get; } = alert.Id;

    public string Severity { get; } = alert.Severity.ToString().ToUpperInvariant();

    public string Title { get; } = alert.Title;

    public string Summary { get; } = alert.Summary;

    public string Source { get; } = alert.Source;

    public string Target { get; } = string.IsNullOrEmpty(alert.Target) ? "—" : alert.Target;

    public string Mitre { get; } = string.IsNullOrEmpty(alert.Mitre) ? "Operational (no ATT&CK technique)" : alert.Mitre;

    public string Response { get; } = alert.Response;

    public IReadOnlyList<string> Evidence { get; } = alert.Evidence.ToList();

    public string Status { get; } = alert.Status switch
    {
        AlertStatus.FalsePositive => "False positive",
        _ => alert.Status.ToString(),
    };

    public bool IsActive { get; } = alert.IsActive;

    public string Time { get; } = alert.LastSeen.Date == DateTime.Today ? alert.LastSeen.ToString("HH:mm") : alert.LastSeen.ToString("MMM d HH:mm");

    public string CountText { get; } = alert.Count > 1 ? $"×{alert.Count}" : string.Empty;

    public string Seen { get; } = alert.Count > 1
        ? $"First {alert.FirstSeen:MMM d HH:mm:ss} · last {alert.LastSeen:MMM d HH:mm:ss} · {alert.Count} matches"
        : $"{alert.FirstSeen:MMM d HH:mm:ss}";
}

/// <summary>The Alerts screen: triage alerts like a SOC analyst.</summary>
public sealed class AlertsViewModel : ObservableObject
{
    private readonly AlertEngine _engine;
    private readonly Dispatcher _ui = Dispatcher.CurrentDispatcher;
    private AlertRowViewModel? _selected;
    private bool _showClosed;
    private int _activeCount;
    private int _highCount;

    public AlertsViewModel(AlertEngine engine)
    {
        _engine = engine;
        _engine.AlertsChanged += (_, _) => _ui.InvokeAsync(Refresh);

        AcknowledgeCommand = new RelayCommand(_ => SetStatus(AlertStatus.Acknowledged), _ => Selected is { IsActive: true });
        ResolveCommand = new RelayCommand(_ => SetStatus(AlertStatus.Resolved), _ => Selected is not null);
        FalsePositiveCommand = new RelayCommand(_ => SetStatus(AlertStatus.FalsePositive), _ => Selected is not null);
        ReopenCommand = new RelayCommand(_ => SetStatus(AlertStatus.Open), _ => Selected is { IsActive: false });
        ClearClosedCommand = new RelayCommand(_ => _engine.ClearClosed());
        CopyResponseCommand = new RelayCommand(_ => Clipboard.SetText(Selected?.Response ?? string.Empty), _ => Selected is not null);

        Refresh();
    }

    public ObservableCollection<AlertRowViewModel> Alerts { get; } = [];

    public ICommand AcknowledgeCommand { get; }

    public ICommand ResolveCommand { get; }

    public ICommand FalsePositiveCommand { get; }

    public ICommand ReopenCommand { get; }

    public ICommand ClearClosedCommand { get; }

    public ICommand CopyResponseCommand { get; }

    public AlertRowViewModel? Selected
    {
        get => _selected;
        set
        {
            if (SetProperty(ref _selected, value))
            {
                OnPropertyChanged(nameof(HasSelection));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public bool HasSelection => Selected is not null;

    public bool ShowClosed
    {
        get => _showClosed;
        set
        {
            if (SetProperty(ref _showClosed, value))
            {
                Refresh();
            }
        }
    }

    public int ActiveCount
    {
        get => _activeCount;
        private set
        {
            if (SetProperty(ref _activeCount, value))
            {
                OnPropertyChanged(nameof(HasActive));
                OnPropertyChanged(nameof(EmptyText));
            }
        }
    }

    public bool HasActive => ActiveCount > 0;

    public int HighCount
    {
        get => _highCount;
        private set
        {
            if (SetProperty(ref _highCount, value))
            {
                OnPropertyChanged(nameof(HasActiveHigh));
            }
        }
    }

    public bool HasActiveHigh => HighCount > 0;

    public bool HasAlerts => Alerts.Count > 0;

    public string EmptyText => ShowClosed
        ? "No alerts yet."
        : "No open alerts. Alerts appear here when a scan, a log or a configuration check matches a detection rule. Tip: Logs → Start listening → Run demo attack.";

    private void Refresh()
    {
        Guid? selectedId = Selected?.Id;
        IReadOnlyList<Alert> all = _engine.Snapshot();

        ActiveCount = all.Count(a => a.IsActive);
        HighCount = all.Count(a => a.IsActive && a.Severity == AlertSeverity.High);

        Alerts.Clear();
        foreach (Alert alert in all.Where(a => ShowClosed || a.IsActive)
                     .OrderByDescending(a => a.IsActive)
                     .ThenByDescending(a => a.Severity)
                     .ThenByDescending(a => a.LastSeen))
        {
            Alerts.Add(new AlertRowViewModel(alert));
        }

        Selected = Alerts.FirstOrDefault(a => a.Id == selectedId) ?? Alerts.FirstOrDefault();
        OnPropertyChanged(nameof(HasAlerts));
        OnPropertyChanged(nameof(EmptyText));
    }

    private void SetStatus(AlertStatus status)
    {
        if (Selected is not null)
        {
            _engine.SetStatus(Selected.Id, status);
        }
    }
}
