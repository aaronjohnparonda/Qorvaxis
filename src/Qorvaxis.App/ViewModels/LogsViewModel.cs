using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using Qorvaxis.Core.Common;
using Qorvaxis.Core.Detection;
using Qorvaxis.Core.Logging;

namespace Qorvaxis.App.ViewModels;

/// <summary>One line in the live log feed.</summary>
public sealed class LogLineViewModel(SyslogMessage message)
{
    public string Time { get; } = message.ReceivedAt.ToString("HH:mm:ss");

    public string Severity { get; } = message.SeverityName;

    public int Level { get; } = message.Severity;

    public string Source { get; } = message.Source;

    public string App { get; } = message.AppName;

    public string Message { get; } = message.Message;

    public string Details { get; } =
        $"From {message.SourceIp} · facility {message.FacilityName} ({message.Facility}) · severity {message.Severity} {SyslogMessage.SeverityDescriptions[Math.Clamp(message.Severity, 0, 7)]}\n{message.Raw}";

    public string SearchText { get; } = $"{message.Source} {message.SourceIp} {message.AppName} {message.Message}";
}

/// <summary>The Logs screen: a syslog server with a live, filterable feed.</summary>
public sealed class LogsViewModel : ObservableObject
{
    private const int MaxLines = 5000;

    private readonly SyslogListener _listener = new();
    private readonly AlertEngine _engine;
    private readonly AppSettings _settings;
    private readonly ConcurrentQueue<SyslogMessage> _incoming = new();
    private readonly List<SyslogMessage> _pausedBuffer = [];
    private readonly DispatcherTimer _drainTimer;
    private readonly Dispatcher _ui = Dispatcher.CurrentDispatcher;

    private string _portText;
    private bool _isListening;
    private bool _isPaused;
    private string _statusText = "Listener stopped. Press Start listening to become a syslog server.";
    private string _searchText = string.Empty;
    private string _filter = "All";
    private int _total;
    private int _errors;
    private int _warnings;
    private int _info;

    public LogsViewModel(AlertEngine engine, AppSettings settings)
    {
        _engine = engine;
        _settings = settings;
        _portText = settings.SyslogPort.ToString();

        View = CollectionViewSource.GetDefaultView(Lines);
        View.Filter = Matches;

        _listener.MessageReceived += OnMessageReceived;
        _listener.Faulted += ex => _ui.InvokeAsync(() =>
        {
            IsListening = false;
            StatusText = $"Listener stopped: {ex.Message}";
        });

        _drainTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _drainTimer.Tick += (_, _) => Drain();
        _drainTimer.Start();

        ToggleListenerCommand = new RelayCommand(_ => _ = ToggleListenerAsync());
        SendTestCommand = new AsyncRelayCommand(SendTestAsync, () => IsListening);
        SimulateAttackCommand = new AsyncRelayCommand(SimulateAttackAsync, () => IsListening);
        PauseCommand = new RelayCommand(_ => IsPaused = !IsPaused);
        ClearCommand = new RelayCommand(_ => Clear());
        FilterCommand = new RelayCommand(p => Filter = p as string ?? "All");
        OpenArchiveCommand = new RelayCommand(_ => OpenFolder(SyslogArchive.Folder));

        if (settings.StartSyslogOnLaunch)
        {
            _ = ToggleListenerAsync();
        }
    }

    public ObservableCollection<LogLineViewModel> Lines { get; } = [];

    public ICollectionView View { get; }

    public ICommand ToggleListenerCommand { get; }

    public ICommand SendTestCommand { get; }

    public ICommand SimulateAttackCommand { get; }

    public ICommand PauseCommand { get; }

    public ICommand ClearCommand { get; }

    public ICommand FilterCommand { get; }

    public ICommand OpenArchiveCommand { get; }

    public string PortText
    {
        get => _portText;
        set => SetProperty(ref _portText, value);
    }

    public bool IsListening
    {
        get => _isListening;
        private set
        {
            if (SetProperty(ref _isListening, value))
            {
                OnPropertyChanged(nameof(ListenButtonText));
                CommandManager.InvalidateRequerySuggested();
            }
        }
    }

    public string ListenButtonText => IsListening ? "Stop listening" : "Start listening";

    public bool IsPaused
    {
        get => _isPaused;
        private set
        {
            if (SetProperty(ref _isPaused, value))
            {
                OnPropertyChanged(nameof(PauseButtonText));
                if (!value)
                {
                    foreach (SyslogMessage m in _pausedBuffer)
                    {
                        AddLine(m);
                    }

                    _pausedBuffer.Clear();
                }
            }
        }
    }

    public string PauseButtonText => IsPaused ? "Resume feed" : "Pause feed";

    public bool StartOnLaunch
    {
        get => _settings.StartSyslogOnLaunch;
        set
        {
            if (_settings.StartSyslogOnLaunch != value)
            {
                _settings.StartSyslogOnLaunch = value;
                _settings.Save();
                OnPropertyChanged();
            }
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (SetProperty(ref _searchText, value))
            {
                View.Refresh();
            }
        }
    }

    public string Filter
    {
        get => _filter;
        private set
        {
            if (SetProperty(ref _filter, value))
            {
                View.Refresh();
            }
        }
    }

    public int Total
    {
        get => _total;
        private set => SetProperty(ref _total, value);
    }

    public int Errors
    {
        get => _errors;
        private set => SetProperty(ref _errors, value);
    }

    public int Warnings
    {
        get => _warnings;
        private set => SetProperty(ref _warnings, value);
    }

    public int Info
    {
        get => _info;
        private set => SetProperty(ref _info, value);
    }

    public string LocalAddressHint => "Point devices at this PC's IP address on the lab network (e.g. 10.20.20.1).";

    public void Shutdown() => _ = _listener.StopAsync();

    private async Task ToggleListenerAsync()
    {
        if (IsListening)
        {
            await _listener.StopAsync();
            IsListening = false;
            StatusText = "Listener stopped.";
            AppAuditLog.Write("Syslog listener stopped");
            return;
        }

        if (!int.TryParse(PortText, out int port) || port is < 1 or > 65535)
        {
            StatusText = "Enter a port number from 1 to 65535 (syslog's standard port is 514).";
            return;
        }

        try
        {
            _listener.Start(port);
            IsListening = true;
            _settings.SyslogPort = port;
            _settings.Save();
            StatusText = $"Listening on UDP {port} on all network interfaces. If Windows Firewall asks, allow it on private networks so lab devices can reach you.";
            AppAuditLog.Write($"Syslog listener started on UDP {port}");
        }
        catch (SyslogListenerException ex)
        {
            StatusText = ex.Message;
        }
    }

    private async Task SendTestAsync()
    {
        await SyslogListener.SendAsync("127.0.0.1", _listener.Port, 4, "Test message from Qorvaxis. If you can read this, the syslog server works.");
        StatusText = $"Sent a test message to 127.0.0.1:{_listener.Port}. Equivalent on Linux: logger -n 127.0.0.1 -P {_listener.Port} \"hello\"";
    }

    /// <summary>
    /// Sends realistic, clearly simulated attack logs to this PC so the detection rules can be
    /// explored without a lab. Uses the lab's example attacker address 10.20.66.5.
    /// </summary>
    private async Task SimulateAttackAsync()
    {
        int port = _listener.Port;
        const string attacker = "10.20.66.5";

        for (int i = 0; i < 6; i++)
        {
            await SyslogListener.SendAsync("127.0.0.1", port, 6, $"[SIMULATED] sshd[4242]: Failed password for root from {attacker} port {51200 + i} ssh2");
        }

        await SyslogListener.SendAsync("127.0.0.1", port, 6, $"[SIMULATED] sshd[4242]: Accepted password for root from {attacker} port 51299 ssh2");

        for (int dport = 20; dport < 32; dport++)
        {
            await SyslogListener.SendAsync("127.0.0.1", port, 6, $"[SIMULATED] %SEC-6-IPACCESSLOGP: list 110 denied tcp {attacker}(40112) -> 10.20.20.10({dport}), 1 packet");
        }

        await SyslogListener.SendAsync("127.0.0.1", port, 3, "[SIMULATED] %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down");

        StatusText = "Sent 20 simulated attack messages (marked [SIMULATED]). Open Alerts to see what the detection rules made of them.";
        AppAuditLog.Write("Simulated attack logs sent to the local syslog listener");
    }

    private void OnMessageReceived(SyslogMessage message)
    {
        // Runs on the network thread: detection now, display later in batches.
        _engine.ProcessLog(message);
        _incoming.Enqueue(message);
    }

    private void Drain()
    {
        if (_incoming.IsEmpty)
        {
            return;
        }

        var batch = new List<SyslogMessage>();
        while (batch.Count < 2000 && _incoming.TryDequeue(out SyslogMessage? message))
        {
            batch.Add(message);
        }

        SyslogArchive.Append(batch);

        foreach (SyslogMessage message in batch)
        {
            Total++;
            if (message.Severity <= 3)
            {
                Errors++;
            }
            else if (message.Severity == 4)
            {
                Warnings++;
            }
            else
            {
                Info++;
            }

            if (IsPaused)
            {
                _pausedBuffer.Add(message);
            }
            else
            {
                AddLine(message);
            }
        }
    }

    private void AddLine(SyslogMessage message)
    {
        Lines.Insert(0, new LogLineViewModel(message));
        if (Lines.Count > MaxLines)
        {
            Lines.RemoveAt(Lines.Count - 1);
        }
    }

    private void Clear()
    {
        Lines.Clear();
        _pausedBuffer.Clear();
        Total = Errors = Warnings = Info = 0;
        StatusText = $"Feed cleared. Everything received is still in the daily archive ({SyslogArchive.Folder}).";
    }

    private bool Matches(object item)
    {
        if (item is not LogLineViewModel line)
        {
            return false;
        }

        bool severityOk = Filter switch
        {
            "Error" => line.Level <= 3,
            "Warning" => line.Level == 4,
            "Info" => line.Level >= 5,
            _ => true,
        };

        return severityOk
            && (SearchText.Length == 0 || line.SearchText.Contains(SearchText, StringComparison.OrdinalIgnoreCase));
    }

    internal static void OpenFolder(string folder)
    {
        Directory.CreateDirectory(folder);
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{folder}\"") { UseShellExecute = true });
    }
}
