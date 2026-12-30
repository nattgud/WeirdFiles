using System.Windows;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

namespace WeirdFiles;

public partial class App : Application
{
    const string MutexName = "WeirdFiles.SingleInstance";
    const string ShowEventName = "WeirdFiles.ShowWindow";

    Mutex _mutex;
    EventWaitHandle _showEvent;
    MainWindow _main;
    Forms.NotifyIcon _tray;
    Forms.ToolStripMenuItem _pauseItem;
    ProcessMonitor _monitor;
    public HistoryRecorder History { get; } = new();
    public RealtimeMonitor Realtime { get; private set; }
    int? _lastAlertPid;
    bool _hiddenTipShown;

    public static new App Current => (App)Application.Current;
    public bool Exiting { get; private set; }
    public bool BackgroundEnabled => Settings.Current.Monitor;

    public App()
    {
        // English UI: use English number/date formatting regardless of the Windows locale
        var en = System.Globalization.CultureInfo.GetCultureInfo("en-US");
        System.Globalization.CultureInfo.DefaultThreadCurrentCulture = en;
        System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = en;
        Thread.CurrentThread.CurrentCulture = en;
        Thread.CurrentThread.CurrentUICulture = en;
    }

    void OnStartup(object sender, StartupEventArgs e)
    {
        bool background = e.Args.Any(a => a.Equals("--background", StringComparison.OrdinalIgnoreCase));

        // Only one instance: a second start just brings the running one to the front.
        _mutex = new Mutex(true, MutexName, out bool first);
        if (!first)
        {
            if (!background)
                try { EventWaitHandle.OpenExisting(ShowEventName).Set(); } catch { }
            Shutdown();
            return;
        }

        // Started at logon, but background mode has since been turned off.
        if (background && !Settings.Current.Monitor) { Shutdown(); return; }

        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        new Thread(() =>
        {
            while (_showEvent.WaitOne())
                Dispatcher.BeginInvoke(() => ShowMain(null));
        }) { IsBackground = true }.Start();

        _main = new MainWindow();
        Realtime = new RealtimeMonitor(History, () => _monitor);
        if (Settings.Current.KeepHistory) History.Start();
        if (Settings.Current.Monitor) StartBackground();
        UpdateRealtime();
        if (!background) _main.Show();
    }

    // =====================================================================
    // Background mode: tray icon + process monitor
    // =====================================================================
    public void SetBackground(bool on)
    {
        Settings.Current.Monitor = on;
        Settings.Current.Save();
        if (on) StartBackground();
        else StopBackground();
        UpdateRealtime();
    }

    /// <summary>Events are only collected while the monitor or the history needs them.</summary>
    public void UpdateRealtime()
    {
        if (History.Running || _monitor?.Running == true) Realtime.Start(); else Realtime.Stop();
    }

    void StartBackground()
    {
        if (_tray == null)
        {
            var menu = new Forms.ContextMenuStrip();
            menu.Items.Add("Open WeirdFiles", null, (_, _) => ShowMain(null));
            _pauseItem = new Forms.ToolStripMenuItem("Pause monitoring", null, (_, _) => TogglePause());
            menu.Items.Add(_pauseItem);
            menu.Items.Add(new Forms.ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) => ExitApp());

            _tray = new Forms.NotifyIcon
            {
                Icon = System.Drawing.SystemIcons.Shield,
                Text = "WeirdFiles – monitoring processes",
                ContextMenuStrip = menu,
                Visible = true
            };
            _tray.DoubleClick += (_, _) => ShowMain(null);
            _tray.BalloonTipClicked += (_, _) => ShowMain(_lastAlertPid);
        }
        if (_monitor == null)
        {
            _monitor = new ProcessMonitor();
            _monitor.Alerted += alerts => Dispatcher.BeginInvoke(() => OnAlerts(alerts));
        }
        _monitor.Start();
        UpdateTray();
    }

    void StopBackground()
    {
        _monitor?.Dispose();
        _monitor = null;
        if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
    }

    void TogglePause()
    {
        if (_monitor == null) return;
        if (_monitor.Running) { _monitor.Stop(); History.Stop(); }
        else { _monitor.Start(); if (Settings.Current.KeepHistory) History.Start(); }
        UpdateRealtime();
        UpdateTray();
    }

    void UpdateTray()
    {
        if (_tray == null) return;
        bool running = _monitor?.Running == true;
        _pauseItem.Text = running ? "Pause monitoring" : "Resume monitoring";
        _tray.Text = running ? "WeirdFiles – monitoring processes" : "WeirdFiles – monitoring paused";
        _main?.UpdateMonitorStatus(running);
    }

    void OnAlerts(List<Alert> alerts)
    {
        _lastAlertPid = alerts[0].Pid;
        _main?.ShowAlerts();
        if (_tray == null) return;

        string title, text;
        if (alerts.Count == 1)
        {
            var a = alerts[0];
            title = $"{a.RiskText} risk process: {a.Name}";
            text = $"PID {a.Pid} – {a.Flags}";
        }
        else
        {
            title = $"{alerts.Count} risky processes started";
            text = string.Join(", ", alerts.Select(a => $"{a.Name} ({a.RiskText})"));
        }
        text += "\nClick to investigate.";
        if (title.Length > 63) title = title[..60] + "…";
        if (text.Length > 250) text = text[..230] + "…\nClick to investigate.";
        _tray.ShowBalloonTip(10000, title, text, Forms.ToolTipIcon.Warning);
    }

    /// <summary>Called when the main window is closed by the user.</summary>
    public bool HideInsteadOfClose()
    {
        if (Exiting || _tray == null) return false;
        if (!_hiddenTipShown)
        {
            _hiddenTipShown = true;
            _tray.ShowBalloonTip(5000, "WeirdFiles is still running",
                "Monitoring continues in the background. Right-click the tray icon to exit.", Forms.ToolTipIcon.Info);
        }
        return true;
    }

    public void ShowMain(int? pid) => _main?.ShowFromTray(pid);

    public void ExitApp()
    {
        if (Exiting) return;
        Exiting = true;
        StopBackground();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        StopBackground();
        Realtime?.Dispose();
        History.Dispose();
        base.OnExit(e);
    }

    void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        MessageBox.Show(e.Exception.Message, "Unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
