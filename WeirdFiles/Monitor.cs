using System.Diagnostics;
using System.Text.Json;

namespace WeirdFiles;

/// <summary>A warning that has been shown. Each program is only warned about once.</summary>
public sealed class Alert
{
    public string Key { get; set; }
    public DateTime Time { get; set; }
    public string Name { get; set; }
    public int Pid { get; set; }
    public int Score { get; set; }
    public string Path { get; set; }
    public string Flags { get; set; }
    public string RiskText => Scoring.Level(Score);
    public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
}

/// <summary>Remembers which programs have already been warned about (%APPDATA%\WeirdFiles\alerts.json).</summary>
public static class AlertStore
{
    static readonly object Lock = new();
    static List<Alert> _alerts;

    static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WeirdFiles", "alerts.json");

    static List<Alert> All
    {
        get
        {
            if (_alerts != null) return _alerts;
            try { if (File.Exists(FilePath)) _alerts = JsonSerializer.Deserialize<List<Alert>>(File.ReadAllText(FilePath)); }
            catch { }
            return _alerts ??= new();
        }
    }

    public static List<Alert> Snapshot() { lock (Lock) return All.OrderByDescending(a => a.Time).ToList(); }

    public static bool Contains(string key) { lock (Lock) return All.Any(a => a.Key == key); }

    public static void Add(Alert a)
    {
        lock (Lock) { All.Add(a); Save(); }
    }

    public static void Clear()
    {
        lock (Lock) { All.Clear(); Save(); }
    }

    static void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(_alerts));
        }
        catch { }
    }

    /// <summary>
    /// Identifies a program: path + size + modification time. A program restarting gives the same key
    /// (no new warning), but if the file is replaced with something else it is warned about again.
    /// </summary>
    public static string KeyFor(ProcItem p)
    {
        if (string.IsNullOrEmpty(p.Path)) return "name:" + p.Name.ToLowerInvariant();
        try
        {
            var fi = new FileInfo(p.Path);
            if (fi.Exists) return $"{p.Path.ToLowerInvariant()}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}";
        }
        catch { }
        return p.Path.ToLowerInvariant();
    }
}

/// <summary>
/// Checks running processes at a regular interval. New processes are evaluated with the same rules as
/// the process list, and a warning is raised for risky ones – once per program, ever.
/// </summary>
public sealed class ProcessMonitor : IDisposable
{
    readonly HashSet<(int Pid, DateTime? Started)> _seen = new();
    readonly HashSet<int> _lastPids = new();
    readonly string _ownPath = Environment.ProcessPath ?? "";
    System.Threading.Timer _timer;
    AutoStart _auto;
    DateTime _autoLoaded;
    int _busy;

    /// <summary>Raised (on a worker thread) with the new warnings from one check.</summary>
    public event Action<List<Alert>> Alerted;

    public bool Running => _timer != null;

    public void Start()
    {
        if (_timer != null) return;
        int ms = Math.Clamp(Settings.Current.MonitorIntervalSeconds, 5, 3600) * 1000;
        _timer = new System.Threading.Timer(_ => Tick(), null, 2000, ms);
    }

    public void Stop()
    {
        _timer?.Dispose();
        _timer = null;
    }

    public void Dispose() => Stop();

    void Tick()
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try { Check(); }
        catch { }
        finally { Volatile.Write(ref _busy, 0); }
    }

    /// <summary>One check. Public so it can be tested without a timer.</summary>
    public List<Alert> Check()
    {
        // Cheap first step: only do the full scan if there are process IDs we have not seen.
        var pids = new HashSet<int>();
        foreach (var pr in Process.GetProcesses()) { pids.Add(pr.Id); pr.Dispose(); }
        bool anyNew = pids.Any(id => !_lastPids.Contains(id));
        _lastPids.Clear(); _lastPids.UnionWith(pids);
        if (!anyNew) return new();

        var list = ProcessScanner.GetAll();
        if (_auto == null || DateTime.UtcNow - _autoLoaded > TimeSpan.FromMinutes(5))
        {
            _auto = AutoStart.Load();
            _autoLoaded = DateTime.UtcNow;
        }

        var fresh = list.Where(p => !_seen.Contains((p.Pid, p.Started))).ToList();
        _seen.Clear();
        foreach (var p in list) _seen.Add((p.Pid, p.Started));
        if (fresh.Count == 0) return new();

        // Signatures are cached per file, so checking all of them is cheap after the first round.
        foreach (var p in list)
            if (!string.IsNullOrEmpty(p.Path)) p.Sig = Signature.Check(p.Path);
        Heuristics.EvaluateAll(list, _auto);

        int threshold = Settings.Current.AlertMedium ? 15 : 40;
        var alerts = new List<Alert>();
        foreach (var p in fresh.Where(p => p.Score >= threshold).OrderByDescending(p => p.Score))
        {
            if (p.Pid == Environment.ProcessId || string.Equals(p.Path, _ownPath, StringComparison.OrdinalIgnoreCase)) continue;
            string key = AlertStore.KeyFor(p);
            if (AlertStore.Contains(key) || alerts.Any(a => a.Key == key)) continue;
            var a = new Alert
            {
                Key = key, Time = DateTime.Now, Name = p.Name, Pid = p.Pid, Score = p.Score,
                Path = p.Path ?? "", Flags = p.FlagsText
            };
            AlertStore.Add(a);
            alerts.Add(a);
        }
        if (alerts.Count > 0) Alerted?.Invoke(alerts);
        return alerts;
    }
}
