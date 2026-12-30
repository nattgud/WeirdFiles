using System.Diagnostics;
using System.Text.Json;

namespace WeirdFiles;

/// <summary>Something suspicious that was seen. Repeated sightings update LastSeen instead of adding rows.</summary>
public sealed class HistoryEntry
{
    public const string Process = "Process", Network = "Network", Dll = "DLL", File = "File", FileUse = "File use";

    public string Key { get; set; }
    public string Category { get; set; }
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public int Score { get; set; }
    public string ProcName { get; set; } = "";
    public int Pid { get; set; }
    /// <summary>The address, DLL or file concerned.</summary>
    public string Subject { get; set; } = "";
    public string Details { get; set; } = "";
    /// <summary>The file to analyze when the row is opened.</summary>
    public string FilePath { get; set; } = "";

    public string RiskText => Scoring.Level(Score);
    public string FirstText => FirstSeen.ToString("yyyy-MM-dd HH:mm:ss");
    public string LastText => LastSeen.ToString("yyyy-MM-dd HH:mm:ss");
    /// <summary>
    /// True if the user has approved what the entry is about. A suspicious DLL or file is still shown
    /// when an approved program used it.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsApproved => Category switch
    {
        Dll or File => Approvals.IsApproved(FilePath),
        FileUse => Details.StartsWith(OpenedBy) ? Approvals.IsApproved(ProgramPath) : Approvals.IsApproved(FilePath),
        _ => Approvals.IsApproved(ProgramPath)
    };
    public const string OpenedBy = "Opened by a suspicious process: ";
    /// <summary>Path of the program that did it (lower case, taken from the key).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string ProgramPath => Key?.Split('|') is { Length: > 1 } k ? k[1] : "";

    public string PidText => Pid > 0 ? Pid.ToString() : "";
}

/// <summary>Stores the history in %APPDATA%\WeirdFiles\history.json and removes old entries.</summary>
public sealed class HistoryStore
{
    const int MaxEntries = 5000;
    public static HistoryStore Default { get; } = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WeirdFiles", "history.json"));

    readonly object _lock = new();
    readonly string _file;
    readonly Dictionary<string, HistoryEntry> _entries = new();
    bool _dirty, _urgent;
    DateTime _saved = DateTime.UtcNow;

    public HistoryStore(string file)
    {
        _file = file;
        try
        {
            if (System.IO.File.Exists(file))
                foreach (var e in JsonSerializer.Deserialize<List<HistoryEntry>>(System.IO.File.ReadAllText(file)) ?? new())
                    if (e.Key != null) _entries[e.Key] = e;
        }
        catch { try { System.IO.File.Copy(file, file + ".damaged", true); } catch { } }
    }

    public List<HistoryEntry> Snapshot()
    {
        lock (_lock) return _entries.Values.OrderByDescending(e => e.LastSeen).ThenByDescending(e => e.Score).ToList();
    }

    public List<HistoryEntry> OfCategory(string category)
    {
        lock (_lock) return _entries.Values.Where(e => e.Category == category).ToList();
    }

    public void Record(string category, int score, string procName, int pid, string procPath, string subject, string details, string filePath, string keySubject = null)
    {
        string key = string.Join("|", category, string.IsNullOrEmpty(procPath) ? procName : procPath, keySubject ?? subject).ToLowerInvariant();
        var now = DateTime.Now;
        lock (_lock)
        {
            if (!_entries.TryGetValue(key, out var e))
            {
                _entries[key] = e = new HistoryEntry { Key = key, Category = category, FirstSeen = now };
                _urgent = true;
            }
            // Keep the most serious assessment, so a later milder one does not hide it.
            if (score >= e.Score) { e.Score = score; e.Details = details ?? ""; }
            e.LastSeen = now;
            e.ProcName = procName ?? "";
            e.Pid = pid;
            e.Subject = subject ?? "";
            e.FilePath = filePath ?? "";
            _dirty = true;
        }
    }

    public void Clear()
    {
        lock (_lock) { _entries.Clear(); _dirty = _urgent = true; }
        Save(true);
    }

    public void Prune(int days)
    {
        lock (_lock)
        {
            var limit = DateTime.Now.AddDays(-Math.Max(1, days));
            var old = _entries.Values.Where(e => e.LastSeen < limit)
                .Concat(_entries.Values.OrderByDescending(e => e.LastSeen).Skip(MaxEntries)).Select(e => e.Key).Distinct().ToList();
            foreach (var k in old) _entries.Remove(k);
            if (old.Count > 0) _dirty = true;
        }
    }

    /// <summary>New entries are written at once; updated "last seen" times at most once a minute.</summary>
    public void Save(bool force = false)
    {
        lock (_lock)
        {
            if (!_dirty || (!force && !_urgent && DateTime.UtcNow - _saved < TimeSpan.FromMinutes(1))) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
                System.IO.File.WriteAllText(_file + ".tmp", JsonSerializer.Serialize(_entries.Values));
                System.IO.File.Move(_file + ".tmp", _file, true);
                _dirty = _urgent = false;
                _saved = DateTime.UtcNow;
            }
            catch { }
        }
    }
}

/// <summary>
/// Samples the system while WeirdFiles is running and stores suspicious processes, their network
/// connections and open files, suspicious DLLs, and any use of files that were found suspicious.
/// </summary>
public sealed class HistoryRecorder : IDisposable
{
    const int Threshold = 15; // medium risk
    const int MaxFilesPerProcess = 100;
    static readonly TimeSpan FileInterval = TimeSpan.FromMinutes(1), DllInterval = TimeSpan.FromMinutes(10);

    readonly HistoryStore _store;
    readonly HashSet<(int, DateTime?)> _dllChecked = new();
    DateTime _lastFiles, _lastDlls = DateTime.UtcNow;
    System.Threading.Timer _timer;
    int _busy;

    public HistoryRecorder(HistoryStore store = null) => _store = store ?? HistoryStore.Default;

    public bool Running => _timer != null;

    public void Start() => _timer ??= new System.Threading.Timer(_ => Tick(), null, 5000, 10000);

    public void Stop()
    {
        _timer?.Dispose();
        _timer = null;
        _store.Save(true);
    }

    public void Dispose() => Stop();

    void Tick()
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try { Sample(); }
        catch { }
        finally { Volatile.Write(ref _busy, 0); }
    }

    /// <summary>One sample. Public so it can be tested without a timer.</summary>
    public void Sample()
    {
        var procs = ProcessSnapshot.Get().Where(p => p.Pid > 4 && p.Pid != Environment.ProcessId).ToList();
        var map = procs.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var watched = WatchedFiles();

        foreach (var p in procs)
        {
            if (p.Score >= Threshold) RecordProcess(p);
            if (p.Path != null && watched.TryGetValue(p.Path, out var w)) RecordUse(w, p, "Running as program");
        }

        // One failing source must not stop the others.
        try { SampleNetwork(map); } catch { }
        try { SampleDlls(procs, watched); } catch { }
        if (DateTime.UtcNow - _lastFiles >= FileInterval)
        {
            _lastFiles = DateTime.UtcNow;
            try { SampleFiles(map, watched); } catch { }
        }
        _store.Prune(Settings.Current.HistoryDays);
        _store.Save();
    }

    /// <summary>Files that were analyzed and found suspicious.</summary>
    public Dictionary<string, HistoryEntry> WatchedFiles() => _store.OfCategory(HistoryEntry.File).Where(e => !Approvals.IsApproved(e.FilePath))
        .GroupBy(e => e.FilePath, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    public void RecordProcess(ProcItem p) =>
        _store.Record(HistoryEntry.Process, p.Score, p.Name, p.Pid, p.Path, p.Path ?? p.Name, p.FlagsText, p.Path);

    public void RecordUse(HistoryEntry file, ProcItem p, string how) =>
        _store.Record(HistoryEntry.FileUse, file.Score, p.Name, p.Pid, p.Path, file.FilePath, $"{how}. File: {file.Details}", file.FilePath);

    public void RecordFile(ProcItem p, string path) =>
        _store.Record(HistoryEntry.FileUse, p.Score, p.Name, p.Pid, p.Path, path, HistoryEntry.OpenedBy + p.FlagsText, path);

    /// <summary>Windows' and installed programs' own files say nothing, and libraries are covered by the DLL check.</summary>
    public static bool IsInteresting(string path) => !DevicePath.InSystemDirs(path) && !path.StartsWith(@"\Device\") &&
        Path.GetExtension(path).ToLowerInvariant() is not (".dll" or ".mui" or ".winmd");

    public void Commit() => _store.Save();

    void SampleNetwork(Dictionary<int, ProcItem> map)
    {
        var hits = NetScanner.GetAll().Where(n => map.TryGetValue(n.Pid, out var p) &&
            ((p.Score >= Threshold && (n.IsExternal || n.Direction == "Listening")) || (n.IsExternal && !p.Approved && Heuristics.IsSystemTool(p.Name)))).ToList();
        if (hits.Count > 0) RecordConnections(hits.Select(n => (map[n.Pid], n)).ToList());
    }

    public void RecordConnections(List<(ProcItem, NetConn)> conns)
    {
        var ips = conns.Select(c => c.Item2).Where(n => n.IsExternal).Select(n => n.RemoteIp).Distinct().ToList();
        try
        {
            IpInfo.ResolveHosts(ips).Wait();
            if (Settings.Current.GeoLookup) IpInfo.ResolveGeo(ips).Wait();
        }
        catch { }

        foreach (var (p, n) in conns)
        {
            bool risky = p.Score >= Threshold;
            string why = risky ? p.FlagsText : "System/script tool with an internet connection";
            if (n.Direction == "Listening")
            {
                _store.Record(HistoryEntry.Network, p.Score, p.Name, p.Pid, p.Path, $"Listening on {n.Proto} {n.Local}", why, p.Path);
                continue;
            }
            string where = string.Join(", ", new[] { n.RemoteHost, n.Country, n.Org }.Where(s => !string.IsNullOrEmpty(s)));
            // The other end's port is random for incoming connections, so identify those by our own port.
            string key = n.Direction == "In" ? $"in|{n.LocalPort}|{n.RemoteIp}" : $"out|{n.Remote}";
            _store.Record(HistoryEntry.Network, risky ? p.Score : Threshold, p.Name, p.Pid, p.Path,
                $"{n.Direction}: {n.Proto} {n.Remote}" + (where.Length > 0 ? $" ({where})" : ""), why, p.Path, key);
        }
    }

    /// <summary>New processes are checked once, everything again every ten minutes (DLLs can be loaded later).</summary>
    void SampleDlls(List<ProcItem> procs, Dictionary<string, HistoryEntry> watched)
    {
        if (DateTime.UtcNow - _lastDlls >= DllInterval) { _dllChecked.Clear(); _lastDlls = DateTime.UtcNow; }
        _dllChecked.IntersectWith(procs.Select(p => (p.Pid, p.Started)));
        foreach (var p in procs)
        {
            // Give a new process a few seconds to load its DLLs.
            if (p.Started > DateTime.Now.AddSeconds(-5) || !_dllChecked.Add((p.Pid, p.Started))) continue;
            List<ModRow> mods;
            try { mods = ModuleScanner.Scan(p.Pid); } catch { continue; } // protected or exited
            RecordDlls(p, mods);
            foreach (var m in mods)
                if (m.Path != null && watched.TryGetValue(m.Path, out var w)) RecordUse(w, p, "Loaded as module (DLL)");
        }
    }

    public void RecordDlls(ProcItem p, List<ModRow> mods)
    {
        foreach (var m in mods)
            if (m.Score >= Threshold && !string.Equals(m.Path, p.Path, StringComparison.OrdinalIgnoreCase))
                _store.Record(HistoryEntry.Dll, m.Score, p.Name, p.Pid, p.Path, m.Path, m.FlagsText, m.Path);
    }

    void SampleFiles(Dictionary<int, ProcItem> map, Dictionary<string, HistoryEntry> watched)
    {
        var risky = map.Values.Where(p => p.Score >= Threshold).Select(p => p.Pid).ToHashSet();
        if (risky.Count == 0 && watched.Count == 0) return;
        var files = HandleScanner.Scan(pid => watched.Count > 0 || risky.Contains(pid), null);
        var perProc = new Dictionary<int, int>();
        foreach (var f in files)
        {
            if (!map.TryGetValue(f.Pid, out var p)) continue;
            if (watched.TryGetValue(f.Path, out var w)) { RecordUse(w, p, "Open file handle"); continue; }
            if (!risky.Contains(f.Pid) || !IsInteresting(f.Path) || Directory.Exists(f.Path)) continue;
            int n = perProc.GetValueOrDefault(f.Pid);
            if (n >= MaxFilesPerProcess) continue;
            perProc[f.Pid] = n + 1;
            RecordFile(p, f.Path);
        }
    }

    // ---------- Results from checks the user makes in the window ----------

    public void AddDllCheck(ProcItem p, List<ModRow> mods) { RecordDlls(p, mods); _store.Save(); }

    /// <summary>A suspicious file is remembered, and its use is followed from then on.</summary>
    public void AddFileCheck(string path, int score, string flags)
    {
        if (score < Threshold) return;
        _store.Record(HistoryEntry.File, score, "", 0, "", path, flags, path);
        _lastFiles = default;      // look for users of the file at the next sample
        _lastDlls = default;
        _store.Save();
    }
}

/// <summary>
/// The evaluated process list, shared by the monitor and the history so the system is only scanned
/// once. It is rebuilt only when processes have started or exited.
/// </summary>
public static class ProcessSnapshot
{
    static readonly object Lock = new();
    static List<ProcItem> _list;
    static HashSet<int> _pids = new();
    static AutoStart _auto;
    static DateTime _autoLoaded;
    static volatile Dictionary<int, ProcItem> _byPid;

    static volatile bool _stale;
    /// <summary>The list is evaluated again at the next check.</summary>
    public static void Invalidate() => _stale = true;

    public static AutoStart Auto => _auto;

    /// <summary>Looks in the latest list without scanning the system again.</summary>
    public static ProcItem Find(int pid) => _byPid?.GetValueOrDefault(pid);

    public static List<ProcItem> WithPath(string path) =>
        _byPid?.Values.Where(p => string.Equals(p.Path, path, StringComparison.OrdinalIgnoreCase)).ToList() ?? new();

    public static void EnsureLoaded() { if (_byPid == null) Get(); }

    public static List<ProcItem> Get()
    {
        lock (Lock)
        {
            var pids = new HashSet<int>();
            foreach (var pr in Process.GetProcesses()) { pids.Add(pr.Id); pr.Dispose(); }
            bool autoOld = _auto == null || DateTime.UtcNow - _autoLoaded > TimeSpan.FromMinutes(5);
            if (_list != null && !_stale && !autoOld && pids.SetEquals(_pids)) return _list;
            _stale = false;

            if (autoOld) { _auto = AutoStart.Load(); _autoLoaded = DateTime.UtcNow; }
            var list = ProcessScanner.GetAll();
            // Signatures are cached per file, so this is cheap after the first round.
            foreach (var p in list)
                if (!string.IsNullOrEmpty(p.Path)) p.Sig = Signature.Check(p.Path);
            Heuristics.EvaluateAll(list, _auto);
            _pids = pids;
            _byPid = list.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
            return _list = list;
        }
    }
}

public static class ModuleScanner
{
    /// <summary>Lists and evaluates the modules loaded in a process.</summary>
    public static List<ModRow> Scan(int pid)
    {
        var list = new List<ModRow>();
        using (var pr = Process.GetProcessById(pid))
            foreach (ProcessModule m in pr.Modules)
            {
                list.Add(new ModRow { Name = m.ModuleName, Path = m.FileName });
                m.Dispose();
            }
        Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2) }, r =>
        {
            r.Sig = Signature.Check(r.Path);
            r.Findings = Heuristics.EvaluateModule(r.Path, r.Sig);
            Approvals.Update(r);
        });
        return list.OrderByDescending(r => r.Score).ThenBy(r => r.Name).ToList();
    }
}
