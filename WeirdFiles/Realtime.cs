using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace WeirdFiles;

public enum EvKind { ProcessStart, ProcessEnd, Image, Connect, Accept, UdpSend, FileOpen }

/// <summary>One event reported by the Windows kernel.</summary>
public sealed class KernelEvent
{
    public EvKind Kind;
    public DateTime Time;
    public int Pid, ParentPid, LocalPort, RemotePort;
    public string Path, CommandLine, ImageName;
    public IPAddress Local, Remote;
    public bool Creates;
    /// <summary>Signature check started at once, since malware may delete its own files.</summary>
    public Task<SignatureInfo> Sig;
}

/// <summary>
/// Receives process, DLL, network and file events from Windows as they happen (Event Tracing for
/// Windows). Windows keeps the events in its own buffers, so even a process that only lives for a
/// few milliseconds is reported. Requires administrator rights.
/// </summary>
public sealed unsafe class KernelEvents : IDisposable
{
    const string SystemSession = "WeirdFiles-System", FileSession = "WeirdFiles-Files";
    const int MaxQueue = 500_000;

    static readonly Guid ProcessGuid = new("3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c");
    static readonly Guid ImageGuid = new("2cb15d1d-5fc1-11d2-abe1-00a0c911f518");
    static readonly Guid TcpGuid = new("9a280ac0-c8e0-11d1-84e2-00c04fb998a2");
    static readonly Guid UdpGuid = new("bf3a50c5-a9c9-4988-a005-2df0b7c80f80");
    static readonly Guid FileGuid = new("edd08927-9cc4-4e65-b970-c2560fb5c289");

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    delegate void EventCallback(byte* record);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int StartTraceW(out ulong handle, string name, byte* props);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int ControlTraceW(ulong handle, string name, byte* props, uint code);
    [DllImport("advapi32.dll")]
    static extern int EnableTraceEx2(ulong handle, Guid* provider, uint code, byte level, ulong any, ulong all, uint timeout, IntPtr p);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern ulong OpenTraceW(byte* logfile);
    [DllImport("advapi32.dll")]
    static extern int ProcessTrace(ulong* handles, uint count, IntPtr start, IntPtr end);
    [DllImport("advapi32.dll")]
    static extern int CloseTrace(ulong handle);

    readonly object _lock = new();
    readonly EventCallback _callback; // must be kept alive while Windows calls it
    readonly List<ulong> _traces = new();
    readonly List<Thread> _threads = new();
    readonly HashSet<(int, IPAddress, int)> _udpSeen = new();
    List<KernelEvent> _queue = new();
    long _dropped;

    public KernelEvents() => _callback = OnEvent;

    public long Dropped => Interlocked.Read(ref _dropped);
    public bool Healthy => _threads.Count == 2 && _threads.All(t => t.IsAlive);

    /// <summary>Throws Win32Exception if Windows refuses, e.g. without administrator rights.</summary>
    public void Start()
    {
        try
        {
            // Process start/stop, loaded images and TCP/UDP.
            Begin(SystemSession, 0x02000000, 0x1 | 0x4 | 0x10000);
            ulong h = Begin(FileSession, 0, 0);
            var g = FileGuid;
            Check(EnableTraceEx2(h, &g, 1, 5, 0x80, 0, 0, IntPtr.Zero)); // 0x80 = files being opened or created
            Open(SystemSession);
            Open(FileSession);
        }
        catch { Dispose(); throw; }
    }

    static void Check(int rc) { if (rc != 0) throw new System.ComponentModel.Win32Exception(rc); }

    const int PropsSize = 120 + 1024;

    static void InitProps(byte* p)
    {
        new Span<byte>(p, PropsSize).Clear();
        *(uint*)p = PropsSize;                 // Wnode.BufferSize
        *(uint*)(p + 44) = 0x00020000;         // WNODE_FLAG_TRACED_GUID
        *(uint*)(p + 116) = 120;               // LoggerNameOffset
    }

    static ulong Begin(string name, uint mode, uint flags)
    {
        StopSession(name); // left behind if the program was killed
        byte* p = stackalloc byte[PropsSize];
        InitProps(p);
        *(Guid*)(p + 24) = Guid.NewGuid();
        *(uint*)(p + 40) = 1;                  // time stamps from the performance counter
        *(uint*)(p + 48) = 256;                // buffer size, KB
        *(uint*)(p + 52) = 16;                 // minimum buffers
        *(uint*)(p + 56) = 128;                // maximum buffers
        *(uint*)(p + 64) = 0x100 | mode;       // EVENT_TRACE_REAL_TIME_MODE
        *(uint*)(p + 68) = 1;                  // deliver at least every second
        *(uint*)(p + 72) = flags;
        Check(StartTraceW(out ulong h, name, p));
        return h;
    }

    static void StopSession(string name)
    {
        byte* p = stackalloc byte[PropsSize];
        InitProps(p);
        ControlTraceW(0, name, p, 1);
    }

    /// <summary>Number of events Windows had to discard because the computer was too busy.</summary>
    public static long LostEvents()
    {
        long n = 0;
        byte* p = stackalloc byte[PropsSize];
        foreach (var name in new[] { SystemSession, FileSession })
        {
            InitProps(p);
            if (ControlTraceW(0, name, p, 0) == 0) n += *(uint*)(p + 88) + *(uint*)(p + 100);
        }
        return n;
    }

    void Open(string name)
    {
        byte* f = stackalloc byte[448]; // EVENT_TRACE_LOGFILEW
        new Span<byte>(f, 448).Clear();
        ulong h;
        fixed (char* n = name)
        {
            *(char**)(f + 8) = n;
            *(uint*)(f + 28) = 0x100 | 0x10000000; // real time, EVENT_RECORD callback
            *(IntPtr*)(f + 424) = Marshal.GetFunctionPointerForDelegate(_callback);
            h = OpenTraceW(f);
        }
        if (h == ulong.MaxValue) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        _traces.Add(h);
        var t = new Thread(() => { ulong x = h; ProcessTrace(&x, 1, IntPtr.Zero, IntPtr.Zero); })
        { IsBackground = true, Name = name, Priority = ThreadPriority.AboveNormal };
        _threads.Add(t);
        t.Start();
    }

    public void Dispose()
    {
        StopSession(SystemSession);
        StopSession(FileSession);
        foreach (var h in _traces) CloseTrace(h);
        foreach (var t in _threads) t.Join(3000);
        _traces.Clear();
        _threads.Clear();
    }

    /// <summary>Takes the events that are older than the given time, in the order they happened.</summary>
    public List<KernelEvent> Take(DateTime before)
    {
        List<KernelEvent> all;
        lock (_lock)
        {
            all = _queue;
            _queue = new();
            _udpSeen.Clear();
        }
        var ready = new List<KernelEvent>(all.Count);
        var wait = new List<KernelEvent>();
        foreach (var e in all) (e.Time <= before ? ready : wait).Add(e);
        if (wait.Count > 0) lock (_lock) { wait.AddRange(_queue); _queue = wait; }
        // Stable sort: events with the same time stamp keep the order they were delivered in.
        return ready.OrderBy(e => e.Time).ToList();
    }

    void Add(KernelEvent e)
    {
        lock (_lock)
        {
            if (_queue.Count >= MaxQueue) { _dropped++; return; }
            _queue.Add(e);
        }
    }

    void OnEvent(byte* r)
    {
        try { Parse(r); } catch { } // an exception must never reach Windows
    }

    void Parse(byte* r)
    {
        var provider = *(Guid*)(r + 24);
        int op = r[45], len = *(ushort*)(r + 86);
        byte* d = *(byte**)(r + 96);
        bool is64 = (*(ushort*)(r + 4) & 0x20) == 0; // not a 32-bit header
        if (!is64) return;
        DateTime Time() => DateTime.FromFileTime(*(long*)(r + 16));

        if (provider == FileGuid)
        {
            int pid = *(int*)(r + 12), version = r[42];
            if (*(ushort*)(r + 40) != 12 || pid <= 4 || pid == Environment.ProcessId) return;
            int at = version == 0 ? 24 : 20;
            uint options = *(uint*)(d + at);
            if ((options & 1) != 0) return; // a folder
            Add(new KernelEvent { Kind = EvKind.FileOpen, Time = Time(), Pid = pid, Creates = options >> 24 != 1, Path = Wide(d, len, at + 12) });
        }
        else if (provider == ProcessGuid && (op is 1 or 2))
        {
            const int sid = 36; // key 8, pid, parent, session, exit status, page table 8, flags
            var e = new KernelEvent { Kind = op == 1 ? EvKind.ProcessStart : EvKind.ProcessEnd, Time = Time(), Pid = *(int*)(d + 8), ParentPid = *(int*)(d + 12) };
            if (op == 1)
            {
                int name = *(int*)(d + sid) == 0 ? sid + 4 : sid + 16 + 8 + 4 * d[sid + 17];
                int end = name;
                while (end < len && d[end] != 0) end++;
                e.ImageName = Encoding.Default.GetString(d + name, Math.Max(0, end - name));
                e.CommandLine = Wide(d, len, end + 1);
            }
            Add(e);
        }
        else if (provider == ImageGuid && op == 10)
        {
            int pid = *(int*)(d + 16);
            if (pid <= 4 || pid == Environment.ProcessId) return;
            var e = new KernelEvent { Kind = EvKind.Image, Time = Time(), Pid = pid, Path = DevicePath.ToDos(Wide(d, len, 56)) };
            if (!DevicePath.InSystemDirs(e.Path)) e.Sig = Task.Run(() => Signature.Check(e.Path));
            Add(e);
        }
        else if (provider == TcpGuid && (op is 12 or 15 or 28 or 31))
            AddNet(d, op >= 26, op is 12 or 28 ? EvKind.Connect : EvKind.Accept, Time());
        else if (provider == UdpGuid && (op is 10 or 26))
            AddNet(d, op == 26, EvKind.UdpSend, Time());
    }

    void AddNet(byte* d, bool v6, EvKind kind, DateTime time)
    {
        int pid = *(int*)d, n = v6 ? 16 : 4;
        if (pid <= 4 || pid == Environment.ProcessId) return;
        static int Port(byte* p) => p[0] << 8 | p[1];
        var remote = new IPAddress(new ReadOnlySpan<byte>(d + 8, n));
        int port = Port(d + 8 + 2 * n);
        // UDP reports every packet; one per address and round is enough.
        if (kind == EvKind.UdpSend) lock (_lock) if (!_udpSeen.Add((pid, remote, port))) return;
        Add(new KernelEvent
        {
            Kind = kind, Time = time, Pid = pid, Remote = remote, RemotePort = port,
            Local = new IPAddress(new ReadOnlySpan<byte>(d + 8 + n, n)), LocalPort = Port(d + 10 + 2 * n)
        });
    }

    static string Wide(byte* d, int len, int at)
    {
        int end = at;
        while (end + 1 < len && *(char*)(d + end) != 0) end += 2;
        return end > at ? new string((char*)(d + at), 0, (end - at) / 2) : "";
    }
}

/// <summary>Translates kernel paths (\Device\HarddiskVolume3\…) to ordinary ones (C:\…).</summary>
public static class DevicePath
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint QueryDosDeviceW(string drive, char[] target, int max);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetLongPathNameW(string path, StringBuilder buf, int max);

    static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string[] SystemDirs =
    {
        WinDir + "\\",
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + "\\",
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + "\\"
    };
    static List<(string Device, string Drive)> _map = new();
    static DateTime _loaded;

    public static bool InSystemDirs(string path) => SystemDirs.Any(d => path.StartsWith(d, StringComparison.OrdinalIgnoreCase));

    public static string ToDos(string p)
    {
        if (p.StartsWith(@"\??\")) p = p[4..];
        else if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = WinDir + p[11..];
        else if (p.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase)) p = @"\" + p[11..];
        else if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            if (DateTime.UtcNow - _loaded > TimeSpan.FromSeconds(30)) Load(); // drives can be added
            foreach (var (device, drive) in _map)
                if (p.StartsWith(device, StringComparison.OrdinalIgnoreCase)) { p = drive + p[(device.Length - 1)..]; break; }
        }
        if (p.Contains('~'))
        {
            var sb = new StringBuilder(1024);
            uint n = GetLongPathNameW(p, sb, sb.Capacity);
            if (n > 0 && n < sb.Capacity) p = sb.ToString();
        }
        return p;
    }

    static void Load()
    {
        var map = new List<(string, string)>();
        var buf = new char[1024];
        for (char c = 'A'; c <= 'Z'; c++)
            if (QueryDosDeviceW(c + ":", buf, buf.Length) > 0)
                map.Add((new string(buf, 0, Array.IndexOf(buf, '\0')) + "\\", c + ":"));
        _map = map;
        _loaded = DateTime.UtcNow;
    }
}

/// <summary>
/// Evaluates the events with the same rules as the process list. Risky processes are sent to the
/// monitor (warnings) and, with everything they did, to the history.
/// </summary>
public sealed class RealtimeMonitor : IDisposable
{
    const int Threshold = 15, MaxFilesPerProcess = 100;

    sealed class State
    {
        public ProcItem Item;
        public DateTime Start, End = DateTime.MaxValue;
        public int Files;
        public readonly HashSet<string> Dlls = new(StringComparer.OrdinalIgnoreCase), FilesSeen = new(StringComparer.OrdinalIgnoreCase);
    }

    readonly HistoryRecorder _history;
    readonly Func<ProcessMonitor> _monitor;
    readonly Dictionary<int, List<State>> _states = new();
    readonly HashSet<string> _cleanDlls = new(StringComparer.OrdinalIgnoreCase);
    KernelEvents _events;
    Thread _thread;
    volatile bool _run;
    DateTime _cleanup = DateTime.UtcNow;
    int _approvals = Approvals.Version;

    /// <summary>Empty when events are being received, otherwise the reason why not.</summary>
    public string Error { get; private set; } = "Not started";
    public bool Running => _run;

    public RealtimeMonitor(HistoryRecorder history, Func<ProcessMonitor> monitor) { _history = history; _monitor = monitor; }

    public void Start()
    {
        if (_run) return;
        _run = true;
        _thread = new Thread(Loop) { IsBackground = true, Name = "Realtime events" };
        _thread.Start();
    }

    public void Stop()
    {
        if (!_run) return;
        _run = false;
        _thread.Join(5000);
        _events?.Dispose();
        _events = null;
        Error = "Not started";
    }

    public void Dispose() => Stop();

    void Loop()
    {
        var retry = DateTime.MinValue;
        while (_run)
        {
            // Restarted if something else stops the event session.
            if (_events?.Healthy != true && DateTime.UtcNow >= retry)
            {
                retry = DateTime.UtcNow.AddSeconds(10);
                _events?.Dispose();
                var ev = new KernelEvents();
                try { ev.Start(); _events = ev; Error = ""; }
                catch (Exception ex) { _events = null; Error = ex.Message; }
            }
            // Windows delivers within a second; waiting a little longer puts all sources in the right order.
            if (_events != null)
                try { Handle(_events.Take(DateTime.Now.AddSeconds(-2.5))); } catch { }
            for (int i = 0; i < 10 && _run; i++) Thread.Sleep(100);
        }
    }

    ProcItem Find(int pid, DateTime time, out State state)
    {
        state = _states.TryGetValue(pid, out var list) ? list.FindLast(s => s.Start <= time && time <= s.End) : null;
        if (state != null) return state.Item;
        var p = ProcessSnapshot.Find(pid);
        if (p == null || p.Started > time.AddSeconds(1)) return null;
        // Already running when the events started.
        state = new State { Item = p, Start = p.Started ?? DateTime.MinValue };
        if (list == null) _states[pid] = list = new();
        list.Add(state);
        return p;
    }

    void Handle(List<KernelEvent> events)
    {
        if (events.Count == 0) return;
        ProcessSnapshot.EnsureLoaded();
        if (_approvals != Approvals.Version)
        {
            _approvals = Approvals.Version;
            foreach (var s in _states.Values.SelectMany(l => l)) Approvals.Update(s.Item);
        }
        var watched = _history.Running ? _history.WatchedFiles() : new();
        var conns = new List<(ProcItem, NetConn)>();

        foreach (var e in events)
        {
            if (e.Kind == EvKind.ProcessStart)
            {
                var parent = Find(e.ParentPid, e.Time, out _);
                if (!_states.TryGetValue(e.Pid, out var list)) _states[e.Pid] = list = new();
                list.Add(new State
                {
                    Start = e.Time,
                    Item = new ProcItem
                    {
                        Pid = e.Pid, ParentPid = e.ParentPid, Name = e.ImageName, CommandLine = e.CommandLine, Started = e.Time,
                        ParentAlive = parent != null, ParentName = parent?.Name ?? ""
                    }
                });
                continue;
            }

            var p = Find(e.Pid, e.Time, out var s);
            if (p == null) continue;
            switch (e.Kind)
            {
                case EvKind.ProcessEnd:
                    s.End = e.Time;
                    break;
                case EvKind.Image when p.Path == null && s.Item.Findings.Count == 0 && s.Dlls.Count == 0:
                    // The first image loaded in a new process is the program itself.
                    p.Path = e.Path;
                    p.Name = Path.GetFileName(e.Path);
                    p.Sig = SigOf(e);
                    Evaluate(p, e.Time);
                    if (watched.TryGetValue(e.Path, out var we)) _history.RecordUse(we, p, "Running as program");
                    break;
                case EvKind.Image:
                    OnDll(p, s, e, watched);
                    break;
                case EvKind.FileOpen:
                    OnFile(p, s, e, watched);
                    break;
                default:
                    if (_history.Running && (p.Score >= Threshold || (!p.Approved && Heuristics.IsSystemTool(p.Name))) && ToConn(e) is { IsExternal: true } c)
                        conns.Add((p, c));
                    break;
            }
        }
        if (conns.Count > 0) Task.Run(() => _history.RecordConnections(conns)); // looks up names, which can be slow
        _history.Commit();

        if (DateTime.UtcNow - _cleanup > TimeSpan.FromMinutes(1))
        {
            _cleanup = DateTime.UtcNow;
            _cleanDlls.Clear();
            var old = DateTime.Now.AddMinutes(-1);
            foreach (var (pid, list) in _states.ToList())
            {
                list.RemoveAll(s => s.End < old || (s.End == DateTime.MaxValue && s.Start < old && ProcessSnapshot.Find(pid) == null));
                if (list.Count == 0) _states.Remove(pid);
            }
        }
    }

    static SignatureInfo SigOf(KernelEvent e) => e.Sig != null ? e.Sig.GetAwaiter().GetResult() : Signature.Check(e.Path);

    void Evaluate(ProcItem p, DateTime time)
    {
        var map = new Dictionary<int, ProcItem> { [p.Pid] = p };
        var parent = p.ParentAlive ? Find(p.ParentPid, time, out _) : null;
        if (parent != null) map[p.ParentPid] = parent;
        // How many copies are running is left to the regular check, which sees all processes at once.
        var f = Heuristics.EvaluateProcess(p, map, ProcessSnapshot.Auto, new());
        if (parent is { Score: >= 40, Pid: > 4 }) f.Add(new Finding(Risk.Medium, $"Started by the high-risk process {parent.Name} ({parent.Pid})"));
        p.Findings = f;
        Approvals.Update(p);
        if (p.Score < Threshold) return;
        if (_history.Running) _history.RecordProcess(p);
        if (_monitor() is { Running: true } m) m.Report(new[] { p });
    }

    void OnDll(ProcItem p, State s, KernelEvent e, Dictionary<string, HistoryEntry> watched)
    {
        if (!_history.Running || !s.Dlls.Add(e.Path) || string.Equals(e.Path, p.Path, StringComparison.OrdinalIgnoreCase)) return;
        if (watched.TryGetValue(e.Path, out var w)) _history.RecordUse(w, p, "Loaded as module (DLL)");
        bool sys = DevicePath.InSystemDirs(e.Path);
        if (sys && (_cleanDlls.Contains(e.Path) || !File.Exists(e.Path))) return;
        var m = new ModRow { Name = Path.GetFileName(e.Path), Path = e.Path, Sig = SigOf(e) };
        m.Findings = Heuristics.EvaluateModule(m.Path, m.Sig);
        Approvals.Update(m);
        if (m.Score >= Threshold) _history.RecordDlls(p, new List<ModRow> { m });
        else if (sys) _cleanDlls.Add(e.Path);
    }

    void OnFile(ProcItem p, State s, KernelEvent e, Dictionary<string, HistoryEntry> watched)
    {
        bool risky = p.Score >= Threshold;
        if (!_history.Running || (!risky && watched.Count == 0)) return;
        string path = DevicePath.ToDos(e.Path);
        if (watched.TryGetValue(path, out var w))
        {
            if (s.FilesSeen.Add(path)) _history.RecordUse(w, p, "Opened the file");
            return;
        }
        if (!risky || s.Files >= MaxFilesPerProcess || !HistoryRecorder.IsInteresting(path) || !s.FilesSeen.Add(path)) return;
        // Programs often look for files that do not exist. Created files count even if already deleted.
        if (!e.Creates && !File.Exists(path)) return;
        s.Files++;
        _history.RecordFile(p, path);
    }

    static NetConn ToConn(KernelEvent e)
    {
        static IPAddress Plain(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
        var remote = Plain(e.Remote);
        return new NetConn
        {
            Proto = e.Kind == EvKind.UdpSend ? "UDP" : "TCP", Pid = e.Pid, RemoteIp = remote.ToString(),
            Local = new IPEndPoint(Plain(e.Local), e.LocalPort).ToString(), Remote = new IPEndPoint(remote, e.RemotePort).ToString(),
            Direction = e.Kind == EvKind.Accept ? "In" : "Out", State = ""
        };
    }
}
