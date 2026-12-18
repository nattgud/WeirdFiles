using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace WeirdFiles;

public sealed class OpenFileRow
{
    public int Pid { get; set; }
    public string ProcName { get; set; }
    public string Path { get; set; }
    public string Ext => System.IO.Path.GetExtension(Path);
}

public sealed class UserRow
{
    public int Pid { get; set; }
    public string Name { get; set; }
    public string How { get; set; }
    public string Detail { get; set; }
}

/// <summary>Hittar öppna filhandtag i alla processer (som Sysinternals Handle).</summary>
public static class HandleScanner
{
    const int SystemExtendedHandleInformation = 64;
    const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

    struct Entry { public int Pid; public long Handle; public ushort Type; }

    /// <summary>Kör frågor mot handtag i en egen tråd, eftersom vissa (t.ex. pipes) kan låsa sig.</summary>
    sealed class Worker
    {
        readonly AutoResetEvent _go = new(false), _done = new(false);
        IntPtr _h;
        string _res;

        public Worker() => new Thread(Loop) { IsBackground = true, Name = "HandleWorker" }.Start();

        void Loop()
        {
            while (true)
            {
                _go.WaitOne();
                string r = null;
                try { r = Resolve(_h); } catch { }
                _res = r;
                _done.Set();
            }
        }

        public bool Run(IntPtr h, int ms, out string res)
        {
            _h = h;
            _go.Set();
            if (_done.WaitOne(ms)) { res = _res; return true; }
            res = null;
            return false;
        }
    }

    static string Resolve(IntPtr h)
    {
        if (Native.GetFileType(h) != 1) return null; // FILE_TYPE_DISK
        var sb = new StringBuilder(1024);
        uint n = Native.GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
        if (n == 0) return null;
        if (n >= sb.Capacity)
        {
            sb = new StringBuilder((int)n + 1);
            if (Native.GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0) == 0) return null;
        }
        return NormalizePath(sb.ToString());
    }

    public static string NormalizePath(string p)
    {
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + p.Substring(8);
        if (p.StartsWith(@"\\?\")) return p.Substring(4);
        return p;
    }

    static List<Entry> Query()
    {
        int len = 1 << 22;
        while (true)
        {
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                int st = Native.NtQuerySystemInformation(SystemExtendedHandleInformation, buf, len, out int ret);
                if (st == STATUS_INFO_LENGTH_MISMATCH) { len = Math.Max(len * 2, ret + (1 << 20)); continue; }
                if (st != 0) throw new Win32Exception($"NtQuerySystemInformation misslyckades (0x{st:X8})");
                long count = Marshal.ReadInt64(buf);
                var list = new List<Entry>((int)count);
                for (long i = 0; i < count; i++)
                {
                    IntPtr e = buf + 16 + (int)(i * 40);
                    list.Add(new Entry
                    {
                        Pid = (int)Marshal.ReadInt64(e, 8),
                        Handle = Marshal.ReadInt64(e, 16),
                        Type = (ushort)Marshal.ReadInt16(e, 30)
                    });
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    /// <summary>Tar reda på vilket objekttyp-index som betyder "File" genom att öppna en egen fil.</summary>
    static List<Entry> QueryWithFileType(out ushort fileType)
    {
        using var fs = Hashes.OpenShared(Environment.ProcessPath!);
        long own = fs.SafeFileHandle.DangerousGetHandle().ToInt64();
        var list = Query();
        int me = Environment.ProcessId;
        fileType = list.FirstOrDefault(e => e.Pid == me && e.Handle == own).Type;
        if (fileType == 0) throw new InvalidOperationException("Kunde inte avgöra objekttypen för filer.");
        return list;
    }

    /// <summary>Listar öppna filer, för en process eller alla.</summary>
    public static List<OpenFileRow> Scan(int? pidFilter, Func<string, bool> pathFilter = null)
    {
        var entries = QueryWithFileType(out ushort ft);
        var result = new List<OpenFileRow>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var procHandles = new Dictionary<int, IntPtr>();
        var worker = new Worker();
        IntPtr self = Native.GetCurrentProcess();
        int me = Environment.ProcessId;
        try
        {
            foreach (var e in entries)
            {
                if (e.Type != ft || e.Pid <= 4 || e.Pid == me) continue;
                if (pidFilter.HasValue && e.Pid != pidFilter.Value) continue;
                if (!procHandles.TryGetValue(e.Pid, out var hp))
                {
                    hp = Native.OpenProcess(Native.PROCESS_DUP_HANDLE, false, e.Pid);
                    procHandles[e.Pid] = hp;
                }
                if (hp == IntPtr.Zero) continue;
                if (!Native.DuplicateHandle(hp, new IntPtr(e.Handle), self, out IntPtr dup, 0, false, 2)) continue;

                if (worker.Run(dup, 250, out string path))
                {
                    Native.CloseHandle(dup);
                    if (path != null && (pathFilter == null || pathFilter(path)) && seen.Add(e.Pid + "|" + path))
                        result.Add(new OpenFileRow { Pid = e.Pid, Path = path });
                }
                else
                {
                    worker = new Worker(); // den gamla tråden hänger på ett pipe-handtag – överge den
                }
            }
        }
        finally
        {
            foreach (var h in procHandles.Values) if (h != IntPtr.Zero) Native.CloseHandle(h);
        }

        var names = ProcessNames();
        foreach (var r in result) r.ProcName = names.TryGetValue(r.Pid, out var n) ? n : "?";
        return result.OrderBy(r => r.Path, StringComparer.OrdinalIgnoreCase).ToList();
    }

    static Dictionary<int, string> ProcessNames()
    {
        var d = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses()) { d[p.Id] = p.ProcessName; p.Dispose(); }
        return d;
    }

    /// <summary>Vilka processer använder en fil (eller mapp)?</summary>
    public static List<UserRow> FindUsers(string target)
    {
        bool isDir = Directory.Exists(target);
        string full = System.IO.Path.GetFullPath(target).TrimEnd('\\');
        Func<string, bool> match = isDir
            ? p => p.Equals(full, StringComparison.OrdinalIgnoreCase) || p.StartsWith(full + "\\", StringComparison.OrdinalIgnoreCase)
            : p => p.Equals(full, StringComparison.OrdinalIgnoreCase);

        var rows = new Dictionary<string, UserRow>();
        void Add(int pid, string name, string how, string detail)
        {
            string key = pid + "|" + how + "|" + detail;
            if (!rows.ContainsKey(key)) rows[key] = new UserRow { Pid = pid, Name = name, How = how, Detail = detail };
        }

        if (!isDir)
            foreach (var (pid, name) in RestartManager.GetUsers(full))
                Add(pid, name, "Låser filen (Restart Manager)", full);

        try
        {
            foreach (var f in Scan(null, match)) Add(f.Pid, f.ProcName, "Öppet filhandtag", f.Path);
        }
        catch (Exception ex) { Add(0, "(fel)", "Handtagsskanning misslyckades", ex.Message); }

        foreach (var pr in Process.GetProcesses())
        {
            try
            {
                if (pr.Id <= 4) continue;
                bool first = true;
                foreach (ProcessModule m in pr.Modules)
                {
                    if (m.FileName != null && match(m.FileName))
                        Add(pr.Id, pr.ProcessName, first ? "Körs som program" : "Laddad som modul (DLL)", m.FileName);
                    first = false;
                    m.Dispose();
                }
            }
            catch { /* skyddad process */ }
            finally { pr.Dispose(); }
        }
        return rows.Values.OrderBy(r => r.Pid).ToList();
    }
}

/// <summary>Windows Restart Manager – frågar vilka processer som låser en fil.</summary>
internal static class RestartManager
{
    [StructLayout(LayoutKind.Sequential)]
    struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    static extern int RmStartSession(out uint handle, int flags, StringBuilder key);

    [DllImport("rstrtmgr.dll")]
    static extern int RmEndSession(uint handle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    static extern int RmRegisterResources(uint handle, uint nFiles, string[] files, uint nApps, IntPtr apps, uint nSvc, string[] svc);

    [DllImport("rstrtmgr.dll")]
    static extern int RmGetList(uint handle, out uint needed, ref uint count, [In, Out] RM_PROCESS_INFO[] info, ref uint reasons);

    public static List<(int Pid, string Name)> GetUsers(string path)
    {
        var res = new List<(int, string)>();
        try
        {
            if (RmStartSession(out uint h, 0, new StringBuilder(64)) != 0) return res;
            try
            {
                if (RmRegisterResources(h, 1, new[] { path }, 0, IntPtr.Zero, 0, null) != 0) return res;
                uint count = 0, reasons = 0;
                int rc = RmGetList(h, out uint needed, ref count, null, ref reasons);
                if (rc == 234 && needed > 0)
                {
                    var arr = new RM_PROCESS_INFO[needed];
                    count = needed;
                    if (RmGetList(h, out needed, ref count, arr, ref reasons) == 0)
                        for (int i = 0; i < count; i++) res.Add((arr[i].Process.dwProcessId, arr[i].strAppName));
                }
            }
            finally { RmEndSession(h); }
        }
        catch { }
        return res;
    }
}
