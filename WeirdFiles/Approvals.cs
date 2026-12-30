using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace WeirdFiles;

/// <summary>A file the user has approved. It only applies as long as the file is unchanged.</summary>
public sealed class Approval
{
    public string Path { get; set; }
    public string Sha256 { get; set; }
    /// <summary>Set for programs that run other people's code: only this exact command line is approved.</summary>
    public string CommandLine { get; set; }
    public DateTime Time { get; set; }

    public string Name => System.IO.Path.GetFileName(Path);
    public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
    public string Scope => CommandLine == null ? "The file" : "Only: " + CommandLine;
    public string Status => !File.Exists(Path) ? "File missing"
        : Approvals.CurrentHash(Path) == Sha256 ? "Approved" : "File changed – no longer approved";
}

/// <summary>
/// The user's approved files. Stored in HKEY_LOCAL_MACHINE, which only administrators can change, so
/// that ordinary malware cannot approve itself.
/// </summary>
public static class Approvals
{
    /// <summary>Can be replaced by tests.</summary>
    public static RegistryKey Root = Registry.LocalMachine;
    const string KeyPath = @"SOFTWARE\WeirdFiles\Approved";

    static readonly HashSet<string> Interpreters = new(StringComparer.OrdinalIgnoreCase)
    { "python", "pythonw", "py", "java", "javaw", "node", "perl", "ruby", "php", "dotnet", "bash", "sh", "autohotkey", "autohotkey64" };

    static readonly object Lock = new();
    static readonly ConcurrentDictionary<string, (string Hash, DateTime Read)> HashCache = new(StringComparer.OrdinalIgnoreCase);
    static volatile Dictionary<string, List<Approval>> _byPath;
    static volatile int _version;

    /// <summary>Increases every time the list changes.</summary>
    public static int Version => _version;

    /// <summary>Approving e.g. PowerShell or Python as such would approve every script, so they need a command line.</summary>
    public static bool NeedsCommandLine(string path) =>
        System.IO.Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase) &&
        (Heuristics.IsSystemTool(path) || Interpreters.Contains(System.IO.Path.GetFileNameWithoutExtension(path)));

    static Dictionary<string, List<Approval>> Load()
    {
        if (_byPath is { } m) return m;
        lock (Lock)
        {
            if (_byPath != null) return _byPath;
            var list = new List<Approval>();
            try
            {
                using var k = Root.OpenSubKey(KeyPath);
                foreach (var n in k?.GetValueNames() ?? Array.Empty<string>())
                    try
                    {
                        if (JsonSerializer.Deserialize<Approval>(k.GetValue(n) as string ?? "") is { Path: not null, Sha256: not null } a) list.Add(a);
                    }
                    catch { }
            }
            catch { }
            return _byPath = list.GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        }
    }

    public static List<Approval> All() => Load().Values.SelectMany(a => a).OrderByDescending(a => a.Time).ToList();

    static string ValueName(string path, string cmd) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToLowerInvariant() + "|" + cmd)));

    static void Changed()
    {
        lock (Lock) { _byPath = null; _version++; }
        HashCache.Clear();
        ProcessSnapshot.Invalidate();
    }

    /// <summary>Throws if the file cannot be read or the program is not running as administrator.</summary>
    public static void Add(string path, string commandLine)
    {
        if (NeedsCommandLine(path))
        {
            if (string.IsNullOrWhiteSpace(commandLine)) throw new InvalidOperationException("This program can run any script, so it can only be approved together with its command line.");
        }
        else commandLine = null;
        var a = new Approval { Path = path, Sha256 = Hashes.Sha256(path), CommandLine = commandLine, Time = DateTime.Now };
        using (var k = Root.CreateSubKey(KeyPath))
            k.SetValue(ValueName(path, commandLine), JsonSerializer.Serialize(a));
        Changed();
    }

    /// <summary>
    /// The flagged modules a program uses, from its running processes and the history. High-risk ones
    /// are returned separately, since they should be judged one by one.
    /// </summary>
    public static (List<string> Medium, List<string> High) FlaggedModules(string program, HistoryStore store)
    {
        var found = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in store.OfCategory(HistoryEntry.Dll))
            if (h.ProgramPath.Equals(program, StringComparison.OrdinalIgnoreCase)) found[h.FilePath] = h.Score;
        foreach (var p in ProcessSnapshot.WithPath(program))
            try { foreach (var m in ModuleScanner.Scan(p.Pid)) if (m.Score >= 15) found[m.Path] = m.Score; }
            catch { } // protected or exited
        found.Remove(program);
        var files = found.Where(f => File.Exists(f.Key) && !IsApproved(f.Key)).OrderBy(f => f.Key).ToList();
        return (files.Where(f => f.Value < 40).Select(f => f.Key).ToList(), files.Where(f => f.Value >= 40).Select(f => f.Key).ToList());
    }

    public static void AddModules(IEnumerable<string> paths)
    {
        using (var k = Root.CreateSubKey(KeyPath))
            foreach (var path in paths)
                k.SetValue(ValueName(path, null), JsonSerializer.Serialize(new Approval { Path = path, Sha256 = Hashes.Sha256(path), Time = DateTime.Now }));
        Changed();
    }

    public static void Remove(Approval a)
    {
        using (var k = Root.OpenSubKey(KeyPath, true))
            k?.DeleteValue(ValueName(a.Path, a.CommandLine), false);
        Changed();
    }

    /// <summary>Null if the file cannot be read.</summary>
    public static string CurrentHash(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            string key = $"{path}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}";
            // File times can be forged, so the content is read again now and then.
            if (HashCache.TryGetValue(key, out var c) && DateTime.UtcNow - c.Read < TimeSpan.FromMinutes(5)) return c.Hash;
            string h = Hashes.Sha256(path);
            HashCache[key] = (h, DateTime.UtcNow);
            return h;
        }
        catch { return null; }
    }

    public static Approval Find(string path, string commandLine = null)
    {
        if (string.IsNullOrEmpty(path) || !Load().TryGetValue(path, out var list)) return null;
        var a = list.Find(a => a.CommandLine == null || a.CommandLine == commandLine);
        return a != null && CurrentHash(path) == a.Sha256 ? a : null;
    }

    public static bool IsApproved(string path, string commandLine = null) => Find(path, commandLine) != null;

    /// <summary>Sets the score from the findings. The findings stay visible for approved files.</summary>
    public static void Update(ProcItem p)
    {
        p.Approved = IsApproved(p.Path, p.CommandLine);
        p.Score = p.Approved ? 0 : Scoring.Score(p.Findings);
    }

    public static void Update(ModRow m)
    {
        m.Approved = IsApproved(m.Path);
        m.Score = m.Approved ? 0 : Scoring.Score(m.Findings);
    }
}
