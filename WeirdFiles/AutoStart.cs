using System.Text;
using Microsoft.Win32;

namespace WeirdFiles;

/// <summary>Samlar platser där program kan starta automatiskt (Run-nycklar, Autostart-mappar, schemalagda uppgifter, tjänster).</summary>
public sealed class AutoStart
{
    readonly List<(string Where, string Text)> _entries = new();

    public int Count => _entries.Count;

    public static AutoStart Load()
    {
        var a = new AutoStart();
        string[] runKeys =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        };

        foreach (var k in runKeys) a.AddValues(Registry.LocalMachine, "HKLM", k);
        try
        {
            foreach (var sid in Registry.Users.GetSubKeyNames().Where(s => !s.EndsWith("_Classes")))
                foreach (var k in runKeys) a.AddValues(Registry.Users, @"HKU\" + sid, sid + "\\" + k);
        }
        catch { }

        a.AddValues(Registry.LocalMachine, "HKLM", @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "Userinit");

        foreach (var folder in StartupFolders())
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(folder))
                {
                    string text = file;
                    try
                    {
                        var bytes = File.ReadAllBytes(file);
                        if (bytes.Length < 1 << 20)
                            text += "\n" + Encoding.Unicode.GetString(bytes) + "\n" + Encoding.Latin1.GetString(bytes);
                    }
                    catch { }
                    a.Add("Autostart-mapp: " + file, text);
                }
            }
            catch { }
        }

        string tasks = Path.Combine(Heuristics.WinDir, @"System32\Tasks");
        try
        {
            foreach (var file in Directory.EnumerateFiles(tasks, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            {
                try { a.Add("Schemalagd uppgift: " + file.Substring(tasks.Length), File.ReadAllText(file)); } catch { }
            }
        }
        catch { }

        try
        {
            using var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (var name in svc?.GetSubKeyNames() ?? Array.Empty<string>())
            {
                try
                {
                    using var k = svc.OpenSubKey(name);
                    var img = k?.GetValue("ImagePath")?.ToString();
                    if (!string.IsNullOrEmpty(img)) a.Add("Tjänst: " + name, img);
                    using var par = k?.OpenSubKey("Parameters");
                    var dll = par?.GetValue("ServiceDll")?.ToString();
                    if (!string.IsNullOrEmpty(dll)) a.Add("Tjänst-DLL: " + name, dll);
                }
                catch { }
            }
        }
        catch { }
        return a;
    }

    static IEnumerable<string> StartupFolders()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        var users = Path.Combine(Path.GetPathRoot(Heuristics.WinDir)!, "Users");
        string[] dirs;
        try { dirs = Directory.GetDirectories(users); } catch { yield break; }
        foreach (var u in dirs)
            yield return Path.Combine(u, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
    }

    void AddValues(RegistryKey hive, string hiveName, string key, params string[] only)
    {
        try
        {
            using var k = hive.OpenSubKey(key);
            if (k == null) return;
            foreach (var n in k.GetValueNames())
            {
                if (only.Length > 0 && !only.Contains(n, StringComparer.OrdinalIgnoreCase)) continue;
                var v = k.GetValue(n)?.ToString();
                if (!string.IsNullOrEmpty(v)) Add($@"{hiveName}\{key.Split('\\', 2).Last()} → {n}", v);
            }
        }
        catch { }
    }

    void Add(string where, string text)
    {
        string t = Environment.ExpandEnvironmentVariables(text ?? "");
        t = t.Replace(@"\SystemRoot\", Heuristics.WinDir + "\\", StringComparison.OrdinalIgnoreCase);
        _entries.Add((where, t.ToLowerInvariant()));
    }

    public List<string> Find(string path)
    {
        var res = new List<string>();
        if (string.IsNullOrEmpty(path)) return res;
        string p = path.ToLowerInvariant();
        foreach (var (where, text) in _entries)
            if (text.Contains(p, StringComparison.Ordinal)) res.Add(where);
        return res;
    }
}
