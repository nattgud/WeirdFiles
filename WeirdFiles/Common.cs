using System.ComponentModel;
using System.Security.Cryptography;
using System.Text.Json;

namespace WeirdFiles;

public enum Risk { Info = 0, Low = 1, Medium = 2, High = 3 }

public sealed class Finding
{
    public Risk Level { get; }
    public string Text { get; }
    public Finding(Risk level, string text) { Level = level; Text = text; }
    public override string ToString() => $"[{LevelName(Level)}] {Text}";
    public static string LevelName(Risk r) => r switch
    {
        Risk.High => "HIGH", Risk.Medium => "MEDIUM", Risk.Low => "LOW", _ => "INFO"
    };
}

public static class Scoring
{
    public static int Score(IEnumerable<Finding> f) => f.Sum(x => x.Level switch
    {
        Risk.High => 40, Risk.Medium => 15, Risk.Low => 5, _ => 0
    });

    public static string Level(int score) => score >= 40 ? "High" : score >= 15 ? "Medium" : score >= 5 ? "Low" : "OK";

    public static string Flags(IEnumerable<Finding> f) => string.Join("; ",
        f.Where(x => x.Level > Risk.Info).OrderByDescending(x => x.Level).Select(x => x.Text));
}

/// <summary>A process in the list.</summary>
public sealed class ProcItem : INotifyPropertyChanged
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string Path { get; set; }
    public string CommandLine { get; set; }
    public string User { get; set; } = "";
    public DateTime? Started { get; set; }
    public string ParentName { get; set; } = "";
    public bool ParentAlive { get; set; }
    public SignatureInfo Sig { get; set; }
    public List<Finding> Findings { get; set; } = new();
    public int Score { get; set; }

    public string SigText => string.IsNullOrEmpty(Path) ? "" : Sig == null ? "…" : Sig.Short;
    public string Signer => Sig?.Signer ?? "";
    /// <summary>Approved by the user: the findings are shown, but not counted as a risk.</summary>
    public bool Approved { get; set; }
    public string RiskText => Approved ? "Approved" : Scoring.Level(Score);
    public string FlagsText => Scoring.Flags(Findings);
    public string StartedText => Started?.ToString("yyyy-MM-dd HH:mm:ss") ?? "";
    public string ParentDisplay => ParentAlive ? $"{ParentName} ({ParentPid})" : $"(exited, {ParentPid})";

    public event PropertyChangedEventHandler PropertyChanged;
    public void Refresh() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
}

/// <summary>A loaded module (DLL) in a process.</summary>
public sealed class ModRow
{
    public string Name { get; set; }
    public string Path { get; set; }
    public SignatureInfo Sig { get; set; }
    public List<Finding> Findings { get; set; } = new();
    public int Score { get; set; }
    public string SigText => Sig?.Short ?? "";
    public string Signer => Sig?.Signer ?? "";
    /// <summary>Approved by the user: the findings are shown, but not counted as a risk.</summary>
    public bool Approved { get; set; }
    public string RiskText => Approved ? "Approved" : Scoring.Level(Score);
    public string FlagsText => Scoring.Flags(Findings);
}

public static class Hashes
{
    public static FileStream OpenShared(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16);

    public static string Sha256(string path)
    {
        using var fs = OpenShared(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }
}

public static class Text
{
    public static int Levenshtein(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
            for (int j = 1; j <= b.Length; j++)
            {
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1); // transposed letters (scvhost)
            }
        return d[a.Length, b.Length];
    }

    /// <summary>Normalizes characters often used to imitate others (0→o, 1→l, rn→m …).</summary>
    public static string Homoglyph(string s) => s.ToLowerInvariant()
        .Replace("rn", "m").Replace("vv", "w").Replace('0', 'o').Replace('1', 'l').Replace('i', 'l')
        .Replace('5', 's').Replace('3', 'e').Replace('@', 'a');

    public static string Size(long b) => b < 1024 ? $"{b} B" : b < 1 << 20 ? $"{b / 1024.0:F1} KB" : b < 1 << 30 ? $"{b / 1048576.0:F1} MB" : $"{b / 1073741824.0:F2} GB";
}

public sealed class Settings
{
    public string VirusTotalApiKey { get; set; } = "";
    public bool GeoLookup { get; set; }
    /// <summary>Watch for new processes in the background and warn about risky ones.</summary>
    public bool Monitor { get; set; }
    /// <summary>Also warn about medium risk (default: only high).</summary>
    public bool AlertMedium { get; set; }
    public int MonitorIntervalSeconds { get; set; } = 15;
    /// <summary>Remember suspicious activity while the program is running.</summary>
    public bool KeepHistory { get; set; } = true;
    public int HistoryDays { get; set; } = 7;

    static Settings _current;
    public static Settings Current => _current ??= Load();

    static string FilePath => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "WeirdFiles", "settings.json");

    public static Settings Load()
    {
        try { if (File.Exists(FilePath)) return JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath)) ?? new(); }
        catch { }
        return new();
    }

    public void Save()
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(FilePath)!);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(this));
    }
}
