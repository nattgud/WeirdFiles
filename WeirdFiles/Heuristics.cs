using System.Diagnostics;
using System.Text.RegularExpressions;

namespace WeirdFiles;

/// <summary>Rules that look for common signs of malware.</summary>
public static class Heuristics
{
    public static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    static readonly string Sys32 = Path.Combine(WinDir, "System32");
    static readonly string SysWow = Path.Combine(WinDir, "SysWOW64");
    static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    const StringComparison OIC = StringComparison.OrdinalIgnoreCase;

    public sealed record SysProc(string[] Dirs, string[] Parents);

    static SysProc S(string dirs, string parents = "") =>
        new(dirs.Split('|'), parents.Length == 0 ? Array.Empty<string>() : parents.Split('|'));

    /// <summary>Windows programs: where they should live and (if known) which parent they should have.</summary>
    public static readonly Dictionary<string, SysProc> KnownSys = new(StringComparer.OrdinalIgnoreCase)
    {
        ["smss.exe"] = S("System32", "System|smss.exe"),
        ["csrss.exe"] = S("System32"),
        ["wininit.exe"] = S("System32"),
        ["winlogon.exe"] = S("System32"),
        ["services.exe"] = S("System32", "wininit.exe"),
        ["lsass.exe"] = S("System32", "wininit.exe"),
        ["lsaiso.exe"] = S("System32", "wininit.exe"),
        ["svchost.exe"] = S("System32|SysWOW64", "services.exe"),
        ["spoolsv.exe"] = S("System32", "services.exe"),
        ["searchindexer.exe"] = S("System32", "services.exe"),
        ["wmiprvse.exe"] = S(@"System32\wbem|SysWOW64\wbem", "svchost.exe"),
        ["runtimebroker.exe"] = S("System32", "svchost.exe"),
        ["taskhostw.exe"] = S("System32"),
        ["sihost.exe"] = S("System32"),
        ["explorer.exe"] = S(".|SysWOW64"),
        ["dwm.exe"] = S("System32"),
        ["conhost.exe"] = S("System32|SysWOW64"),
        ["ctfmon.exe"] = S("System32|SysWOW64"),
        ["fontdrvhost.exe"] = S("System32"),
        ["dllhost.exe"] = S("System32|SysWOW64"),
        ["rundll32.exe"] = S("System32|SysWOW64"),
        ["regsvr32.exe"] = S("System32|SysWOW64"),
        ["audiodg.exe"] = S("System32"),
        ["taskmgr.exe"] = S("System32|SysWOW64"),
        ["cmd.exe"] = S("System32|SysWOW64"),
        ["powershell.exe"] = S(@"System32\WindowsPowerShell\v1.0|SysWOW64\WindowsPowerShell\v1.0"),
        ["userinit.exe"] = S("System32|SysWOW64"),
        ["mshta.exe"] = S("System32|SysWOW64"),
        ["wscript.exe"] = S("System32|SysWOW64"),
        ["cscript.exe"] = S("System32|SysWOW64"),
        ["msiexec.exe"] = S("System32|SysWOW64"),
        ["certutil.exe"] = S("System32|SysWOW64"),
        ["schtasks.exe"] = S("System32|SysWOW64"),
        ["wermgr.exe"] = S("System32|SysWOW64"),
        ["searchprotocolhost.exe"] = S("System32"),
        ["searchfilterhost.exe"] = S("System32"),
        ["smartscreen.exe"] = S("System32"),
        ["consent.exe"] = S("System32"),
        ["logonui.exe"] = S("System32"),
        ["lsm.exe"] = S("System32"),
        ["winver.exe"] = S("System32|SysWOW64"),
        ["regedit.exe"] = S(".|SysWOW64"),
    };

    static readonly string[] ExtraTargets =
    {
        "chrome", "msedge", "firefox", "opera", "brave", "onedrive", "teams", "outlook", "winword", "excel",
        "steam", "discord", "spotify", "msmpeng", "securityhealthservice", "nissrv", "mpcmdrun", "javaw", "java", "python", "pythonw"
    };

    static readonly string[] LookalikeTargets =
        KnownSys.Keys.Select(k => Path.GetFileNameWithoutExtension(k).ToLowerInvariant()).Concat(ExtraTargets).Distinct().ToArray();

    static readonly HashSet<string> Lolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin",
        "msiexec", "wmic", "schtasks", "reg", "installutil", "msbuild", "curl", "bash", "forfiles", "hh", "cmstp", "msxsl"
    };
    static readonly HashSet<string> OfficeApps = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword", "excel", "powerpnt", "outlook", "msaccess", "mspub", "onenote", "visio", "acrord32", "acrobat", "foxitpdfreader", "foxitreader"
    };
    static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase) { "chrome", "msedge", "firefox", "opera", "brave", "iexplore" };
    static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase) { "wscript", "cscript", "mshta" };
    static readonly HashSet<string> Singletons = new(StringComparer.OrdinalIgnoreCase) { "lsass.exe", "services.exe", "wininit.exe", "lsaiso.exe" };
    static readonly HashSet<string> Pathless = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "System Idle Process", "Registry", "Memory Compression", "Secure System", "vmmem", "vmmemWSL", "MemCompression"
    };

    static readonly string[] ExecExt = { ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".lnk", ".cpl", ".msi", ".jar" };
    static readonly string[] DocExt = { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".avi", ".zip", ".rar", ".rtf", ".csv", ".html", ".mov", ".wav" };

    /// <summary>Windows and script tools that malware often uses to do its work.</summary>
    public static bool IsSystemTool(string file) => Lolbins.Contains(Path.GetFileNameWithoutExtension(file));

    public static bool IsExecutableExt(string file) => ExecExt.Contains(Path.GetExtension(file).ToLowerInvariant());

    static bool IsWindowsPath(string path) =>
        path.StartsWith(WinDir + "\\", OIC) && !path.Contains(@"\Temp\", OIC);

    // ------------------------------------------------------------------
    // Text / command line patterns
    // ------------------------------------------------------------------
    static Regex R(string p) => new(p, RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    static readonly (Regex re, Risk lvl, string text)[] Patterns =
    {
        (R(@"\s[-/](e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{16,}"), Risk.High, "Encoded (base64) PowerShell command"),
        (R(@"frombase64string"), Risk.Medium, "Decodes base64 data"),
        (R(@"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\s|start-bitstransfer|invoke-restmethod"), Risk.High, "Downloads data from the internet"),
        (R(@"\biex\b|invoke-expression"), Risk.High, "Runs dynamically generated code (Invoke-Expression)"),
        (R(@"[-/]w(indowstyle)?\s+h(idden)?\b"), Risk.Medium, "Hides the window (-WindowStyle Hidden)"),
        (R(@"[-/](ep|exec|executionpolicy)\s+bypass"), Risk.Medium, "Bypasses the execution policy (ExecutionPolicy Bypass)"),
        (R(@"certutil.*[-/](urlcache|decode)"), Risk.High, "certutil used for download/decoding"),
        (R(@"bitsadmin.*/transfer"), Risk.High, "bitsadmin used for download"),
        (R(@"mshta(\.exe)?""?\s+[""']?(https?|javascript|vbscript):"), Risk.High, "mshta runs a script from the internet"),
        (R(@"regsvr32.*/i:\s*https?|scrobj\.dll"), Risk.High, "regsvr32 trick (Squiblydoo)"),
        (R(@"rundll32.*(javascript:|https?://)"), Risk.High, "rundll32 runs a script/URL"),
        (R(@"vssadmin.*delete\s+shadows|shadowcopy.*delete|wbadmin.*delete|recoveryenabled\s+no"), Risk.High, "Deletes backups/recovery (typical of ransomware)"),
        (R(@"add-mppreference.*-exclusion|set-mppreference.*-disable|disableantispyware|disablerealtimemonitoring"), Risk.High, "Modifies or disables Windows Defender"),
        (R(@"schtasks.*/create"), Risk.Medium, "Creates a scheduled task"),
        (R(@"reg(\.exe)?\s+add.*\\currentversion\\run"), Risk.Medium, "Adds autostart entry in the registry"),
        (R(@"net1?(\.exe)?\s+(user\s+\S+\s+\S+\s+/add|localgroup\s+administrat)"), Risk.Medium, "Creates users / changes administrators"),
        (R(@"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"), Risk.Medium, "Contacts a raw IP address via URL"),
        (R(@"[A-Za-z0-9+/]{200,}={0,2}"), Risk.Low, "Long base64-like string"),
        (R(@"\bnc(at)?(\.exe)?\s+.*-e\s|reverse.?shell|mimikatz|sekurlsa|lazagne"), Risk.High, "Known hacking tool / reverse shell"),
    };

    public static void ScanText(string text, string prefix, List<Finding> f)
    {
        if (string.IsNullOrEmpty(text)) return;
        foreach (var (re, lvl, msg) in Patterns)
        {
            try
            {
                if (re.IsMatch(text)) f.Add(new Finding(lvl, prefix + msg));
            }
            catch (RegexMatchTimeoutException) { }
        }
    }

    // ------------------------------------------------------------------
    // Name and location
    // ------------------------------------------------------------------
    public static void NameChecks(string file, List<Finding> f)
    {
        if (string.IsNullOrEmpty(file)) return;
        if (file.Any(c => c is '\u202E' or '\u202D' or '\u202A' or '\u202B' or '\u200B' or '\u200E' or '\u200F' or '\u2066' or '\u2067' or '\u2068'))
            f.Add(new Finding(Risk.High, "File name contains hidden/reversed Unicode characters (RLO trick to hide the extension)"));
        else if (file.Any(c => c >= 0x0370 && c <= 0x04FF))
            f.Add(new Finding(Risk.High, "File name contains Greek/Cyrillic letters that look like Latin ones"));

        string ext = Path.GetExtension(file).ToLowerInvariant();
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(file)).ToLowerInvariant();
        if (ExecExt.Contains(ext) && DocExt.Contains(inner))
            f.Add(new Finding(Risk.High, $"Double extension ({inner}{ext}) – classic trick to make a program look like a document"));
        if (Regex.IsMatch(file, @"\s{4,}\.\w+$"))
            f.Add(new Finding(Risk.High, "Many spaces before the extension (hides the real extension)"));

        if (ext is not (".exe" or ".scr" or ".com" or ".pif")) return;
        if (KnownSys.ContainsKey(file)) return;
        string bn = Path.GetFileNameWithoutExtension(file).ToLowerInvariant();
        if (ExtraTargets.Contains(bn)) return;
        if (File.Exists(Path.Combine(Sys32, file))) return; // real Windows file name
        foreach (var t in LookalikeTargets)
        {
            if (bn == t) continue;
            bool near = bn.Length >= 5 && t.Length >= 5 && Text.Levenshtein(bn, t) == 1;
            if (near || Text.Homoglyph(bn) == Text.Homoglyph(t))
            {
                f.Add(new Finding(Risk.High, $"The name '{file}' resembles '{t}.exe' – a common way to hide malware"));
                break;
            }
        }
    }

    public static (Risk lvl, string desc)? Location(string path)
    {
        string l = path.ToLowerInvariant();
        string w = WinDir.ToLowerInvariant();
        if (l.Contains(@"\$recycle.bin\")) return (Risk.Medium, "in the Recycle Bin");
        if (l.Contains(@"\temp\") || l.Contains(@"\tmp\")) return (Risk.Medium, "in a Temp folder");
        if (l.Contains(@"\users\public\")) return (Risk.Medium, @"in C:\Users\Public");
        if (l.StartsWith(@"c:\perflogs\") || new[] { @"\tasks\", @"\debug\", @"\fonts\", @"\help\", @"\tracing\", @"\addins\", @"\media\" }.Any(d => l.StartsWith(w + d)))
            return (Risk.Medium, "in an unusual Windows folder");
        if (l.Contains(@"\downloads\")) return (Risk.Low, "in Downloads");
        if (l.Contains(@"\appdata\roaming\")) return (Risk.Low, @"in AppData\Roaming");
        string pd = ProgramData.ToLowerInvariant() + "\\";
        if (l.StartsWith(pd) && l.Substring(pd.Length).Count(c => c == '\\') <= 1) return (Risk.Low, "directly in ProgramData");
        if (l.Contains(@"\appdata\local\")) return (Risk.Info, @"in AppData\Local");
        return null;
    }

    static Risk Bump(Risk r) => r == Risk.High ? Risk.High : r + 1;

    // ------------------------------------------------------------------
    // Common checks for a file on disk
    // ------------------------------------------------------------------
    public static void PathChecks(string path, SignatureInfo sig, List<Finding> f, AutoStart auto, bool isProcess)
    {
        string file = Path.GetFileName(path);
        string dir = Path.GetDirectoryName(path) ?? "";
        NameChecks(file, f);

        if (KnownSys.TryGetValue(file, out var sp))
        {
            bool ok = sp.Dirs.Any(d => dir.Equals(d == "." ? WinDir : Path.Combine(WinDir, d), OIC));
            if (!ok) f.Add(new Finding(Risk.High, $"Has the name of the Windows file {file} but is in the wrong folder ({dir})"));
        }

        bool unsigned = sig != null && sig.State != SigState.Valid && sig.State != SigState.NotApplicable;
        if (Location(path) is { } loc)
        {
            var lvl = unsigned ? Bump(loc.lvl) : loc.lvl;
            if (lvl > Risk.Info || !unsigned)
                f.Add(new Finding(lvl, $"Located {loc.desc}" + (unsigned ? " and not validly signed" : "")));
        }

        if (sig != null)
        {
            switch (sig.State)
            {
                case SigState.Valid:
                    f.Add(new Finding(Risk.Info, $"Valid signature: {sig.Signer}" + (sig.Catalog ? " (via Windows catalog)" : "")));
                    break;
                case SigState.Unsigned:
                    f.Add(IsWindowsPath(path)
                        ? new Finding(Risk.Medium, "Unsigned file in the Windows folder (system files are normally signed)")
                        : new Finding(Risk.Low, "No digital signature"));
                    break;
                case SigState.Invalid:
                    f.Add(new Finding(Risk.High, $"The signature is INVALID: {sig.Message}"));
                    break;
                case SigState.Untrusted:
                    f.Add(new Finding(Risk.High, $"The signature is not trusted: {sig.Message}"));
                    break;
                case SigState.Expired:
                    f.Add(new Finding(Risk.Medium, $"The signature has expired: {sig.Message}"));
                    break;
                case SigState.Error:
                    f.Add(new Finding(Risk.Info, $"The signature could not be checked: {sig.Message}"));
                    break;
            }
        }

        bool exists = File.Exists(path);
        if (isProcess && !exists)
            f.Add(new Finding(Risk.High, "The program file no longer exists on disk (deleted after start)"));

        if (exists)
        {
            try
            {
                var a = File.GetAttributes(path);
                if ((a & FileAttributes.Hidden) != 0 && !IsWindowsPath(path))
                    f.Add(new Finding(Risk.Medium, "The file is hidden (Hidden attribute)"));
            }
            catch { }

            if (ExecExt.Contains(Path.GetExtension(file).ToLowerInvariant()) || file.EndsWith(".dll", OIC))
                VersionChecks(path, file, sig, f);

            if (file.EndsWith(".scr", OIC) && !IsWindowsPath(path))
                f.Add(new Finding(Risk.Medium, "Screensavers (.scr) are programs – often used to spread malware"));
        }

        if (auto != null)
        {
            var where = auto.Find(path);
            foreach (var w in where.Take(5)) f.Add(new Finding(Risk.Info, "Autostart: " + w));
            if (where.Count > 0 && unsigned && !IsWindowsPath(path))
                f.Add(new Finding(Risk.Medium, "Starts automatically (persistence) and has no valid signature"));
        }
    }

    static void VersionChecks(string path, string file, SignatureInfo sig, List<Finding> f)
    {
        FileVersionInfo vi;
        try { vi = FileVersionInfo.GetVersionInfo(path); } catch { return; }

        if ((vi.CompanyName ?? "").Contains("Microsoft", OIC) && sig != null)
        {
            if (sig.State == SigState.Valid && !sig.MicrosoftRoot && !sig.Signer.Contains("Microsoft", OIC))
                f.Add(new Finding(Risk.High, $"Claims to be from Microsoft but is signed by '{sig.Signer}'"));
            else if (sig.State == SigState.Unsigned)
                f.Add(new Finding(Risk.High, "Claims to be from Microsoft but is unsigned"));
        }

        string orig = vi.OriginalFilename?.Trim();
        if (!string.IsNullOrEmpty(orig) && file.EndsWith(".exe", OIC))
        {
            if (orig.EndsWith(".mui", OIC)) orig = orig[..^4];
            string ob = Path.GetFileNameWithoutExtension(orig);
            string ab = Path.GetFileNameWithoutExtension(file);
            if (!ob.Equals(ab, OIC))
            {
                if (KnownSys.ContainsKey(orig) || Lolbins.Contains(ob))
                    f.Add(new Finding(Risk.High, $"Renamed system tool – the file is actually {orig}"));
                else
                    f.Add(new Finding(sig?.State == SigState.Valid ? Risk.Info : Risk.Low, $"The file has been renamed (original name: {orig})"));
            }
        }
    }

    // ------------------------------------------------------------------
    // Processes
    // ------------------------------------------------------------------
    public static List<Finding> EvaluateProcess(ProcItem p, Dictionary<int, ProcItem> map, AutoStart auto, Dictionary<string, int> nameCounts)
    {
        var f = new List<Finding>();
        string lname = (p.Name ?? "").ToLowerInvariant();
        string bn = Path.GetFileNameWithoutExtension(lname);

        if (!string.IsNullOrEmpty(p.Path))
            PathChecks(p.Path, p.Sig, f, auto, isProcess: true);
        else if (p.Pid > 4 && !Pathless.Contains(p.Name))
        {
            NameChecks(p.Name, f);
            f.Add(new Finding(Risk.Info, "Path could not be read (protected process)"));
        }

        ProcItem parent = p.ParentAlive && map.TryGetValue(p.ParentPid, out var pp) ? pp : null;

        if (KnownSys.TryGetValue(lname, out var sp) && sp.Parents.Length > 0)
        {
            if (parent == null)
            {
                if (lname is "services.exe" or "lsass.exe" or "svchost.exe" or "spoolsv.exe")
                    f.Add(new Finding(Risk.Medium, $"Parent process missing (expected: {string.Join(" / ", sp.Parents)})"));
            }
            else if (!sp.Parents.Any(x => x.Equals(parent.Name, OIC)))
                f.Add(new Finding(Risk.High, $"Unusual parent process {parent.Name} (expected: {string.Join(" / ", sp.Parents)})"));
        }

        if (parent != null)
        {
            string pbn = Path.GetFileNameWithoutExtension(parent.Name ?? "");
            if (OfficeApps.Contains(pbn) && Lolbins.Contains(bn))
                f.Add(new Finding(Risk.High, $"{parent.Name} (Office/PDF) started {p.Name} – typical of malicious documents"));
            else if (Browsers.Contains(pbn) && Lolbins.Contains(bn))
                f.Add(new Finding(Risk.Medium, $"The browser {parent.Name} started {p.Name}"));

            if (Lolbins.Contains(bn) && !string.IsNullOrEmpty(parent.Path) && Location(parent.Path) is { } ploc && ploc.lvl >= Risk.Low)
                f.Add(new Finding(Risk.Medium, $"Started by {parent.Name} which is located {ploc.desc}"));
        }

        if (ScriptHosts.Contains(bn))
            f.Add(new Finding(Risk.Medium, $"Script host {p.Name} is running – often used by malware"));

        if (Singletons.Contains(lname) && nameCounts.TryGetValue(p.Name, out int c) && c > 1)
            f.Add(new Finding(Risk.High, $"There are {c} processes named {p.Name} – there should only be one"));

        if (lname == "svchost.exe" && !string.IsNullOrEmpty(p.CommandLine) && !p.CommandLine.Contains(" -k ", OIC))
            f.Add(new Finding(Risk.High, "svchost.exe running without '-k' parameter (genuine svchost always has a service group)"));

        ScanText(p.CommandLine, "Command line: ", f);
        return f;
    }

    // ------------------------------------------------------------------
    // DLLs
    // ------------------------------------------------------------------
    public static List<Finding> EvaluateModule(string path, SignatureInfo sig)
    {
        var f = new List<Finding>();
        string file = Path.GetFileName(path);
        string dir = Path.GetDirectoryName(path) ?? "";
        bool unsigned = sig == null || (sig.State != SigState.Valid);
        bool inSys = dir.Equals(Sys32, OIC) || dir.Equals(SysWow, OIC) || dir.StartsWith(Path.Combine(WinDir, "WinSxS"), OIC);

        if (!inSys && unsigned && File.Exists(Path.Combine(Sys32, file)))
            f.Add(new Finding(Risk.High, $"Unsigned DLL with the same name as the system file {file} – possible DLL hijacking"));

        if (Location(path) is { } loc)
        {
            var lvl = unsigned ? Bump(loc.lvl) : loc.lvl;
            if (lvl > Risk.Info) f.Add(new Finding(lvl, $"Located {loc.desc}" + (unsigned ? " and unsigned" : "")));
        }

        if (sig != null)
        {
            if (sig.State is SigState.Invalid or SigState.Untrusted)
                f.Add(new Finding(Risk.High, $"Invalid/untrusted signature: {sig.Message}"));
            else if (sig.State == SigState.Unsigned)
                // .NET compiles native images on this computer, so they are never signed (the folder is write-protected).
                f.Add(new Finding(path.StartsWith(Path.Combine(WinDir, @"assembly\NativeImages_"), OIC) ? Risk.Info
                    : IsWindowsPath(path) ? Risk.Medium : Risk.Low, "Unsigned"));
        }

        string ext = Path.GetExtension(file).ToLowerInvariant();
        if (ext is not (".dll" or ".exe" or ".drv" or ".ocx" or ".cpl" or ".mui" or ".ax" or ".acm" or ".node" or ".pyd" or ".tsp" or ".ime" or ".winmd" or ".sys"))
            f.Add(new Finding(Risk.Medium, $"Module with unusual extension ({ext})"));
        if (!File.Exists(path))
            f.Add(new Finding(Risk.High, "Module file does not exist on disk"));
        return f;
    }

    /// <summary>Evaluates all processes, including a second pass for children of high-risk processes.</summary>
    public static void EvaluateAll(List<ProcItem> list, AutoStart auto)
    {
        var map = list.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var counts = list.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        foreach (var p in list)
        {
            List<Finding> f;
            try { f = EvaluateProcess(p, map, auto, counts); }
            catch (Exception ex) { f = new List<Finding> { new(Risk.Info, "Analysis error: " + ex.Message) }; }
            p.Findings = f;
            p.Score = Scoring.Score(f);
        }
        // Second pass: children of high-risk processes
        foreach (var p in list)
        {
            if (p.ParentAlive && map.TryGetValue(p.ParentPid, out var parent) && parent.Score >= 40 && parent.Pid > 4)
            {
                var f = new List<Finding>(p.Findings) { new(Risk.Medium, $"Started by the high-risk process {parent.Name} ({parent.Pid})") };
                p.Findings = f;
                p.Score = Scoring.Score(f);
            }
        }
    }
}
