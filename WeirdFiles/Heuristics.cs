using System.Diagnostics;
using System.Text.RegularExpressions;

namespace WeirdFiles;

/// <summary>Regler som letar efter vanliga tecken på skadlig kod.</summary>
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

    /// <summary>Windows-program: var de ska ligga och (om känt) vilken förälder de ska ha.</summary>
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
        "steam", "discord", "spotify", "msmpeng", "securityhealthservice", "nissrv", "mpcmdrun", "javaw", "python"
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

    public static bool IsExecutableExt(string file) => ExecExt.Contains(Path.GetExtension(file).ToLowerInvariant());

    static bool IsWindowsPath(string path) =>
        path.StartsWith(WinDir + "\\", OIC) && !path.Contains(@"\Temp\", OIC);

    // ------------------------------------------------------------------
    // Text-/kommandoradsmönster
    // ------------------------------------------------------------------
    static Regex R(string p) => new(p, RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    static readonly (Regex re, Risk lvl, string text)[] Patterns =
    {
        (R(@"\s[-/](e|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+[A-Za-z0-9+/=]{16,}"), Risk.High, "Kodat (base64) PowerShell-kommando"),
        (R(@"frombase64string"), Risk.Medium, "Avkodar base64-data"),
        (R(@"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\s|start-bitstransfer|invoke-restmethod"), Risk.High, "Laddar ner data från internet"),
        (R(@"\biex\b|invoke-expression"), Risk.High, "Kör dynamiskt skapad kod (Invoke-Expression)"),
        (R(@"[-/]w(indowstyle)?\s+h(idden)?\b"), Risk.Medium, "Döljer fönstret (-WindowStyle Hidden)"),
        (R(@"[-/](ep|exec|executionpolicy)\s+bypass"), Risk.Medium, "Kringgår körningspolicyn (ExecutionPolicy Bypass)"),
        (R(@"certutil.*[-/](urlcache|decode)"), Risk.High, "certutil används för nedladdning/avkodning"),
        (R(@"bitsadmin.*/transfer"), Risk.High, "bitsadmin används för nedladdning"),
        (R(@"mshta(\.exe)?""?\s+[""']?(https?|javascript|vbscript):"), Risk.High, "mshta kör skript från internet"),
        (R(@"regsvr32.*/i:\s*https?|scrobj\.dll"), Risk.High, "regsvr32-trick (Squiblydoo)"),
        (R(@"rundll32.*(javascript:|https?://)"), Risk.High, "rundll32 kör skript/URL"),
        (R(@"vssadmin.*delete\s+shadows|shadowcopy.*delete|wbadmin.*delete|recoveryenabled\s+no"), Risk.High, "Raderar säkerhetskopior/återställning (typiskt för ransomware)"),
        (R(@"add-mppreference.*-exclusion|set-mppreference.*-disable|disableantispyware|disablerealtimemonitoring"), Risk.High, "Ändrar eller stänger av Windows Defender"),
        (R(@"schtasks.*/create"), Risk.Medium, "Skapar schemalagd uppgift"),
        (R(@"reg(\.exe)?\s+add.*\\currentversion\\run"), Risk.Medium, "Lägger till autostart i registret"),
        (R(@"net1?(\.exe)?\s+(user\s+\S+\s+\S+\s+/add|localgroup\s+administrat)"), Risk.Medium, "Skapar användare / ändrar administratörer"),
        (R(@"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"), Risk.Medium, "Kontaktar en rå IP-adress via URL"),
        (R(@"[A-Za-z0-9+/]{200,}={0,2}"), Risk.Low, "Lång base64-liknande sträng"),
        (R(@"\bnc(at)?(\.exe)?\s+.*-e\s|reverse.?shell|mimikatz|sekurlsa|lazagne"), Risk.High, "Känt hackverktyg / reverse shell"),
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
    // Namn och plats
    // ------------------------------------------------------------------
    public static void NameChecks(string file, List<Finding> f)
    {
        if (string.IsNullOrEmpty(file)) return;
        if (file.Any(c => c is '\u202E' or '\u202D' or '\u202A' or '\u202B' or '\u200B' or '\u200E' or '\u200F' or '\u2066' or '\u2067' or '\u2068'))
            f.Add(new Finding(Risk.High, "Filnamnet innehåller dolda/omvända Unicode-tecken (RLO-trick för att dölja filändelsen)"));
        else if (file.Any(c => c >= 0x0370 && c <= 0x04FF))
            f.Add(new Finding(Risk.High, "Filnamnet innehåller grekiska/kyrilliska bokstäver som ser ut som latinska"));

        string ext = Path.GetExtension(file).ToLowerInvariant();
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(file)).ToLowerInvariant();
        if (ExecExt.Contains(ext) && DocExt.Contains(inner))
            f.Add(new Finding(Risk.High, $"Dubbel filändelse ({inner}{ext}) – klassiskt trick för att få ett program att se ut som ett dokument"));
        if (Regex.IsMatch(file, @"\s{4,}\.\w+$"))
            f.Add(new Finding(Risk.High, "Många mellanslag före filändelsen (döljer den riktiga ändelsen)"));

        if (ext is not (".exe" or ".scr" or ".com" or ".pif")) return;
        if (KnownSys.ContainsKey(file)) return;
        string bn = Path.GetFileNameWithoutExtension(file).ToLowerInvariant();
        if (ExtraTargets.Contains(bn)) return;
        if (File.Exists(Path.Combine(Sys32, file))) return; // riktigt Windows-namn
        foreach (var t in LookalikeTargets)
        {
            if (bn == t) continue;
            bool near = bn.Length >= 5 && t.Length >= 5 && Text.Levenshtein(bn, t) == 1;
            if (near || Text.Homoglyph(bn) == Text.Homoglyph(t))
            {
                f.Add(new Finding(Risk.High, $"Namnet '{file}' liknar '{t}.exe' – vanligt sätt att gömma skadlig kod"));
                break;
            }
        }
    }

    public static (Risk lvl, string desc)? Location(string path)
    {
        string l = path.ToLowerInvariant();
        string w = WinDir.ToLowerInvariant();
        if (l.Contains(@"\$recycle.bin\")) return (Risk.Medium, "i papperskorgen");
        if (l.Contains(@"\temp\") || l.Contains(@"\tmp\")) return (Risk.Medium, "i en Temp-mapp");
        if (l.Contains(@"\users\public\")) return (Risk.Medium, @"i C:\Users\Public");
        if (l.StartsWith(@"c:\perflogs\") || new[] { @"\tasks\", @"\debug\", @"\fonts\", @"\help\", @"\tracing\", @"\addins\", @"\media\" }.Any(d => l.StartsWith(w + d)))
            return (Risk.Medium, "i en ovanlig Windows-mapp");
        if (l.Contains(@"\downloads\")) return (Risk.Low, "i Hämtade filer");
        if (l.Contains(@"\appdata\roaming\")) return (Risk.Low, @"i AppData\Roaming");
        string pd = ProgramData.ToLowerInvariant() + "\\";
        if (l.StartsWith(pd) && l.Substring(pd.Length).Count(c => c == '\\') <= 1) return (Risk.Low, "direkt i ProgramData");
        if (l.Contains(@"\appdata\local\")) return (Risk.Info, @"i AppData\Local");
        return null;
    }

    static Risk Bump(Risk r) => r == Risk.High ? Risk.High : r + 1;

    // ------------------------------------------------------------------
    // Gemensamma kontroller för en fil på disk
    // ------------------------------------------------------------------
    public static void PathChecks(string path, SignatureInfo sig, List<Finding> f, AutoStart auto, bool isProcess)
    {
        string file = Path.GetFileName(path);
        string dir = Path.GetDirectoryName(path) ?? "";
        NameChecks(file, f);

        if (KnownSys.TryGetValue(file, out var sp))
        {
            bool ok = sp.Dirs.Any(d => dir.Equals(d == "." ? WinDir : Path.Combine(WinDir, d), OIC));
            if (!ok) f.Add(new Finding(Risk.High, $"Heter som Windows-filen {file} men ligger i fel mapp ({dir})"));
        }

        bool unsigned = sig != null && sig.State != SigState.Valid && sig.State != SigState.NotApplicable;
        if (Location(path) is { } loc)
        {
            var lvl = unsigned ? Bump(loc.lvl) : loc.lvl;
            if (lvl > Risk.Info || !unsigned)
                f.Add(new Finding(lvl, $"Ligger {loc.desc}" + (unsigned ? " och är inte giltigt signerad" : "")));
        }

        if (sig != null)
        {
            switch (sig.State)
            {
                case SigState.Valid:
                    f.Add(new Finding(Risk.Info, $"Giltig signatur: {sig.Signer}" + (sig.Catalog ? " (via Windows-katalog)" : "")));
                    break;
                case SigState.Unsigned:
                    f.Add(IsWindowsPath(path)
                        ? new Finding(Risk.Medium, "Osignerad fil i Windows-mappen (systemfiler är normalt signerade)")
                        : new Finding(Risk.Low, "Saknar digital signatur"));
                    break;
                case SigState.Invalid:
                    f.Add(new Finding(Risk.High, $"Signaturen är OGILTIG: {sig.Message}"));
                    break;
                case SigState.Untrusted:
                    f.Add(new Finding(Risk.High, $"Signaturen är inte betrodd: {sig.Message}"));
                    break;
                case SigState.Expired:
                    f.Add(new Finding(Risk.Medium, $"Signaturen har gått ut: {sig.Message}"));
                    break;
                case SigState.Error:
                    f.Add(new Finding(Risk.Info, $"Signaturen kunde inte kontrolleras: {sig.Message}"));
                    break;
            }
        }

        bool exists = File.Exists(path);
        if (isProcess && !exists)
            f.Add(new Finding(Risk.High, "Programfilen finns inte längre på disken (raderad efter start)"));

        if (exists)
        {
            try
            {
                var a = File.GetAttributes(path);
                if ((a & FileAttributes.Hidden) != 0 && !IsWindowsPath(path))
                    f.Add(new Finding(Risk.Medium, "Filen är dold (Hidden-attribut)"));
            }
            catch { }

            if (ExecExt.Contains(Path.GetExtension(file).ToLowerInvariant()) || file.EndsWith(".dll", OIC))
                VersionChecks(path, file, sig, f);

            if (file.EndsWith(".scr", OIC) && !IsWindowsPath(path))
                f.Add(new Finding(Risk.Medium, "Skärmsläckare (.scr) är program – används ofta för att sprida skadlig kod"));
        }

        if (auto != null)
        {
            var where = auto.Find(path);
            foreach (var w in where.Take(5)) f.Add(new Finding(Risk.Info, "Autostart: " + w));
            if (where.Count > 0 && unsigned && !IsWindowsPath(path))
                f.Add(new Finding(Risk.Medium, "Startar automatiskt (persistens) och saknar giltig signatur"));
        }
    }

    static void VersionChecks(string path, string file, SignatureInfo sig, List<Finding> f)
    {
        FileVersionInfo vi;
        try { vi = FileVersionInfo.GetVersionInfo(path); } catch { return; }

        if ((vi.CompanyName ?? "").Contains("Microsoft", OIC) && sig != null)
        {
            if (sig.State == SigState.Valid && !sig.MicrosoftRoot && !sig.Signer.Contains("Microsoft", OIC))
                f.Add(new Finding(Risk.High, $"Påstår sig vara från Microsoft men är signerad av '{sig.Signer}'"));
            else if (sig.State == SigState.Unsigned)
                f.Add(new Finding(Risk.High, "Påstår sig vara från Microsoft men saknar signatur"));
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
                    f.Add(new Finding(Risk.High, $"Omdöpt systemverktyg – filen heter egentligen {orig}"));
                else
                    f.Add(new Finding(sig?.State == SigState.Valid ? Risk.Info : Risk.Low, $"Filen har bytt namn (ursprungligt namn: {orig})"));
            }
        }
    }

    // ------------------------------------------------------------------
    // Processer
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
            f.Add(new Finding(Risk.Info, "Sökvägen kunde inte läsas (skyddad process)"));
        }

        ProcItem parent = p.ParentAlive && map.TryGetValue(p.ParentPid, out var pp) ? pp : null;

        if (KnownSys.TryGetValue(lname, out var sp) && sp.Parents.Length > 0)
        {
            if (parent == null)
            {
                if (lname is "services.exe" or "lsass.exe" or "svchost.exe" or "spoolsv.exe")
                    f.Add(new Finding(Risk.Medium, $"Föräldraprocessen saknas (väntat: {string.Join(" / ", sp.Parents)})"));
            }
            else if (!sp.Parents.Any(x => x.Equals(parent.Name, OIC)))
                f.Add(new Finding(Risk.High, $"Ovanlig föräldraprocess {parent.Name} (väntat: {string.Join(" / ", sp.Parents)})"));
        }

        if (parent != null)
        {
            string pbn = Path.GetFileNameWithoutExtension(parent.Name ?? "");
            if (OfficeApps.Contains(pbn) && Lolbins.Contains(bn))
                f.Add(new Finding(Risk.High, $"{parent.Name} (Office/PDF) startade {p.Name} – typiskt för skadliga dokument"));
            else if (Browsers.Contains(pbn) && Lolbins.Contains(bn))
                f.Add(new Finding(Risk.Medium, $"Webbläsaren {parent.Name} startade {p.Name}"));

            if (Lolbins.Contains(bn) && !string.IsNullOrEmpty(parent.Path) && Location(parent.Path) is { } ploc && ploc.lvl >= Risk.Low)
                f.Add(new Finding(Risk.Medium, $"Startad av {parent.Name} som ligger {ploc.desc}"));
        }

        if (ScriptHosts.Contains(bn))
            f.Add(new Finding(Risk.Medium, $"Skriptmotorn {p.Name} körs – används ofta av skadlig kod"));

        if (Singletons.Contains(lname) && nameCounts.TryGetValue(p.Name, out int c) && c > 1)
            f.Add(new Finding(Risk.High, $"Det finns {c} processer som heter {p.Name} – det ska bara finnas en"));

        if (lname == "svchost.exe" && !string.IsNullOrEmpty(p.CommandLine) && !p.CommandLine.Contains(" -k ", OIC))
            f.Add(new Finding(Risk.High, "svchost.exe körs utan '-k'-parameter (äkta svchost har alltid en tjänstegrupp)"));

        ScanText(p.CommandLine, "Kommandorad: ", f);
        return f;
    }

    // ------------------------------------------------------------------
    // DLL:er
    // ------------------------------------------------------------------
    public static List<Finding> EvaluateModule(string path, SignatureInfo sig)
    {
        var f = new List<Finding>();
        string file = Path.GetFileName(path);
        string dir = Path.GetDirectoryName(path) ?? "";
        bool unsigned = sig == null || (sig.State != SigState.Valid);
        bool inSys = dir.Equals(Sys32, OIC) || dir.Equals(SysWow, OIC) || dir.StartsWith(Path.Combine(WinDir, "WinSxS"), OIC);

        if (!inSys && unsigned && File.Exists(Path.Combine(Sys32, file)))
            f.Add(new Finding(Risk.High, $"Osignerad DLL med samma namn som systemfilen {file} – möjlig DLL-kapning"));

        if (Location(path) is { } loc)
        {
            var lvl = unsigned ? Bump(loc.lvl) : loc.lvl;
            if (lvl > Risk.Info) f.Add(new Finding(lvl, $"Laddad från {loc.desc}" + (unsigned ? " och osignerad" : "")));
        }

        if (sig != null)
        {
            if (sig.State is SigState.Invalid or SigState.Untrusted)
                f.Add(new Finding(Risk.High, $"Ogiltig/ej betrodd signatur: {sig.Message}"));
            else if (sig.State == SigState.Unsigned)
                f.Add(new Finding(IsWindowsPath(path) ? Risk.Medium : Risk.Low, "Osignerad"));
        }

        string ext = Path.GetExtension(file).ToLowerInvariant();
        if (ext is not (".dll" or ".exe" or ".drv" or ".ocx" or ".cpl" or ".mui" or ".ax" or ".acm" or ".node" or ".pyd" or ".tsp" or ".ime" or ".winmd" or ".sys"))
            f.Add(new Finding(Risk.Medium, $"Modul med ovanlig filändelse ({ext})"));
        if (!File.Exists(path))
            f.Add(new Finding(Risk.High, "Modulfilen finns inte på disken"));
        return f;
    }
}
