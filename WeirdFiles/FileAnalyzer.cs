using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace WeirdFiles;

public sealed class FileReport
{
    public string Path { get; set; }
    public List<(string Key, string Val)> Props { get; } = new();
    public List<Finding> Findings { get; } = new();
    public SignatureInfo Sig { get; set; }
    public string Sha256 { get; set; }
    public int Score { get; set; }
    public bool Approved { get; set; }

    public string ToText()
    {
        var sb = new StringBuilder();
        string lvl = Scoring.Level(Score);
        sb.AppendLine(Approved
            ? $"VERDICT: APPROVED BY YOU (would otherwise be: {Scoring.Level(Scoring.Score(Findings))})"
            : lvl == "OK"
            ? $"VERDICT: NO CLEAR WARNING SIGNS (score {Score})"
            : $"VERDICT: {lvl.ToUpper()} RISK (score {Score})");
        sb.AppendLine();
        sb.AppendLine("FINDINGS:");
        if (Findings.Count == 0) sb.AppendLine("  (none)");
        foreach (var f in Findings.OrderByDescending(f => f.Level)) sb.AppendLine("  " + f);
        sb.AppendLine();
        sb.AppendLine("PROPERTIES:");
        foreach (var (k, v) in Props) sb.AppendLine($"  {k,-24} {v}");
        return sb.ToString();
    }
}

/// <summary>In-depth analysis of a single file.</summary>
public static class FileAnalyzer
{
    const long MaxRead = 256L << 20;

    public static FileReport Analyze(string path, AutoStart auto)
    {
        var r = new FileReport { Path = path };
        var fi = new FileInfo(path);
        r.Props.Add(("Path", fi.FullName));
        r.Props.Add(("Size", $"{Text.Size(fi.Length)} ({fi.Length:N0} bytes)"));
        r.Props.Add(("Created", fi.CreationTime.ToString("yyyy-MM-dd HH:mm:ss")));
        r.Props.Add(("Modified", fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")));
        r.Props.Add(("Attributes", fi.Attributes.ToString()));
        if (fi.CreationTime > DateTime.Now.AddDays(-3))
            r.Findings.Add(new Finding(Risk.Info, "The file was created within the last 3 days"));

        byte[] data = null;
        try
        {
            if (fi.Length <= MaxRead)
            {
                using var fs = Hashes.OpenShared(path);
                data = new byte[fs.Length];
                int read = 0;
                while (read < data.Length)
                {
                    int n = fs.Read(data, read, data.Length - read);
                    if (n == 0) break;
                    read += n;
                }
            }
            else r.Sha256 = Hashes.Sha256(path);
        }
        catch (Exception ex) { r.Findings.Add(new Finding(Risk.Info, "Could not read the file: " + ex.Message)); }

        if (data != null)
        {
            r.Sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            r.Props.Add(("MD5", Convert.ToHexString(MD5.HashData(data)).ToLowerInvariant()));
            r.Props.Add(("SHA1", Convert.ToHexString(SHA1.HashData(data)).ToLowerInvariant()));
        }
        if (r.Sha256 != null) r.Props.Add(("SHA256", r.Sha256));

        if (data != null) ContentChecks(path, data, r);

        r.Sig = Signature.Check(path);
        r.Props.Add(("Signature", r.Sig.Short + (r.Sig.Catalog ? " – via Windows security catalog" : "")));
        if (!string.IsNullOrEmpty(r.Sig.Signer)) r.Props.Add(("Signed by", r.Sig.Signer));
        if (!string.IsNullOrEmpty(r.Sig.Message)) r.Props.Add(("Signature detail", r.Sig.Message));

        try
        {
            var vi = FileVersionInfo.GetVersionInfo(path);
            void P(string k, string v) { if (!string.IsNullOrWhiteSpace(v)) r.Props.Add((k, v.Trim())); }
            P("Company", vi.CompanyName);
            P("Description", vi.FileDescription);
            P("Product", vi.ProductName);
            P("Original name", vi.OriginalFilename);
            P("File version", vi.FileVersion);
            P("Copyright", vi.LegalCopyright);
        }
        catch { }

        Streams(path, r);
        Heuristics.PathChecks(path, r.Sig, r.Findings, auto, isProcess: false);
        r.Approved = Approvals.IsApproved(System.IO.Path.GetFullPath(path));
        r.Score = r.Approved ? 0 : Scoring.Score(r.Findings);
        return r;
    }

    // ------------------------------------------------------------------
    static string DetectType(byte[] d)
    {
        bool S(params byte[] m) => d.Length >= m.Length && !m.Where((b, i) => d[i] != b).Any();
        if (S(0x4D, 0x5A)) return "PE";
        if (S(0x25, 0x50, 0x44, 0x46)) return "PDF";
        if (S(0x50, 0x4B, 0x03, 0x04)) return "ZIP";
        if (S(0xD0, 0xCF, 0x11, 0xE0)) return "OLE";
        if (S(0x37, 0x7A, 0xBC, 0xAF)) return "7Z";
        if (S(0x52, 0x61, 0x72, 0x21)) return "RAR";
        if (S(0x7F, 0x45, 0x4C, 0x46)) return "ELF";
        if (S(0x89, 0x50, 0x4E, 0x47)) return "PNG";
        if (S(0xFF, 0xD8, 0xFF)) return "JPEG";
        if (S(0x47, 0x49, 0x46, 0x38)) return "GIF";
        if (S(0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00)) return "LNK";
        if (S(0x7B, 0x5C, 0x72, 0x74, 0x66)) return "RTF";
        if (S(0x4D, 0x53, 0x43, 0x46)) return "CAB";
        return null;
    }

    static readonly Dictionary<string, string[]> ExpectedExt = new()
    {
        ["PE"] = new[] { ".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".node", ".pyd", ".ax", ".acm", ".tsp", ".ime", ".winmd", ".mun", ".pif", ".tlb", ".bin" },
        ["PDF"] = new[] { ".pdf" },
        ["ZIP"] = new[] { ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk", ".odt", ".ods", ".odp", ".vsix", ".nupkg", ".appx", ".msix", ".epub", ".xpi", ".kmz", ".whl", ".3mf", ".crx" },
        ["PNG"] = new[] { ".png" },
        ["JPEG"] = new[] { ".jpg", ".jpeg", ".jfif", ".jpe" },
        ["GIF"] = new[] { ".gif" },
        ["LNK"] = new[] { ".lnk" },
        ["RTF"] = new[] { ".rtf", ".doc" },
        ["OLE"] = new[] { ".doc", ".xls", ".ppt", ".msi", ".msg", ".pub", ".vsd", ".db", ".msp", ".mst" },
    };

    static readonly string[] ScriptExt = { ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".sh", ".reg", ".url", ".svg", ".html", ".htm" };

    static void ContentChecks(string path, byte[] data, FileReport r)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        string type = DetectType(data);
        r.Props.Add(("Content type", type ?? "unknown/text"));
        r.Props.Add(("Entropy (whole file)", $"{Entropy(data, 0, data.Length):F2} of 8.00"));

        if (type != null && ExpectedExt.TryGetValue(type, out var exp) && !exp.Contains(ext))
        {
            if (type == "PE")
                r.Findings.Add(new Finding(Risk.High, $"The file is an executable program (PE) but has the extension '{ext}'"));
            else
                r.Findings.Add(new Finding(Risk.Low, $"The content ({type}) does not match the extension '{ext}'"));
        }

        if (type == "PE") AnalyzePe(data, r);

        if (type == "ZIP" && Contains(data, "vbaProject.bin"))
            r.Findings.Add(new Finding(Risk.Medium, "Office document with macros (vbaProject.bin)"));
        if (type == "OLE" && (Contains(data, "_VBA_PROJECT") || ContainsUnicode(data, "_VBA_PROJECT")))
            r.Findings.Add(new Finding(Risk.Medium, "Office document with macros (VBA)"));
        if (type == "PDF")
        {
            if (Contains(data, "/JavaScript") || Contains(data, "/JS")) r.Findings.Add(new Finding(Risk.Medium, "PDF contains JavaScript"));
            if (Contains(data, "/Launch")) r.Findings.Add(new Finding(Risk.High, "PDF tries to launch programs (/Launch)"));
            if (Contains(data, "/EmbeddedFile")) r.Findings.Add(new Finding(Risk.Low, "PDF contains embedded files"));
            if (Contains(data, "/OpenAction") || Contains(data, "/AA")) r.Findings.Add(new Finding(Risk.Low, "PDF runs an action automatically when opened"));
        }

        if (type == "LNK")
        {
            string txt = Encoding.Unicode.GetString(data) + "\n" + Encoding.Latin1.GetString(data);
            Heuristics.ScanText(txt, "Shortcut: ", r.Findings);
            foreach (var bin in new[] { "powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "regsvr32", "certutil", "bitsadmin" })
                if (txt.Contains(bin, StringComparison.OrdinalIgnoreCase))
                {
                    r.Findings.Add(new Finding(Risk.Medium, $"The shortcut launches {bin} – common in malicious shortcuts"));
                    break;
                }
        }
        else if (ScriptExt.Contains(ext) || type == null)
        {
            int len = Math.Min(data.Length, 2 << 20);
            string txt = Encoding.UTF8.GetString(data, 0, len);
            if (data.Length > 1 && data[1] == 0) txt = Encoding.Unicode.GetString(data, 0, len & ~1);
            Heuristics.ScanText(txt, "Content: ", r.Findings);
            if (ScriptExt.Contains(ext) && ext is not (".html" or ".htm" or ".svg" or ".py" or ".sh"))
                r.Findings.Add(new Finding(Risk.Info, $"Script file ({ext}) – runs directly on double-click"));
        }
    }

    static void AnalyzePe(byte[] d, FileReport r)
    {
        try
        {
            int lfa = BitConverter.ToInt32(d, 0x3C);
            if (lfa <= 0 || lfa + 24 > d.Length || BitConverter.ToUInt32(d, lfa) != 0x00004550)
            {
                r.Findings.Add(new Finding(Risk.Low, "Has an MZ header but invalid PE structure"));
                return;
            }
            int coff = lfa + 4;
            ushort machine = BitConverter.ToUInt16(d, coff);
            ushort nsec = BitConverter.ToUInt16(d, coff + 2);
            uint ts = BitConverter.ToUInt32(d, coff + 4);
            ushort optSize = BitConverter.ToUInt16(d, coff + 16);
            ushort ch = BitConverter.ToUInt16(d, coff + 18);
            int opt = coff + 20;
            bool pe64 = BitConverter.ToUInt16(d, opt) == 0x20b;
            bool isDll = (ch & 0x2000) != 0;
            ushort subsystem = opt + 70 <= d.Length ? BitConverter.ToUInt16(d, opt + 68) : (ushort)0;
            int dd = opt + (pe64 ? 112 : 96);
            bool dotnet = optSize >= (pe64 ? 112 : 96) + 15 * 8 && dd + 15 * 8 <= d.Length && BitConverter.ToUInt32(d, dd + 14 * 8) != 0;

            string arch = machine switch { 0x14c => "x86 (32-bit)", 0x8664 => "x64", 0xAA64 => "ARM64", _ => $"0x{machine:X}" };
            string sub = subsystem switch { 1 => "Driver/native", 2 => "Windows app (GUI)", 3 => "Console app", 10 or 11 or 12 => "EFI", _ => subsystem.ToString() };
            r.Props.Add(("PE type", $"{(isDll ? "DLL" : "Program")} {arch}{(dotnet ? " .NET" : "")}, {sub}"));
            r.Props.Add(("Compile time", ts == 0 ? "0" : DateTimeOffset.FromUnixTimeSeconds(ts).LocalDateTime.ToString("yyyy-MM-dd HH:mm") + " (may be a random value)"));

            int sec = opt + optSize;
            long maxEnd = 0;
            var names = new List<string>();
            for (int i = 0; i < nsec; i++)
            {
                int o = sec + i * 40;
                if (o + 40 > d.Length) break;
                string name = Encoding.ASCII.GetString(d, o, 8).TrimEnd('\0');
                uint rawSize = BitConverter.ToUInt32(d, o + 16), rawPtr = BitConverter.ToUInt32(d, o + 20);
                uint chars = BitConverter.ToUInt32(d, o + 36);
                bool exec = (chars & 0x20000000) != 0, write = (chars & 0x80000000) != 0;
                double ent = rawSize > 0 && (long)rawPtr + rawSize <= d.Length ? Entropy(d, (int)rawPtr, (int)rawSize) : 0;
                maxEnd = Math.Max(maxEnd, (long)rawPtr + rawSize);
                names.Add($"{name}({ent:F1}{(exec ? " X" : "")}{(write ? " W" : "")})");

                string ln = name.ToLowerInvariant();
                if (ln.StartsWith("upx") || ln is ".aspack" or ".adata" or ".mpress1" or ".mpress2" or ".petite" or "pec2" or ".nsp0" or ".nsp1" or ".packed" or ".perplex")
                    r.Findings.Add(new Finding(Risk.Medium, $"Packed with {name.Trim('.')} – hides the content from antivirus"));
                else if (ln.StartsWith(".vmp") || ln.StartsWith(".themida") || ln.StartsWith(".winlice") || ln.StartsWith(".enigma"))
                    r.Findings.Add(new Finding(Risk.Medium, $"Protected with {name.Trim('.')} (code obfuscation – used by both games and malware)"));
                if (exec && ent > 7.2 && rawSize > 8192)
                    r.Findings.Add(new Finding(Risk.Medium, $"Section {name} has very high entropy ({ent:F2}) – probably packed/encrypted code"));
                if (exec && write)
                    r.Findings.Add(new Finding(Risk.Low, $"Section {name} is both writable and executable (self-modifying code)"));
            }
            r.Props.Add(("Sections (entropy)", string.Join(" ", names)));
            if (maxEnd > 0 && d.Length - maxEnd > 1024 * 64)
                r.Props.Add(("Overlay-data", $"{Text.Size(d.Length - maxEnd)} after the last section (common in installers)"));
            if (subsystem == 1 && !r.Path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
                r.Findings.Add(new Finding(Risk.Medium, "Driver/native program without .sys extension"));
        }
        catch (Exception ex)
        {
            r.Findings.Add(new Finding(Risk.Low, "Could not parse the PE structure: " + ex.Message));
        }
    }

    static double Entropy(byte[] d, int off, int len)
    {
        if (len <= 0) return 0;
        Span<int> counts = stackalloc int[256];
        for (int i = off; i < off + len; i++) counts[d[i]]++;
        double e = 0;
        foreach (int c in counts)
        {
            if (c == 0) continue;
            double p = (double)c / len;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    static bool Contains(byte[] d, string s) => d.AsSpan().IndexOf(Encoding.ASCII.GetBytes(s)) >= 0;
    static bool ContainsUnicode(byte[] d, string s) => d.AsSpan().IndexOf(Encoding.Unicode.GetBytes(s)) >= 0;

    static void Streams(string path, FileReport r)
    {
        IntPtr h = Native.FindFirstStreamW(path, 0, out var data, 0);
        if (h == new IntPtr(-1)) return;
        try
        {
            do
            {
                string n = data.cStreamName ?? "";
                if (n == "::$DATA") continue;
                string sn = n.Split(':').Length > 1 ? n.Split(':')[1] : n;
                r.Props.Add(("Alternate data stream (ADS)", $"{sn} ({data.StreamSize} bytes)"));
                if (sn.Equals("Zone.Identifier", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        string z = File.ReadAllText(path + ":Zone.Identifier");
                        foreach (var line in z.Split('\n').Select(l => l.Trim()))
                        {
                            if (line.StartsWith("ZoneId=")) r.Props.Add(("Zone", line.Substring(7) switch
                            {
                                "0" => "Local computer", "1" => "Intranet", "2" => "Trusted site", "3" => "INTERNET (downloaded)", "4" => "Restricted site", var x => x
                            }));
                            if (line.StartsWith("HostUrl=")) r.Findings.Add(new Finding(Risk.Info, "Downloaded from: " + line.Substring(8)));
                            if (line.StartsWith("ReferrerUrl=")) r.Findings.Add(new Finding(Risk.Info, "Referred from: " + line.Substring(12)));
                        }
                    }
                    catch { }
                }
                else if (sn is not ("SmartScreen" or "com.dropbox.attrs" or "com.dropbox.attributes" or "AFP_AfpInfo" or "OECustomProperty" or "encryptable" or "ms-properties"))
                {
                    r.Findings.Add(new Finding(data.StreamSize > 4096 ? Risk.Medium : Risk.Low,
                        $"Unusual alternate data stream '{sn}' ({data.StreamSize} bytes) – may hide data/code"));
                }
            } while (Native.FindNextStreamW(h, out data));
        }
        finally { Native.FindClose(h); }
    }
}
