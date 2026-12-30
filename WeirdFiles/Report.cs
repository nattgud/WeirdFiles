using System.Net;
using System.Text;

namespace WeirdFiles;

public static class Report
{
    const string Css = "body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}" +
                       "h1{font-size:20px}h2{font-size:16px;margin-top:24px;border-bottom:1px solid #ccc}" +
                       "pre{background:#f6f6f6;padding:10px;white-space:pre-wrap;font-family:Consolas,monospace;font-size:12px}" +
                       "table{border-collapse:collapse;font-size:12px}td,th{border:1px solid #ccc;padding:3px 6px;text-align:left;vertical-align:top}" +
                       "tr.High{background:#f4b4b4}tr.Medium{background:#ffd9a8}tr.Low{background:#fff6c2}";

    static string E(string s) => WebUtility.HtmlEncode(s ?? "");

    public static void SaveSections(string file, string title, IEnumerable<(string Heading, string Body)> sections)
    {
        var sb = Begin(title);
        foreach (var (h, b) in sections) sb.Append($"<h2>{E(h)}</h2><pre>{E(b)}</pre>");
        End(sb, file);
    }

    public static void SaveProcessTable(string file, IEnumerable<ProcItem> procs)
    {
        var sb = Begin("Process list");
        sb.Append("<table><tr><th>Risk</th><th>Score</th><th>PID</th><th>Name</th><th>Parent</th><th>Signature</th><th>Publisher</th><th>User</th><th>Findings</th><th>Path</th><th>Command line</th></tr>");
        foreach (var p in procs)
            sb.Append($"<tr class=\"{E(p.RiskText)}\"><td>{E(p.RiskText)}</td><td>{p.Score}</td><td>{p.Pid}</td><td>{E(p.Name)}</td><td>{E(p.ParentDisplay)}</td>" +
                      $"<td>{E(p.SigText)}</td><td>{E(p.Signer)}</td><td>{E(p.User)}</td><td>{E(p.FlagsText)}</td><td>{E(p.Path)}</td><td>{E(p.CommandLine)}</td></tr>");
        sb.Append("</table>");
        End(sb, file);
    }

    public static void SaveHistory(string file, IEnumerable<HistoryEntry> entries)
    {
        var sb = Begin("History");
        sb.Append("<table><tr><th>First seen</th><th>Last seen</th><th>Risk</th><th>Type</th><th>Process</th><th>PID</th><th>What</th><th>Findings</th></tr>");
        foreach (var e in entries)
            sb.Append($"<tr class=\"{E(e.RiskText)}\"><td>{e.FirstText}</td><td>{e.LastText}</td><td>{E(e.RiskText)}</td><td>{E(e.Category)}</td>" +
                      $"<td>{E(e.ProcName)}</td><td>{e.PidText}</td><td>{E(e.Subject)}</td><td>{E(e.Details)}</td></tr>");
        sb.Append("</table>");
        End(sb, file);
    }

    static StringBuilder Begin(string title)
    {
        var sb = new StringBuilder();
        sb.Append($"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{E(title)}</title><style>{Css}</style></head><body>");
        sb.Append($"<h1>WeirdFiles – {E(title)}</h1><p>Created {DateTime.Now:yyyy-MM-dd HH:mm:ss} on {E(Environment.MachineName)}</p>");
        return sb;
    }

    static void End(StringBuilder sb, string file)
    {
        sb.Append("</body></html>");
        File.WriteAllText(file, sb.ToString(), Encoding.UTF8);
    }
}
