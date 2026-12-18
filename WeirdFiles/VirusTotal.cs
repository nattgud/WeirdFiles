using System.Net;
using System.Text;
using System.Text.Json;

namespace WeirdFiles;

/// <summary>Looks up a file's SHA256 on VirusTotal. Only the hash is sent – never the file itself.</summary>
public static class VirusTotal
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public static async Task<string> Lookup(string sha256, string apiKey)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return "No VirusTotal API key set. Enter your key on the Settings tab.";

        using var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + sha256);
        req.Headers.Add("x-apikey", apiKey.Trim());
        using var resp = await Http.SendAsync(req);
        switch (resp.StatusCode)
        {
            case HttpStatusCode.NotFound:
                return "VirusTotal does not know this file (the hash has never been uploaded).\n" +
                       "This does NOT mean it is harmless – custom or targeted malware is often unknown.";
            case HttpStatusCode.Unauthorized:
            case HttpStatusCode.Forbidden:
                return "VirusTotal refused the request – check the API key.";
            case (HttpStatusCode)429:
                return "Too many requests to VirusTotal (free account: 4 per minute). Wait a moment.";
        }
        resp.EnsureSuccessStatusCode();

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var a = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var st = a.GetProperty("last_analysis_stats");
        int Get(string k) => st.TryGetProperty(k, out var v) ? v.GetInt32() : 0;
        int mal = Get("malicious"), sus = Get("suspicious"), und = Get("undetected"), harm = Get("harmless");

        var sb = new StringBuilder();
        sb.AppendLine(mal > 3 ? "⚠ MULTIPLE ANTIVIRUS ENGINES FLAG THIS FILE AS MALICIOUS"
                    : mal > 0 ? "⚠ A few engines flag the file (may be false positives)"
                    : "No engine flags the file as malicious.");
        sb.AppendLine($"Malicious: {mal}   Suspicious: {sus}   Undetected: {und}   Harmless: {harm}");
        if (a.TryGetProperty("popular_threat_classification", out var ptc) &&
            ptc.TryGetProperty("suggested_threat_label", out var lbl))
            sb.AppendLine("Threat label: " + lbl.GetString());
        if (a.TryGetProperty("meaningful_name", out var mn)) sb.AppendLine("Known name: " + mn.GetString());
        if (a.TryGetProperty("first_submission_date", out var fsd))
            sb.AppendLine("First seen: " + DateTimeOffset.FromUnixTimeSeconds(fsd.GetInt64()).LocalDateTime.ToString("yyyy-MM-dd"));
        if (a.TryGetProperty("times_submitted", out var ts)) sb.AppendLine("Times submitted: " + ts.GetInt32());

        if (mal + sus > 0 && a.TryGetProperty("last_analysis_results", out var res))
        {
            sb.AppendLine();
            sb.AppendLine("Engines flagging it:");
            foreach (var e in res.EnumerateObject())
            {
                var cat = e.Value.GetProperty("category").GetString();
                if (cat is "malicious" or "suspicious")
                    sb.AppendLine($"  {e.Name}: {(e.Value.TryGetProperty("result", out var rr) ? rr.GetString() : cat)}");
            }
        }
        sb.AppendLine();
        sb.AppendLine("https://www.virustotal.com/gui/file/" + sha256);
        return sb.ToString();
    }
}
