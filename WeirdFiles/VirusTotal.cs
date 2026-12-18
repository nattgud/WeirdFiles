using System.Net;
using System.Text;
using System.Text.Json;

namespace WeirdFiles;

/// <summary>Slår upp en fils SHA256 på VirusTotal. Endast hashen skickas – aldrig själva filen.</summary>
public static class VirusTotal
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public static async Task<string> Lookup(string sha256, string apiKey)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return "Ingen VirusTotal API-nyckel angiven. Lägg in din nyckel under fliken Inställningar.";

        using var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + sha256);
        req.Headers.Add("x-apikey", apiKey.Trim());
        using var resp = await Http.SendAsync(req);
        switch (resp.StatusCode)
        {
            case HttpStatusCode.NotFound:
                return "VirusTotal känner inte till filen (hashen har aldrig laddats upp).\n" +
                       "Det betyder INTE att den är ofarlig – egengjord eller riktad skadlig kod är ofta okänd.";
            case HttpStatusCode.Unauthorized:
            case HttpStatusCode.Forbidden:
                return "VirusTotal nekade förfrågan – kontrollera API-nyckeln.";
            case (HttpStatusCode)429:
                return "För många förfrågningar till VirusTotal (gratiskonto: 4 per minut). Vänta en stund.";
        }
        resp.EnsureSuccessStatusCode();

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
        var a = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var st = a.GetProperty("last_analysis_stats");
        int Get(string k) => st.TryGetProperty(k, out var v) ? v.GetInt32() : 0;
        int mal = Get("malicious"), sus = Get("suspicious"), und = Get("undetected"), harm = Get("harmless");

        var sb = new StringBuilder();
        sb.AppendLine(mal > 3 ? "⚠ FLERA ANTIVIRUSMOTORER FLAGGAR FILEN SOM SKADLIG"
                    : mal > 0 ? "⚠ Några få motorer flaggar filen (kan vara falsklarm)"
                    : "Ingen motor flaggar filen som skadlig.");
        sb.AppendLine($"Skadlig: {mal}   Misstänkt: {sus}   Ej upptäckt: {und}   Ofarlig: {harm}");
        if (a.TryGetProperty("popular_threat_classification", out var ptc) &&
            ptc.TryGetProperty("suggested_threat_label", out var lbl))
            sb.AppendLine("Hotklassning: " + lbl.GetString());
        if (a.TryGetProperty("meaningful_name", out var mn)) sb.AppendLine("Känt namn: " + mn.GetString());
        if (a.TryGetProperty("first_submission_date", out var fsd))
            sb.AppendLine("Först sedd: " + DateTimeOffset.FromUnixTimeSeconds(fsd.GetInt64()).LocalDateTime.ToString("yyyy-MM-dd"));
        if (a.TryGetProperty("times_submitted", out var ts)) sb.AppendLine("Antal inskick: " + ts.GetInt32());

        if (mal + sus > 0 && a.TryGetProperty("last_analysis_results", out var res))
        {
            sb.AppendLine();
            sb.AppendLine("Motorer som flaggar:");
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
