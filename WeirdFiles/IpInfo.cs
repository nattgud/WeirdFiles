using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace WeirdFiles;

/// <summary>Översätter IP-adresser till domännamn (omvänd DNS) och land/organisation (ip-api.com).</summary>
public static class IpInfo
{
    public sealed record Geo(string Country, string CountryCode, string City, string Isp, string Org, string As);

    static readonly ConcurrentDictionary<string, string> Hosts = new();
    static readonly ConcurrentDictionary<string, Geo> Geos = new();
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };

    public static bool IsPrivate(string ip)
    {
        if (string.IsNullOrEmpty(ip) || !IPAddress.TryParse(ip, out var a)) return true;
        if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
        if (IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any)) return true;
        if (a.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = a.GetAddressBytes();
            return b[0] == 10 || b[0] == 127 || b[0] == 0
                   || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                   || (b[0] == 192 && b[1] == 168)
                   || (b[0] == 169 && b[1] == 254)
                   || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                   || b[0] >= 224;
        }
        return a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast || (a.GetAddressBytes()[0] & 0xFE) == 0xFC;
    }

    public static string HostText(string ip)
    {
        if (string.IsNullOrEmpty(ip)) return "";
        if (IPAddress.TryParse(ip, out var a) && IPAddress.IsLoopback(a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a)) return "localhost";
        if (Hosts.TryGetValue(ip, out var h)) return h;
        return IsPrivate(ip) ? "(lokalt nätverk)" : "";
    }

    public static string CountryText(string ip)
    {
        if (string.IsNullOrEmpty(ip) || IsPrivate(ip)) return "";
        if (!Geos.TryGetValue(ip, out var g) || g.CountryCode == null) return "";
        return $"{g.CountryCode} {g.Country}" + (string.IsNullOrEmpty(g.City) ? "" : $", {g.City}");
    }

    public static string OrgText(string ip)
    {
        if (string.IsNullOrEmpty(ip) || !Geos.TryGetValue(ip, out var g)) return "";
        string org = !string.IsNullOrEmpty(g.Org) ? g.Org : g.Isp;
        return string.Join("  ", new[] { org, g.As }.Where(s => !string.IsNullOrEmpty(s)));
    }

    /// <summary>Omvänd DNS-uppslagning (PTR) för alla publika adresser som inte redan slagits upp.</summary>
    public static async Task ResolveHosts(IEnumerable<string> ips)
    {
        var todo = ips.Where(ip => !IsPrivate(ip) && !Hosts.ContainsKey(ip)).Distinct().ToList();
        using var sem = new SemaphoreSlim(16);
        await Task.WhenAll(todo.Select(async ip =>
        {
            await sem.WaitAsync();
            try
            {
                var t = Dns.GetHostEntryAsync(IPAddress.Parse(ip));
                var done = await Task.WhenAny(t, Task.Delay(3000));
                Hosts[ip] = done == t && t.IsCompletedSuccessfully && t.Result.HostName != ip ? t.Result.HostName : "";
            }
            catch { Hosts[ip] = ""; }
            finally { sem.Release(); }
        }));
    }

    /// <summary>Slår upp land och organisation via ip-api.com (max 100 adresser per anrop). Returnerar ett felmeddelande eller null.</summary>
    public static async Task<string> ResolveGeo(IEnumerable<string> ips)
    {
        var todo = ips.Where(ip => !IsPrivate(ip) && !Geos.ContainsKey(ip)).Distinct().ToList();
        try
        {
            foreach (var chunk in todo.Chunk(100))
            {
                var body = new StringContent(JsonSerializer.Serialize(chunk), Encoding.UTF8, "application/json");
                using var resp = await Http.PostAsync("http://ip-api.com/batch?fields=status,country,countryCode,city,isp,org,as,query", body);
                if ((int)resp.StatusCode == 429) return "Geolokalisering: för många förfrågningar till ip-api.com – försök igen om en minut.";
                resp.EnsureSuccessStatusCode();
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                foreach (var e in doc.RootElement.EnumerateArray())
                {
                    string S(string k) => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                    string q = S("query");
                    if (q == null) continue;
                    Geos[q] = S("status") == "success"
                        ? new Geo(S("country"), S("countryCode"), S("city"), S("isp"), S("org"), S("as"))
                        : new Geo(null, null, null, null, null, null);
                }
            }
            return null;
        }
        catch (Exception ex) { return "Geolokalisering misslyckades: " + ex.Message; }
    }
}
