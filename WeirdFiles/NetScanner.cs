using System.Net;
using System.Runtime.InteropServices;

namespace WeirdFiles;

public sealed class NetConn
{
    public string Proto { get; set; }
    public string Local { get; set; }
    public string Remote { get; set; }
    public string RemoteIp { get; set; }
    public string State { get; set; }
    public int Pid { get; set; }
    public string ProcName { get; set; }
    public string RiskText { get; set; } = "";
    /// <summary>"Out" = this computer started the connection, "In" = someone connected to this computer, "Listening" = waiting for connections.</summary>
    public string Direction { get; set; } = "";
    public int LocalPort => int.TryParse(Local?[(Local.LastIndexOf(':') + 1)..], out int p) ? p : 0;
    public bool IsExternal => !string.IsNullOrEmpty(Remote) && !IpInfo.IsPrivate(RemoteIp);
    public string RemoteHost => Remote == "" ? "" : IpInfo.HostText(RemoteIp);
    public string Country => Remote == "" ? "" : IpInfo.CountryText(RemoteIp);
    public string Org => Remote == "" ? "" : IpInfo.OrgText(RemoteIp);
}

/// <summary>Lists TCP/UDP connections with owning process (like netstat -ano).</summary>
public static class NetScanner
{
    static readonly string[] States =
    {
        "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
        "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"
    };

    static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    static string Ep(IPAddress a, int port) =>
        a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{a}]:{port}" : $"{a}:{port}";

    public static List<NetConn> GetAll()
    {
        var list = new List<NetConn>();
        Read(true, 2, 5, list);   // TCP IPv4, TCP_TABLE_OWNER_PID_ALL
        Read(true, 23, 5, list);  // TCP IPv6
        Read(false, 2, 1, list);  // UDP IPv4, UDP_TABLE_OWNER_PID
        Read(false, 23, 1, list); // UDP IPv6
        SetDirections(list);
        return list;
    }

    /// <summary>
    /// TCP does not record who started a connection. If the process listens on the same local port
    /// the connection is incoming; otherwise this computer connected out (local port = ephemeral port).
    /// </summary>
    static void SetDirections(List<NetConn> list)
    {
        var listening = new HashSet<(int Pid, int Port, bool V6)>(
            list.Where(c => c.State == "LISTEN").Select(c => (c.Pid, c.LocalPort, c.Proto.EndsWith("6"))));
        foreach (var c in list)
        {
            if (!c.Proto.StartsWith("TCP")) { c.Direction = ""; continue; }
            if (c.State == "LISTEN") c.Direction = "Listening";
            else if (c.State == "SYN_SENT") c.Direction = "Out";
            else if (c.State == "SYN_RCVD") c.Direction = "In";
            else c.Direction = listening.Contains((c.Pid, c.LocalPort, c.Proto.EndsWith("6"))) ? "In" : "Out";
        }
    }

    static void Read(bool tcp, int af, int cls, List<NetConn> list)
    {
        int size = 0;
        if (tcp) Native.GetExtendedTcpTable(IntPtr.Zero, ref size, true, af, cls, 0);
        else Native.GetExtendedUdpTable(IntPtr.Zero, ref size, true, af, cls, 0);
        if (size == 0) return;
        size += 4096;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint rc = tcp ? Native.GetExtendedTcpTable(buf, ref size, true, af, cls, 0)
                          : Native.GetExtendedUdpTable(buf, ref size, true, af, cls, 0);
            if (rc != 0) return;
            int n = Marshal.ReadInt32(buf);
            bool v6 = af == 23;
            int rowSize = tcp ? (v6 ? 56 : 24) : (v6 ? 28 : 12);
            for (int i = 0; i < n; i++)
            {
                IntPtr r = buf + 4 + i * rowSize;
                var c = new NetConn { Proto = (tcp ? "TCP" : "UDP") + (v6 ? "6" : "") };
                if (tcp && !v6)
                {
                    int st = Marshal.ReadInt32(r, 0);
                    var la = new IPAddress((uint)Marshal.ReadInt32(r, 4));
                    var ra = new IPAddress((uint)Marshal.ReadInt32(r, 12));
                    c.State = st >= 0 && st < States.Length ? States[st] : st.ToString();
                    c.Local = Ep(la, Port(Marshal.ReadInt32(r, 8)));
                    c.RemoteIp = ra.ToString();
                    c.Remote = st == 2 ? "" : Ep(ra, Port(Marshal.ReadInt32(r, 16)));
                    c.Pid = Marshal.ReadInt32(r, 20);
                }
                else if (tcp)
                {
                    var la = new IPAddress(Bytes(r, 0));
                    var ra = new IPAddress(Bytes(r, 24));
                    int st = Marshal.ReadInt32(r, 48);
                    c.State = st >= 0 && st < States.Length ? States[st] : st.ToString();
                    c.Local = Ep(la, Port(Marshal.ReadInt32(r, 20)));
                    c.RemoteIp = ra.ToString();
                    c.Remote = st == 2 ? "" : Ep(ra, Port(Marshal.ReadInt32(r, 44)));
                    c.Pid = Marshal.ReadInt32(r, 52);
                }
                else if (!v6)
                {
                    c.Local = Ep(new IPAddress((uint)Marshal.ReadInt32(r, 0)), Port(Marshal.ReadInt32(r, 4)));
                    c.Pid = Marshal.ReadInt32(r, 8);
                    c.State = "UDP";
                    c.Remote = "";
                }
                else
                {
                    c.Local = Ep(new IPAddress(Bytes(r, 0)), Port(Marshal.ReadInt32(r, 20)));
                    c.Pid = Marshal.ReadInt32(r, 24);
                    c.State = "UDP";
                    c.Remote = "";
                }
                list.Add(c);
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    static byte[] Bytes(IntPtr p, int off)
    {
        var b = new byte[16];
        Marshal.Copy(p + off, b, 0, 16);
        return b;
    }
}
