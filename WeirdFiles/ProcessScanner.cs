using System.Diagnostics;
using System.Management;
using System.Security.Principal;
using System.Text;

namespace WeirdFiles;

public static class ProcessScanner
{
    public static List<ProcItem> GetAll()
    {
        var list = new List<ProcItem>();
        try
        {
            using var s = new ManagementObjectSearcher(
                "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process");
            foreach (ManagementObject mo in s.Get())
            {
                using (mo)
                {
                    var p = new ProcItem
                    {
                        Pid = (int)(uint)mo["ProcessId"],
                        ParentPid = (int)(uint)mo["ParentProcessId"],
                        Name = (string)mo["Name"] ?? "",
                        Path = (string)mo["ExecutablePath"],
                        CommandLine = (string)mo["CommandLine"]
                    };
                    if (mo["CreationDate"] is string cd && cd.Length > 0)
                        try { p.Started = ManagementDateTimeConverter.ToDateTime(cd); } catch { }
                    list.Add(p);
                }
            }
        }
        catch
        {
            // Fallback if WMI does not work
            foreach (var pr in Process.GetProcesses())
            {
                var p = new ProcItem { Pid = pr.Id, Name = pr.ProcessName + ".exe" };
                try { p.Started = pr.StartTime; } catch { }
                list.Add(p);
                pr.Dispose();
            }
        }

        Parallel.ForEach(list, p =>
        {
            if (string.IsNullOrEmpty(p.Path) && p.Pid > 4) p.Path = ImagePath(p.Pid);
            if (p.Path != null) p.Path = HandleScanner.NormalizePath(p.Path);
            p.User = Owner(p.Pid);
        });

        var map = list.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        foreach (var p in list)
        {
            if (map.TryGetValue(p.ParentPid, out var parent) && parent.Pid != p.Pid &&
                (parent.Started == null || p.Started == null || parent.Started <= p.Started))
            {
                p.ParentAlive = true;
                p.ParentName = parent.Name;
            }
        }
        return list;
    }

    static string ImagePath(int pid)
    {
        IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(32768);
            int size = sb.Capacity;
            return Native.QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally { Native.CloseHandle(h); }
    }

    static string Owner(int pid)
    {
        if (pid <= 4) return "SYSTEM";
        IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return "";
        try
        {
            if (!Native.OpenProcessToken(h, Native.TOKEN_QUERY, out IntPtr tok)) return "";
            try { using var wi = new WindowsIdentity(tok); return wi.Name; }
            finally { Native.CloseHandle(tok); }
        }
        catch { return ""; }
        finally { Native.CloseHandle(h); }
    }
}
