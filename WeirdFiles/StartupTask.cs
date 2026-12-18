using System.Diagnostics;
using System.Security;
using System.Security.Principal;

namespace WeirdFiles;

/// <summary>
/// "Start with Windows" via a scheduled task that runs at logon with highest privileges.
/// A Run registry key would show a UAC prompt at every logon, since the program requires administrator.
/// </summary>
public static class StartupTask
{
    const string TaskName = "WeirdFiles background monitor";

    public static bool Exists() => Run($"/Query /TN \"{TaskName}\"", out _) == 0;

    public static void Remove()
    {
        if (Run($"/Delete /TN \"{TaskName}\" /F", out var err) != 0) throw new InvalidOperationException("Could not remove the scheduled task: " + err);
    }

    public static void Create()
    {
        string exe = Environment.ProcessPath ?? throw new InvalidOperationException("Unknown program path.");
        string user = WindowsIdentity.GetCurrent().Name;
        string xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><Description>Starts WeirdFiles in the background to warn about risky new processes.</Description></RegistrationInfo>
              <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{SecurityElement.Escape(user)}</UserId><Delay>PT15S</Delay></LogonTrigger></Triggers>
              <Principals><Principal id="Author"><UserId>{SecurityElement.Escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>7</Priority>
              </Settings>
              <Actions Context="Author"><Exec><Command>{SecurityElement.Escape(exe)}</Command><Arguments>--background</Arguments></Exec></Actions>
            </Task>
            """;
        string tmp = Path.Combine(Path.GetTempPath(), "WeirdFiles_task.xml");
        File.WriteAllText(tmp, xml, System.Text.Encoding.Unicode);
        try
        {
            if (Run($"/Create /TN \"{TaskName}\" /XML \"{tmp}\" /F", out var err) != 0)
                throw new InvalidOperationException("Could not create the scheduled task: " + err);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    static int Run(string args, out string error)
    {
        var psi = new ProcessStartInfo("schtasks.exe", args)
        {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true
        };
        using var p = Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEndAsync();
        error = p.StandardError.ReadToEnd().Trim();
        stdout.Wait();
        p.WaitForExit(15000);
        return p.ExitCode;
    }
}
