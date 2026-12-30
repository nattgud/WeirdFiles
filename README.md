# WeirdFiles

A Windows tool for investigating suspicious files and processes – for when Windows Defender stays quiet but something still feels off.

## Features

**Processes**
- Lists all running processes with risk rating, signature, publisher, user, parent and path
- Open files per process (scans system file handles, like Sysinternals Handle)
- Loaded DLLs with signature checks and warnings for possible DLL hijacking
- Network connections per process
- Parent chain and process tree – see what started what
- Kill process, open file location, HTML report

**File analysis**
- Drag and drop a file or folder (works even when the program runs as administrator), or press Ctrl+V on a file copied in Explorer
- Shows which processes are using the file (Restart Manager + file handles + loaded modules)
- MD5/SHA1/SHA256, file type detected from content, PE analysis (architecture, .NET, sections, entropy, packers)
- Macros in Office documents, JavaScript/Launch in PDFs, suspicious shortcuts and scripts
- Alternate data streams (ADS) and where the file was downloaded from (Zone.Identifier)
- Optional VirusTotal lookup – only the hash is sent, never the file

**Network**
- All TCP/UDP connections with process, direction (in/out) and domain name (reverse DNS)
- Optional country, city and organization/ASN via ip-api.com
- Default view: outgoing connections to the internet

**Background monitor** (optional, off by default)
- Keeps running as an icon in the notification area when the window is closed
- Checks for new processes at a regular interval (5 s – 5 min) with the same rules as the process list
- Shows a notification for high-risk processes (optionally also medium risk) – only once per program, so you are not spammed. A program is warned about again only if its file changes
- Optional start with Windows: a scheduled task that starts WeirdFiles in the background at logon with administrator rights, without a UAC prompt
- History of all warnings, with a button to forget them

**History**
- Remembers suspicious processes (medium risk or higher), their network connections and open files, and suspicious DLLs – also after the process has exited
- Script and system tools (PowerShell, curl, mshta …) connecting to the internet are recorded too
- Files you analyze that turn out suspicious are followed: every program seen using them is recorded
- First and last time seen, filtering and HTML report. Kept for 7 days by default (1–90), can be turned off or cleared
- Recorded while WeirdFiles is running, also in the background
- Uses real-time events from Windows (ETW) for started processes, loaded DLLs, connections and opened files, so even processes that only live for milliseconds are caught. Regular checks run alongside as a backup

**Approved**
- Approve programs, DLLs and files you know are safe: they are no longer flagged, warned about or added to the history. The findings are still shown
- An approval applies to exactly that file (SHA256). If the file is replaced or updated, it is checked again
- Programs that can run any script (PowerShell, Python, Java …) are only approved together with their exact command line
- When a program is approved, its currently flagged modules can be approved at the same time (never high-risk ones)
- Programs started by an approved program, and new DLLs it loads, are still checked
- Stored in `HKEY_LOCAL_MACHINE\SOFTWARE\WeirdFiles`, which only administrators can change

## Checks

- Authenticode signature – embedded, via Windows security catalogs, and Store/MSIX packages
- Invalid, tampered, expired or untrusted signatures
- System file names in the wrong folder (e.g. `svchost.exe` outside System32)
- Names resembling system files (`svch0st.exe`, `scvhost.exe`, Cyrillic look-alike characters)
- Double extensions (`invoice.pdf.exe`), hidden Unicode characters (RLO), programs disguised as images
- Suspicious locations: Temp, Public, Recycle Bin, AppData, unusual Windows folders
- Unusual parent processes (e.g. Word or a browser starting PowerShell)
- Suspicious command lines: encoded PowerShell, downloads, Invoke-Expression, certutil/bitsadmin/mshta/regsvr32 tricks, disabling Defender, deleting shadow copies
- Autostart: Run keys, Startup folders, scheduled tasks, services
- Renamed system tools and files claiming to be from Microsoft without a Microsoft signature
- Programs still running after their file was deleted from disk

Each finding adds points (HIGH 40, MEDIUM 15, LOW 5, INFO 0) and the sum decides the color. A finding does not automatically mean something is malicious, and no findings is no guarantee – combine signature, location, parent process and VirusTotal.

## Requirements

- Windows 10/11 x64
- [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0)
- Administrator rights (requested at startup) for full visibility into all processes

## Download

A prebuilt `WeirdFiles.exe` is available under [Releases](../../releases).

## Build

```powershell
dotnet publish WeirdFiles -c Release -p:PublishSingleFile=true -o dist
```

## Settings

Settings (VirusTotal API key, geolocation, background monitor) are stored in `%APPDATA%\WeirdFiles\settings.json`, the warnings in `alerts.json` and the history in `history.json` in the same folder. The history never leaves your computer.

## License

[MIT](LICENSE)
