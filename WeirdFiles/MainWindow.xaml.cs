using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace WeirdFiles;

public partial class MainWindow : Window
{
    readonly ObservableCollection<ProcItem> _procs = new();
    readonly ICollectionView _view;
    readonly Settings _settings = Settings.Current;
    Dictionary<int, ProcItem> _map = new();
    AutoStart _auto;
    List<NetConn> _net = new();
    List<OpenFileRow> _files; int _filesPid = -1;
    List<ModRow> _dlls; int _dllsPid = -1;
    FileReport _fileReport; List<UserRow> _fileUsers; string _fileVt; string _filePath;
    bool _refreshing;

    public MainWindow()
    {
        InitializeComponent();
        ProcGrid.ItemsSource = _procs;
        _view = CollectionViewSource.GetDefaultView(_procs);
        _view.Filter = o => FilterProc((ProcItem)o);
        _view.SortDescriptions.Add(new SortDescription(nameof(ProcItem.Score), ListSortDirection.Descending));
        _view.SortDescriptions.Add(new SortDescription(nameof(ProcItem.Name), ListSortDirection.Ascending));
        VtKeyBox.Password = _settings.VirusTotalApiKey;
        GeoCheck.IsChecked = _settings.GeoLookup;
        InitMonitorTab();
        InitHistoryTab();
        SourceInitialized += OnSourceInitialized;
        Loaded += async (_, _) => await RefreshProcesses();
    }

    void SetStatus(string s) => StatusText.Text = s;
    ProcItem Selected => ProcGrid.SelectedItem as ProcItem;

    // =====================================================================
    // Drag and drop (works even when the program runs as administrator)
    // =====================================================================
    void OnSourceInitialized(object sender, EventArgs e)
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Native.ChangeWindowMessageFilterEx(hwnd, 0x0233, 1, IntPtr.Zero); // WM_DROPFILES
        Native.ChangeWindowMessageFilterEx(hwnd, 0x004A, 1, IntPtr.Zero); // WM_COPYDATA
        Native.ChangeWindowMessageFilterEx(hwnd, 0x0049, 1, IntPtr.Zero); // WM_COPYGLOBALDATA
        HwndSource.FromHwnd(hwnd)?.AddHook(WndProc);
        EnableShellDrop(hwnd);
        // WPF may register its OLE drop target a bit later – remove it again once the window is shown.
        ContentRendered += (_, _) => EnableShellDrop(hwnd);
        Dispatcher.BeginInvoke(new Action(() => EnableShellDrop(hwnd)), System.Windows.Threading.DispatcherPriority.ApplicationIdle);
    }

    /// <summary>
    /// WPF always registers an OLE drop target. Explorer then uses OLE drag and drop, which Windows
    /// blocks between normal programs and programs running as administrator. Without an OLE target
    /// Explorer falls back to WM_DROPFILES, which we let through with ChangeWindowMessageFilterEx.
    /// </summary>
    static void EnableShellDrop(IntPtr hwnd)
    {
        Native.RevokeDragDrop(hwnd);
        Native.DragAcceptFiles(hwnd, true);
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        base.OnPreviewKeyDown(e);
        // Ctrl+V with a file copied in Explorer = analyze it (fallback if drag and drop is blocked)
        if (e.Key == Key.V && Keyboard.Modifiers == ModifierKeys.Control && !(e.OriginalSource is TextBox or PasswordBox))
        {
            try
            {
                if (Clipboard.ContainsFileDropList() && Clipboard.GetFileDropList() is { Count: > 0 } files)
                {
                    _ = AnalyzeFile(files[0]);
                    e.Handled = true;
                }
            }
            catch { }
        }
    }

    IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == 0x0233)
        {
            var sb = new StringBuilder(32768);
            if (Native.DragQueryFile(wParam, 0, sb, (uint)sb.Capacity) > 0)
            {
                string f = sb.ToString();
                Dispatcher.BeginInvoke(new Action(async () => await AnalyzeFile(f)));
            }
            Native.DragFinish(wParam);
            handled = true;
        }
        return IntPtr.Zero;
    }

    // =====================================================================
    // Processes
    // =====================================================================
    async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshProcesses();

    async Task RefreshProcesses()
    {
        if (_refreshing) return;
        _refreshing = true;
        int? keepPid = Selected?.Pid;
        try
        {
            SetStatus("Reading processes, autostart and network…");
            var (list, auto, net) = await Task.Run(() =>
            {
                var l = ProcessScanner.GetAll();
                var a = AutoStart.Load();
                List<NetConn> n;
                try { n = NetScanner.GetAll(); } catch { n = new(); }
                Heuristics.EvaluateAll(l, a);
                return (l, a, n);
            });
            _auto = auto;
            _net = net;
            _map = list.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
            _procs.Clear();
            foreach (var p in list) _procs.Add(p);
            ShowNet();
            _ = LookupNet();
            BuildTree();
            Reselect(keepPid);

            SetStatus($"{list.Count} processes. Checking digital signatures…");
            await Task.Run(() =>
            {
                Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2) },
                    p => { if (!string.IsNullOrEmpty(p.Path)) p.Sig = Signature.Check(p.Path); });
                Heuristics.EvaluateAll(list, auto);
            });
            foreach (var p in list) p.Refresh();
            _view.Refresh();
            ShowNet();
            BuildTree();
            Reselect(keepPid);

            int hi = list.Count(p => p.Score >= 40), med = list.Count(p => p.Score is >= 15 and < 40);
            SetStatus($"{list.Count} processes – {hi} high risk, {med} medium risk. {net.Count} network connections. {auto.Count} autostart entries. Admin: {(IsAdmin() ? "yes" : "NO – limited visibility")}");
        }
        catch (Exception ex) { SetStatus("Error while refreshing: " + ex.Message); }
        finally { _refreshing = false; }
    }

    static bool IsAdmin()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    void Reselect(int? pid)
    {
        if (pid == null || !_map.TryGetValue(pid.Value, out var p)) { ShowDetails(Selected); return; }
        ProcGrid.SelectedItem = p;
        ShowDetails(p);
    }

    bool FilterProc(ProcItem p)
    {
        if (OnlyFlagged.IsChecked == true && p.Score < 5) return false;
        string f = FilterBox.Text.Trim();
        if (f.Length == 0) return true;
        return p.Pid.ToString() == f
               || (p.Name ?? "").Contains(f, StringComparison.OrdinalIgnoreCase)
               || (p.Path ?? "").Contains(f, StringComparison.OrdinalIgnoreCase)
               || (p.CommandLine ?? "").Contains(f, StringComparison.OrdinalIgnoreCase)
               || p.Signer.Contains(f, StringComparison.OrdinalIgnoreCase)
               || p.User.Contains(f, StringComparison.OrdinalIgnoreCase);
    }

    void Filter_Changed(object sender, RoutedEventArgs e) => _view?.Refresh();

    void ProcGrid_SelectionChanged(object sender, SelectionChangedEventArgs e) => ShowDetails(Selected);

    void ShowDetails(ProcItem p)
    {
        if (p == null) { DetailsBox.Text = ""; ProcNetGrid.ItemsSource = null; return; }
        DetailsBox.Text = BuildDetails(p);
        ProcNetGrid.ItemsSource = _net.Where(n => n.Pid == p.Pid).ToList();
        FilesGrid.ItemsSource = _filesPid == p.Pid ? _files : null;
        DllGrid.ItemsSource = _dllsPid == p.Pid ? _dlls : null;
    }

    string BuildDetails(ProcItem p)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{p.Name}   (PID {p.Pid})");
        sb.AppendLine($"RISK: {p.RiskText.ToUpper()}   (score {p.Score})");
        sb.AppendLine();
        sb.AppendLine("FINDINGS:");
        if (p.Findings.Count == 0) sb.AppendLine("  (none)");
        foreach (var f in p.Findings.OrderByDescending(f => f.Level)) sb.AppendLine("  " + f);
        sb.AppendLine();
        sb.AppendLine("PROPERTIES:");
        void L(string k, string v) => sb.AppendLine($"  {k,-14} {v}");
        L("Path", p.Path ?? "(unknown)");
        L("Command line", p.CommandLine ?? "(could not be read)");
        L("User", p.User);
        L("Started", p.StartedText);
        L("Parent", p.ParentDisplay);
        L("Signature", p.Sig == null ? "(checking…)" : $"{p.Sig.Short}  {p.Sig.Signer}  {p.Sig.Message}".Trim());

        sb.AppendLine();
        sb.AppendLine("PARENT CHAIN (who started the process):");
        var cur = p; var seen = new HashSet<int>(); int depth = 0;
        while (cur != null && seen.Add(cur.Pid))
        {
            sb.AppendLine($"  {new string(' ', depth * 2)}{(depth == 0 ? "" : "↑ ")}{cur.Name} ({cur.Pid})  [{cur.RiskText}]  {cur.Path}");
            cur = cur.ParentAlive && _map.TryGetValue(cur.ParentPid, out var par) ? par : null;
            depth++;
        }
        if (cur == null && depth > 0)
        {
            var last = _map.Values.FirstOrDefault(x => seen.Contains(x.Pid) && !x.ParentAlive);
            if (last != null && last.ParentPid != 0) sb.AppendLine($"  {new string(' ', depth * 2)}↑ (process {last.ParentPid} has exited)");
        }

        var kids = _map.Values.Where(x => x.ParentAlive && x.ParentPid == p.Pid && x.Pid != p.Pid).ToList();
        sb.AppendLine();
        sb.AppendLine($"CHILD PROCESSES ({kids.Count}):");
        foreach (var k in kids) sb.AppendLine($"  {k.Name} ({k.Pid})  [{k.RiskText}]");

        var net = _net.Where(n => n.Pid == p.Pid).ToList();
        sb.AppendLine();
        sb.AppendLine($"NETWORK ({net.Count} connections/ports, see the Network tab):");
        foreach (var n in net.Where(n => n.State == "ESTABLISHED").Take(15))
        {
            string extra = string.Join("  ", new[] { n.RemoteHost, n.Country, n.Org }.Where(s => !string.IsNullOrEmpty(s)));
            sb.AppendLine($"  {n.Proto} {n.Local} → {n.Remote}" + (extra.Length > 0 ? "   " + extra : ""));
        }
        foreach (var n in net.Where(n => n.State == "LISTEN").Take(10)) sb.AppendLine($"  {n.Proto} listening on {n.Local}");
        return sb.ToString();
    }

    async void OpenFiles_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        SetStatus($"Reading open files for {p.Name} ({p.Pid})…");
        try
        {
            var files = await Task.Run(() => HandleScanner.Scan(p.Pid));
            _files = files; _filesPid = p.Pid;
            FilesGrid.ItemsSource = files;
            FilesTab.IsSelected = true;
            SetStatus($"{files.Count} open files in {p.Name} ({p.Pid}).");
        }
        catch (Exception ex) { SetStatus("Error: " + ex.Message); }
    }

    async void Dlls_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        SetStatus($"Reading and checking DLLs for {p.Name} ({p.Pid})…");
        try
        {
            var rows = await Task.Run(() => ModuleScanner.Scan(p.Pid));
            if (_settings.KeepHistory) App.Current.History.AddDllCheck(p, rows);
            _dlls = rows; _dllsPid = p.Pid;
            DllGrid.ItemsSource = rows;
            DllTab.IsSelected = true;
            SetStatus($"{rows.Count} modules in {p.Name} – {rows.Count(r => r.Score >= 15)} flagged, {rows.Count(r => r.Sig?.State != SigState.Valid)} without a valid signature.");
        }
        catch (Exception ex) { SetStatus($"Could not read DLLs for {p.Name}: {ex.Message}"); }
    }

    async void AnalyzeProcFile_Click(object sender, RoutedEventArgs e)
    {
        if (Selected?.Path is { } path) await AnalyzeFile(path);
    }

    async void ProcVt_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p || string.IsNullOrEmpty(p.Path)) return;
        SetStatus("Querying VirusTotal…");
        string res = await VtLookup(p.Path);
        SetStatus("VirusTotal response received.");
        DetailsBox.Text = BuildDetails(p) + "\nVIRUSTOTAL:\n" + res;
        MessageBox.Show(this, res, "VirusTotal – " + p.Name);
    }

    void ProcLocation_Click(object sender, RoutedEventArgs e) => ShowInExplorer(Selected?.Path);

    async void Kill_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        if (MessageBox.Show(this, $"Kill {p.Name} (PID {p.Pid})?\n\nUnsaved work in the program will be lost. Killing system processes can crash Windows.",
                "Kill process", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            using var pr = Process.GetProcessById(p.Pid);
            pr.Kill();
            pr.WaitForExit(3000);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not kill"); }
        await RefreshProcesses();
    }

    void ExportProc_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        var file = AskSave($"process_{p.Name}_{p.Pid}");
        if (file == null) return;
        var sections = new List<(string, string)> { ("Details", DetailsBox.Text) };
        if (_filesPid == p.Pid && _files != null)
            sections.Add(($"Open files ({_files.Count})", string.Join("\n", _files.Select(f => f.Path))));
        if (_dllsPid == p.Pid && _dlls != null)
            sections.Add(($"DLLs ({_dlls.Count})", string.Join("\n", _dlls.Select(d => $"[{d.RiskText}] {d.Path}  |  {d.SigText} {d.Signer}  |  {d.FlagsText}"))));
        var net = _net.Where(n => n.Pid == p.Pid).ToList();
        if (net.Count > 0) sections.Add(("Network", string.Join("\n", net.Select(n => $"{n.Proto} {n.Local} → {n.Remote} {n.State}"))));
        Report.SaveSections(file, $"{p.Name} ({p.Pid})", sections);
        OpenFile(file);
    }

    void ExportList_Click(object sender, RoutedEventArgs e)
    {
        var file = AskSave("processes");
        if (file == null) return;
        Report.SaveProcessTable(file, _procs.OrderByDescending(p => p.Score).ThenBy(p => p.Name));
        OpenFile(file);
    }

    void FilesGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FilesGrid.SelectedItem is OpenFileRow r) _ = AnalyzeFile(r.Path);
    }

    void DllGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (DllGrid.SelectedItem is ModRow r) _ = AnalyzeFile(r.Path);
    }

    void SelectProcess(int pid)
    {
        if (!_map.TryGetValue(pid, out var p)) { SetStatus($"Process {pid} is not in the list (refresh?)."); return; }
        if (!FilterProc(p)) { FilterBox.Text = ""; OnlyFlagged.IsChecked = false; _view.Refresh(); }
        ProcTab.IsSelected = true;
        ProcGrid.SelectedItem = p;
        ProcGrid.ScrollIntoView(p);
    }

    // =====================================================================
    // Process tree
    // =====================================================================
    void BuildTree()
    {
        ProcTree.Items.Clear();
        var children = _map.Values.Where(p => p.ParentAlive && p.ParentPid != p.Pid).ToLookup(p => p.ParentPid);
        foreach (var root in _map.Values.Where(p => !p.ParentAlive || p.ParentPid == p.Pid).OrderBy(p => p.Pid))
            ProcTree.Items.Add(Node(root, children, 0));
    }

    static readonly Brush HighBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0x00, 0x00));
    static readonly Brush MedBrush = new SolidColorBrush(Color.FromRgb(0xC0, 0x60, 0x00));
    static readonly Brush LowBrush = new SolidColorBrush(Color.FromRgb(0x8A, 0x74, 0x00));

    static Brush RiskBrush(int score) => score >= 40 ? HighBrush : score >= 15 ? MedBrush : score >= 5 ? LowBrush : Brushes.Black;

    TreeViewItem Node(ProcItem p, ILookup<int, ProcItem> ch, int depth)
    {
        var item = new TreeViewItem
        {
            Header = $"{p.Name} ({p.Pid})  [{p.RiskText}]  {p.Signer}",
            Tag = p,
            IsExpanded = true,
            Foreground = RiskBrush(p.Score),
            FontWeight = p.Score >= 15 ? FontWeights.Bold : FontWeights.Normal
        };
        if (depth < 64)
            foreach (var c in ch[p.Pid].OrderBy(c => c.Pid)) item.Items.Add(Node(c, ch, depth + 1));
        return item;
    }

    void ProcTree_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (ProcTree.SelectedItem is TreeViewItem { Tag: ProcItem p }) { SelectProcess(p.Pid); e.Handled = true; }
    }

    // =====================================================================
    // Network
    // =====================================================================
    async void RefreshNet_Click(object sender, RoutedEventArgs e)
    {
        _net = await Task.Run(() => { try { return NetScanner.GetAll(); } catch { return new List<NetConn>(); } });
        ShowNet();
        SetStatus($"{_net.Count} network connections.");
        await LookupNet();
    }

    bool _lookingUp;

    /// <summary>Looks up domain names (and country if enabled) for the remote addresses in the background.</summary>
    async Task LookupNet()
    {
        if (_lookingUp) return;
        _lookingUp = true;
        try
        {
            var ips = _net.Where(n => !string.IsNullOrEmpty(n.Remote)).Select(n => n.RemoteIp).Distinct().ToList();
            await IpInfo.ResolveHosts(ips);
            ShowNet();
            if (_settings.GeoLookup)
            {
                string err = await IpInfo.ResolveGeo(ips);
                ShowNet();
                if (err != null) SetStatus(err);
            }
        }
        finally { _lookingUp = false; }
    }

    async void GeoCheck_Click(object sender, RoutedEventArgs e)
    {
        _settings.GeoLookup = GeoCheck.IsChecked == true;
        try { _settings.Save(); } catch { }
        if (_settings.GeoLookup) await LookupNet();
        else ShowNet();
    }

    void NetFilter_Changed(object sender, RoutedEventArgs e) => ShowNet();

    static bool IsLocal(string ip) =>
        string.IsNullOrEmpty(ip) || ip is "0.0.0.0" or "::" or "127.0.0.1" or "::1" || ip.StartsWith("127.");

    void ShowNet()
    {
        if (NetGrid == null) return;
        foreach (var n in _net)
        {
            if (_map.TryGetValue(n.Pid, out var p)) { n.ProcName = p.Name; n.RiskText = p.RiskText; }
            else n.ProcName ??= n.Pid == 0 ? "System Idle" : "?";
        }
        string f = NetFilterBox.Text.Trim();
        IEnumerable<NetConn> q = _net;
        q = NetMode.SelectedIndex switch
        {
            0 => q.Where(n => n.Direction == "Out" && n.IsExternal),
            1 => q.Where(n => n.Direction is "Out" or "In" && n.IsExternal),
            2 => q.Where(n => n.Direction == "In" && n.IsExternal),
            3 => q.Where(n => n.Direction == "Listening"),
            _ => q
        };
        if (f.Length > 0)
            q = q.Where(n => (n.ProcName ?? "").Contains(f, StringComparison.OrdinalIgnoreCase) || n.Pid.ToString() == f ||
                             n.Local.Contains(f) || (n.Remote ?? "").Contains(f) ||
                             n.RemoteHost.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                             n.Country.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                             n.Org.Contains(f, StringComparison.OrdinalIgnoreCase));
        NetGrid.ItemsSource = q.OrderByDescending(n => _map.TryGetValue(n.Pid, out var p) ? p.Score : 0).ThenBy(n => n.ProcName).ToList();
        if (Selected is { } sel)
        {
            ProcNetGrid.ItemsSource = _net.Where(n => n.Pid == sel.Pid).ToList();
            if (DetailTabs.SelectedIndex == 0) DetailsBox.Text = BuildDetails(sel);
        }
    }

    void NetGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (NetGrid.SelectedItem is NetConn n) SelectProcess(n.Pid);
    }

    // =====================================================================
    // File analysis
    // =====================================================================
    async Task AnalyzeFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        path = path.Trim().Trim('"');
        FileTab.IsSelected = true;
        FilePathBox.Text = path;
        _filePath = path;
        _fileReport = null; _fileUsers = null; _fileVt = null;
        FileUsersGrid.ItemsSource = null;

        if (File.Exists(path))
        {
            FileReportBox.Text = "Analyzing " + path + " …";
            SetStatus("Analyzing file…");
            try
            {
                var auto = _auto;
                var rep = await Task.Run(() => FileAnalyzer.Analyze(path, auto ?? AutoStart.Load()));
                if (_settings.KeepHistory) App.Current.History.AddFileCheck(Path.GetFullPath(path), rep.Score, Scoring.Flags(rep.Findings));
                if (_filePath != path) return;
                _fileReport = rep;
                FileReportBox.Text = rep.ToText();
            }
            catch (Exception ex) { FileReportBox.Text = "Analysis error: " + ex.Message; }
        }
        else if (Directory.Exists(path))
        {
            FileReportBox.Text = $"Folder: {path}\n\nShowing below which processes have files open in the folder (or subfolders).";
        }
        else
        {
            FileReportBox.Text = "The file or folder does not exist: " + path;
            return;
        }
        await FindFileUsers(path);
    }

    async Task FindFileUsers(string path)
    {
        FileUsersHeader.Text = "Searching for processes using the file (scanning all open handles)…";
        SetStatus("Searching for processes using the file…");
        try
        {
            var users = await Task.Run(() => HandleScanner.FindUsers(path));
            if (_filePath != path) return;
            _fileUsers = users;
            FileUsersGrid.ItemsSource = users;
            FileUsersHeader.Text = users.Count == 0
                ? "No process is using the file right now."
                : $"{users.Select(u => u.Pid).Distinct().Count()} process(es) using the file:";
            SetStatus("Done.");
        }
        catch (Exception ex) { FileUsersHeader.Text = "Error: " + ex.Message; }
    }

    async void AnalyzePath_Click(object sender, RoutedEventArgs e) => await AnalyzeFile(FilePathBox.Text);

    async void FilePathBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) await AnalyzeFile(FilePathBox.Text);
    }

    async void BrowseFile_Click(object sender, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Title = "Choose a file to investigate", Filter = "All files (*.*)|*.*", DereferenceLinks = false };
        if (d.ShowDialog(this) == true) await AnalyzeFile(d.FileName);
    }

    async void BrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Choose folder" };
        if (d.ShowDialog(this) == true) await AnalyzeFile(d.FolderName);
    }

    async void FileVt_Click(object sender, RoutedEventArgs e)
    {
        if (_filePath == null || !File.Exists(_filePath)) return;
        SetStatus("Querying VirusTotal…");
        _fileVt = await VtLookup(_filePath);
        SetStatus("VirusTotal response received.");
        if (_fileReport != null) FileReportBox.Text = _fileReport.ToText() + "\nVIRUSTOTAL:\n" + _fileVt;
        MessageBox.Show(this, _fileVt, "VirusTotal – " + Path.GetFileName(_filePath));
    }

    void FileLocation_Click(object sender, RoutedEventArgs e) => ShowInExplorer(_filePath);

    async void FileUsersAgain_Click(object sender, RoutedEventArgs e)
    {
        if (_filePath != null) await FindFileUsers(_filePath);
    }

    void FileUsersGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (FileUsersGrid.SelectedItem is UserRow r && r.Pid > 0) SelectProcess(r.Pid);
    }

    void ExportFile_Click(object sender, RoutedEventArgs e)
    {
        if (_filePath == null) return;
        var file = AskSave("file_" + Path.GetFileName(_filePath));
        if (file == null) return;
        var sections = new List<(string, string)> { ("Analysis", _fileReport?.ToText() ?? FileReportBox.Text) };
        if (_fileUsers != null)
            sections.Add(("Processes using the file", _fileUsers.Count == 0 ? "(none)" :
                string.Join("\n", _fileUsers.Select(u => $"{u.Pid,6}  {u.Name,-25} {u.How,-30} {u.Detail}"))));
        if (_fileVt != null) sections.Add(("VirusTotal", _fileVt));
        Report.SaveSections(file, Path.GetFileName(_filePath), sections);
        OpenFile(file);
    }

    // =====================================================================
    // Background monitor
    // =====================================================================
    bool _initMonitor;

    void InitMonitorTab()
    {
        _initMonitor = true;
        BackgroundCheck.IsChecked = _settings.Monitor;
        AlertMediumCheck.IsChecked = _settings.AlertMedium;
        bool task = false;
        try { task = StartupTask.Exists(); } catch { }
        StartupCheck.IsChecked = task;
        StartupCheck.IsEnabled = _settings.Monitor;
        var sec = _settings.MonitorIntervalSeconds.ToString();
        IntervalBox.SelectedItem = IntervalBox.Items.Cast<ComboBoxItem>().FirstOrDefault(i => (string)i.Content == sec) ?? IntervalBox.Items[2];
        UpdateMonitorStatus(_settings.Monitor);
        ShowAlerts();
        _initMonitor = false;
    }

    public void UpdateMonitorStatus(bool running)
    {
        MonitorStatus.Text = !_settings.Monitor ? "Background monitoring is off."
            : running ? $"Monitoring is running – new processes are checked as they start, and all processes every {_settings.MonitorIntervalSeconds} seconds."
            : "Monitoring is paused (resume from the tray icon menu).";
        MonitorStatus.Foreground = _settings.Monitor && running ? Brushes.DarkGreen : Brushes.DimGray;
    }

    public void ShowAlerts() => AlertGrid.ItemsSource = AlertStore.Snapshot();

    void BackgroundCheck_Click(object sender, RoutedEventArgs e)
    {
        bool on = BackgroundCheck.IsChecked == true;
        App.Current.SetBackground(on);
        StartupCheck.IsEnabled = on;
        if (!on && StartupCheck.IsChecked == true)
        {
            // Starting with Windows only makes sense in background mode.
            try { StartupTask.Remove(); StartupCheck.IsChecked = false; }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Start with Windows"); }
        }
        UpdateMonitorStatus(on);
        SetStatus(on ? "Background monitoring enabled. Closing the window keeps WeirdFiles in the notification area."
                     : "Background monitoring disabled. WeirdFiles exits when the window is closed.");
    }

    void StartupCheck_Click(object sender, RoutedEventArgs e)
    {
        bool on = StartupCheck.IsChecked == true;
        try
        {
            if (on) StartupTask.Create(); else StartupTask.Remove();
            SetStatus(on ? "WeirdFiles will start in the background when you log on to Windows." : "WeirdFiles will no longer start with Windows.");
        }
        catch (Exception ex)
        {
            StartupCheck.IsChecked = !on;
            MessageBox.Show(this, ex.Message, "Start with Windows");
        }
    }

    void AlertMediumCheck_Click(object sender, RoutedEventArgs e)
    {
        _settings.AlertMedium = AlertMediumCheck.IsChecked == true;
        try { _settings.Save(); } catch { }
    }

    void IntervalBox_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_initMonitor || IntervalBox.SelectedItem is not ComboBoxItem { Content: string v }) return;
        _settings.MonitorIntervalSeconds = int.Parse(v);
        try { _settings.Save(); } catch { }
        if (_settings.Monitor) { App.Current.SetBackground(false); App.Current.SetBackground(true); }
    }

    void ClearAlerts_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Forget all warnings? Programs you have already been warned about will be warned about again if they are still risky.",
                "Forget warnings", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        AlertStore.Clear();
        ShowAlerts();
    }

    async void AlertGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (AlertGrid.SelectedItem is Alert a) await ShowProcessFresh(a.Pid);
    }

    /// <summary>Brings the window back from the tray, optionally showing a specific process.</summary>
    public async void ShowFromTray(int? pid)
    {
        if (!IsVisible) Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        if (pid != null) await ShowProcessFresh(pid.Value);
    }

    async Task ShowProcessFresh(int pid)
    {
        while (_refreshing) await Task.Delay(200);
        if (!_map.ContainsKey(pid)) await RefreshProcesses();
        while (_refreshing) await Task.Delay(200);
        SelectProcess(pid);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (App.Current.HideInsteadOfClose())
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        base.OnClosed(e);
        App.Current.ExitApp();
    }

    // =====================================================================
    // History
    // =====================================================================
    bool _initHistory;

    void InitHistoryTab()
    {
        _initHistory = true;
        HistoryCheck.IsChecked = _settings.KeepHistory;
        string days = _settings.HistoryDays.ToString();
        HistoryDaysBox.SelectedItem = HistoryDaysBox.Items.Cast<ComboBoxItem>().FirstOrDefault(i => (string)i.Content == days) ?? HistoryDaysBox.Items[1];
        _initHistory = false;
    }

    List<HistoryEntry> FilteredHistory()
    {
        string cat = HistoryType.SelectedIndex > 0 ? (string)((ComboBoxItem)HistoryType.SelectedItem).Content : null;
        string f = HistoryFilterBox.Text.Trim();
        bool Has(string s) => (s ?? "").Contains(f, StringComparison.OrdinalIgnoreCase);
        return HistoryStore.Default.Snapshot().Where(h => !h.IsApproved && (cat == null || h.Category == cat) &&
            (f.Length == 0 || h.PidText == f || Has(h.ProcName) || Has(h.Subject) || Has(h.Details))).ToList();
    }

    void ShowHistory()
    {
        if (HistoryGrid == null) return;
        var rows = FilteredHistory();
        HistoryGrid.ItemsSource = rows;
        HistoryCount.Text = $"{rows.Count} entries";
        var rt = App.Current.Realtime;
        long lost = rt?.Running == true && rt.Error == "" ? KernelEvents.LostEvents() : 0;
        RealtimeStatus.Text = rt?.Running != true ? "Real-time events: off"
            : rt.Error != "" ? $"Real-time events: not available ({rt.Error}) – only regular checks"
            : lost > 0 ? $"Real-time events: on ({lost} lost because the computer was busy)" : "Real-time events: on";
    }

    void MainTabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.OriginalSource != MainTabs) return;
        if (HistoryTab?.IsSelected == true) ShowHistory();
        if (ApprovedTab?.IsSelected == true) ApprovedGrid.ItemsSource = Approvals.All();
    }

    void HistoryFilter_Changed(object sender, RoutedEventArgs e) => ShowHistory();

    void HistoryCheck_Click(object sender, RoutedEventArgs e)
    {
        _settings.KeepHistory = HistoryCheck.IsChecked == true;
        try { _settings.Save(); } catch { }
        if (_settings.KeepHistory) App.Current.History.Start(); else App.Current.History.Stop();
        App.Current.UpdateRealtime();
        SetStatus(_settings.KeepHistory ? "History is being recorded." : "History is no longer recorded. Existing entries are kept until you clear them.");
    }

    void HistoryDays_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_initHistory || HistoryDaysBox.SelectedItem is not ComboBoxItem { Content: string v }) return;
        _settings.HistoryDays = int.Parse(v);
        try { _settings.Save(); } catch { }
    }

    void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Delete the whole history? This cannot be undone.", "Clear history",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        HistoryStore.Default.Clear();
        ShowHistory();
    }

    void ExportHistory_Click(object sender, RoutedEventArgs e)
    {
        if (AskSave("history") is not { } file) return;
        Report.SaveHistory(file, FilteredHistory());
        OpenFile(file);
    }

    async void HistoryGrid_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (HistoryGrid.SelectedItem is HistoryEntry { FilePath: { Length: > 0 } path }) await AnalyzeFile(path);
    }

    // =====================================================================
    // Approved files
    // =====================================================================
    async void ProcApprove_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        if (string.IsNullOrEmpty(p.Path)) { SetStatus($"The path of {p.Name} is unknown, so it cannot be approved."); return; }
        await ToggleApproval(p.Path, p.CommandLine, p.Findings);
    }

    async void DllApprove_Click(object sender, RoutedEventArgs e)
    {
        if (DllGrid.SelectedItem is ModRow { Path: not null } m) await ToggleApproval(m.Path, null, m.Findings);
    }

    async void FileApprove_Click(object sender, RoutedEventArgs e)
    {
        if (_fileReport is not { } r) { SetStatus("Analyze a file first."); return; }
        string path = System.IO.Path.GetFullPath(r.Path);
        await ToggleApproval(path, null, r.Findings);
        await AnalyzeFile(path);
    }

    async void HistoryApprove_Click(object sender, RoutedEventArgs e)
    {
        if (HistoryGrid.SelectedItem is not HistoryEntry h) return;
        // For a file opened by a suspicious process, the process is what was flagged.
        string path = h.Category == HistoryEntry.FileUse && h.Details.StartsWith(HistoryEntry.OpenedBy) ? h.ProgramPath : h.FilePath;
        if (string.IsNullOrEmpty(path)) { SetStatus("The path is unknown, so it cannot be approved."); return; }
        await ToggleApproval(path, null, null, h.Details);
    }

    async void AlertApprove_Click(object sender, RoutedEventArgs e)
    {
        if (AlertGrid.SelectedItem is Alert { Path.Length: > 0 } a) await ToggleApproval(a.Path, null, null, a.Flags);
    }

    async Task ToggleApproval(string path, string commandLine, List<Finding> findings, string flags = null)
    {
        string name = System.IO.Path.GetFileName(path);
        try
        {
            if (Approvals.Find(path, commandLine) is { } existing)
            {
                if (MessageBox.Show(this, $"{name} is approved. Remove the approval, so that it is checked again?\n\n{path}", "Remove approval",
                        MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
                Approvals.Remove(existing);
                SetStatus($"{name} is no longer approved.");
            }
            else
            {
                bool cmd = Approvals.NeedsCommandLine(path);
                if (cmd && string.IsNullOrWhiteSpace(commandLine))
                {
                    MessageBox.Show(this, $"{name} can run any script, so approving it as a whole would let malware through.\n\nSelect the running process in the Processes tab instead. Then only that exact command line is approved.",
                        "Cannot approve", MessageBoxButton.OK, MessageBoxImage.Information);
                    return;
                }
                string why = findings?.Count > 0 ? string.Join("\n", findings.OrderByDescending(f => f.Level).Take(8).Select(f => "• " + f)) : flags;
                string shownCmd = commandLine?.Length > 400 ? commandLine[..400] + "…" : commandLine;
                if (MessageBox.Show(this, $"Approve {name}?\n\n{path}\n" + (cmd ? $"\nOnly with this command line:\n{shownCmd}\n" : "") +
                        (string.IsNullOrEmpty(why) ? "" : $"\nFindings that will be ignored:\n{why}\n") +
                        "\nOnly do this if you know the file is safe. It is checked again if the file changes, for example after an update.",
                        "Approve", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
                await Task.Run(() => Approvals.Add(path, commandLine));
                SetStatus($"{name} is approved. Checking its modules…");
                if (!cmd && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    var (medium, high) = await Task.Run(() => { ProcessSnapshot.EnsureLoaded(); return Approvals.FlaggedModules(path, HistoryStore.Default); });
                    string List(List<string> l) => string.Join("\n", l.Take(12).Select(f => "• " + f)) + (l.Count > 12 ? $"\n… and {l.Count - 12} more" : "");
                    if (medium.Count > 0 && MessageBox.Show(this, $"{name} also uses {medium.Count} flagged modules (DLLs). Approve them too?\n\n{List(medium)}" +
                            (high.Count > 0 ? $"\n\nNot included, because they are high risk and should be checked one by one:\n{List(high)}" : ""),
                            "Approve modules", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
                        await Task.Run(() => Approvals.AddModules(medium));
                }
                SetStatus($"{name} is approved.");
            }
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not change the approval"); return; }
        await ApprovalsChanged();
    }

    async void RemoveApproval_Click(object sender, RoutedEventArgs e)
    {
        var selected = ApprovedGrid.SelectedItems.OfType<Approval>().ToList();
        if (selected.Count == 0) return;
        try { foreach (var a in selected) Approvals.Remove(a); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not remove the approval"); return; }
        await ApprovalsChanged();
    }

    async Task ApprovalsChanged()
    {
        ApprovedGrid.ItemsSource = Approvals.All();
        ShowHistory();
        if (_dlls != null)
        {
            foreach (var m in _dlls) Approvals.Update(m);
            DllGrid.Items.Refresh();
        }
        await RefreshProcesses();
    }

    // =====================================================================
    // Settings and helpers
    // =====================================================================
    void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        _settings.VirusTotalApiKey = VtKeyBox.Password.Trim();
        try { _settings.Save(); SetStatus("Settings saved."); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not save"); }
    }

    async Task<string> VtLookup(string path)
    {
        try
        {
            string h = await Task.Run(() => Hashes.Sha256(path));
            return $"SHA256: {h}\n\n" + await VirusTotal.Lookup(h, _settings.VirusTotalApiKey);
        }
        catch (Exception ex) { return "VirusTotal lookup error: " + ex.Message; }
    }

    static void ShowInExplorer(string path)
    {
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            if (File.Exists(path)) Process.Start("explorer.exe", $"/select,\"{path}\"");
            else if (Directory.Exists(path)) Process.Start("explorer.exe", $"\"{path}\"");
        }
        catch { }
    }

    static void OpenFile(string file)
    {
        try { Process.Start(new ProcessStartInfo(file) { UseShellExecute = true }); } catch { }
    }

    string AskSave(string name)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) name = name.Replace(c, '_');
        var d = new SaveFileDialog
        {
            Title = "Save report",
            FileName = $"WeirdFiles_{name}_{DateTime.Now:yyyyMMdd_HHmm}.html",
            Filter = "HTML report (*.html)|*.html"
        };
        return d.ShowDialog(this) == true ? d.FileName : null;
    }
}
