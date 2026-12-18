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
    readonly Settings _settings = Settings.Load();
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
        SourceInitialized += OnSourceInitialized;
        Loaded += async (_, _) => await RefreshProcesses();
    }

    void SetStatus(string s) => StatusText.Text = s;
    ProcItem Selected => ProcGrid.SelectedItem as ProcItem;

    // =====================================================================
    // Dra-och-släpp (fungerar även när programmet körs som administratör)
    // =====================================================================
    void OnSourceInitialized(object sender, EventArgs e)
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Native.ChangeWindowMessageFilterEx(hwnd, 0x0233, 1, IntPtr.Zero); // WM_DROPFILES
        Native.ChangeWindowMessageFilterEx(hwnd, 0x004A, 1, IntPtr.Zero); // WM_COPYDATA
        Native.ChangeWindowMessageFilterEx(hwnd, 0x0049, 1, IntPtr.Zero); // WM_COPYGLOBALDATA
        HwndSource.FromHwnd(hwnd)?.AddHook(WndProc);
        EnableShellDrop(hwnd);
        // WPF kan registrera sitt OLE-droppmål lite senare – ta bort det igen när fönstret visats.
        ContentRendered += (_, _) => EnableShellDrop(hwnd);
        Dispatcher.BeginInvoke(new Action(() => EnableShellDrop(hwnd)), System.Windows.Threading.DispatcherPriority.ApplicationIdle);
    }

    /// <summary>
    /// WPF registrerar alltid ett OLE-droppmål. Utforskaren använder då OLE-dra-och-släpp, som Windows
    /// blockerar mellan vanliga program och program som körs som administratör. Utan OLE-mål faller
    /// Utforskaren tillbaka på WM_DROPFILES, som vi släpper igenom med ChangeWindowMessageFilterEx.
    /// </summary>
    static void EnableShellDrop(IntPtr hwnd)
    {
        Native.RevokeDragDrop(hwnd);
        Native.DragAcceptFiles(hwnd, true);
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        base.OnPreviewKeyDown(e);
        // Ctrl+V med en fil kopierad i Utforskaren = analysera den (reserv om dra-och-släpp blockeras)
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
    // Processer
    // =====================================================================
    async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshProcesses();

    async Task RefreshProcesses()
    {
        if (_refreshing) return;
        _refreshing = true;
        int? keepPid = Selected?.Pid;
        try
        {
            SetStatus("Läser processer, autostart och nätverk…");
            var (list, auto, net) = await Task.Run(() =>
            {
                var l = ProcessScanner.GetAll();
                var a = AutoStart.Load();
                List<NetConn> n;
                try { n = NetScanner.GetAll(); } catch { n = new(); }
                Evaluate(l, a);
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

            SetStatus($"{list.Count} processer. Kontrollerar digitala signaturer…");
            await Task.Run(() =>
            {
                Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2) },
                    p => { if (!string.IsNullOrEmpty(p.Path)) p.Sig = Signature.Check(p.Path); });
                Evaluate(list, auto);
            });
            foreach (var p in list) p.Refresh();
            _view.Refresh();
            ShowNet();
            BuildTree();
            Reselect(keepPid);

            int hi = list.Count(p => p.Score >= 40), med = list.Count(p => p.Score is >= 15 and < 40);
            SetStatus($"{list.Count} processer – {hi} hög risk, {med} medelrisk. {net.Count} nätverksanslutningar. {auto.Count} autostart-poster. Admin: {(IsAdmin() ? "ja" : "NEJ – begränsad insyn")}");
        }
        catch (Exception ex) { SetStatus("Fel vid uppdatering: " + ex.Message); }
        finally { _refreshing = false; }
    }

    static bool IsAdmin()
    {
        using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    static void Evaluate(List<ProcItem> list, AutoStart auto)
    {
        var map = list.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var counts = list.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        foreach (var p in list)
        {
            List<Finding> f;
            try { f = Heuristics.EvaluateProcess(p, map, auto, counts); }
            catch (Exception ex) { f = new List<Finding> { new(Risk.Info, "Analysfel: " + ex.Message) }; }
            p.Findings = f;
            p.Score = Scoring.Score(f);
        }
        // Andra passet: barn till högriskprocesser
        foreach (var p in list)
        {
            if (p.ParentAlive && map.TryGetValue(p.ParentPid, out var parent) && parent.Score >= 40 && parent.Pid > 4)
            {
                var f = new List<Finding>(p.Findings) { new(Risk.Medium, $"Startad av högriskprocessen {parent.Name} ({parent.Pid})") };
                p.Findings = f;
                p.Score = Scoring.Score(f);
            }
        }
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
        sb.AppendLine($"RISK: {p.RiskText.ToUpper()}   (poäng {p.Score})");
        sb.AppendLine();
        sb.AppendLine("FYND:");
        if (p.Findings.Count == 0) sb.AppendLine("  (inga)");
        foreach (var f in p.Findings.OrderByDescending(f => f.Level)) sb.AppendLine("  " + f);
        sb.AppendLine();
        sb.AppendLine("EGENSKAPER:");
        void L(string k, string v) => sb.AppendLine($"  {k,-14} {v}");
        L("Sökväg", p.Path ?? "(okänd)");
        L("Kommandorad", p.CommandLine ?? "(kunde inte läsas)");
        L("Användare", p.User);
        L("Startad", p.StartedText);
        L("Förälder", p.ParentDisplay);
        L("Signatur", p.Sig == null ? "(kontrolleras…)" : $"{p.Sig.Short}  {p.Sig.Signer}  {p.Sig.Message}".Trim());

        sb.AppendLine();
        sb.AppendLine("FÖRÄLDRAKEDJA (vem startade processen):");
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
            if (last != null && last.ParentPid != 0) sb.AppendLine($"  {new string(' ', depth * 2)}↑ (process {last.ParentPid} har avslutats)");
        }

        var kids = _map.Values.Where(x => x.ParentAlive && x.ParentPid == p.Pid && x.Pid != p.Pid).ToList();
        sb.AppendLine();
        sb.AppendLine($"BARNPROCESSER ({kids.Count}):");
        foreach (var k in kids) sb.AppendLine($"  {k.Name} ({k.Pid})  [{k.RiskText}]");

        var net = _net.Where(n => n.Pid == p.Pid).ToList();
        sb.AppendLine();
        sb.AppendLine($"NÄTVERK ({net.Count} anslutningar/portar, se fliken Nätverk):");
        foreach (var n in net.Where(n => n.State == "ESTABLISHED").Take(15))
        {
            string extra = string.Join("  ", new[] { n.RemoteHost, n.Country, n.Org }.Where(s => !string.IsNullOrEmpty(s)));
            sb.AppendLine($"  {n.Proto} {n.Local} → {n.Remote}" + (extra.Length > 0 ? "   " + extra : ""));
        }
        foreach (var n in net.Where(n => n.State == "LISTEN").Take(10)) sb.AppendLine($"  {n.Proto} lyssnar på {n.Local}");
        return sb.ToString();
    }

    async void OpenFiles_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        SetStatus($"Läser öppna filer för {p.Name} ({p.Pid})…");
        try
        {
            var files = await Task.Run(() => HandleScanner.Scan(p.Pid));
            _files = files; _filesPid = p.Pid;
            FilesGrid.ItemsSource = files;
            FilesTab.IsSelected = true;
            SetStatus($"{files.Count} öppna filer i {p.Name} ({p.Pid}).");
        }
        catch (Exception ex) { SetStatus("Fel: " + ex.Message); }
    }

    async void Dlls_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        SetStatus($"Läser och kontrollerar DLL:er för {p.Name} ({p.Pid})…");
        try
        {
            var rows = await Task.Run(() =>
            {
                var list = new List<ModRow>();
                using (var pr = Process.GetProcessById(p.Pid))
                    foreach (ProcessModule m in pr.Modules)
                    {
                        list.Add(new ModRow { Name = m.ModuleName, Path = m.FileName });
                        m.Dispose();
                    }
                Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2) }, r =>
                {
                    r.Sig = Signature.Check(r.Path);
                    r.Findings = Heuristics.EvaluateModule(r.Path, r.Sig);
                    r.Score = Scoring.Score(r.Findings);
                });
                return list.OrderByDescending(r => r.Score).ThenBy(r => r.Name).ToList();
            });
            _dlls = rows; _dllsPid = p.Pid;
            DllGrid.ItemsSource = rows;
            DllTab.IsSelected = true;
            SetStatus($"{rows.Count} moduler i {p.Name} – {rows.Count(r => r.Score >= 15)} flaggade, {rows.Count(r => r.Sig?.State != SigState.Valid)} utan giltig signatur.");
        }
        catch (Exception ex) { SetStatus($"Kunde inte läsa DLL:er för {p.Name}: {ex.Message}"); }
    }

    async void AnalyzeProcFile_Click(object sender, RoutedEventArgs e)
    {
        if (Selected?.Path is { } path) await AnalyzeFile(path);
    }

    async void ProcVt_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p || string.IsNullOrEmpty(p.Path)) return;
        SetStatus("Frågar VirusTotal…");
        string res = await VtLookup(p.Path);
        SetStatus("VirusTotal-svar mottaget.");
        DetailsBox.Text = BuildDetails(p) + "\nVIRUSTOTAL:\n" + res;
        MessageBox.Show(this, res, "VirusTotal – " + p.Name);
    }

    void ProcLocation_Click(object sender, RoutedEventArgs e) => ShowInExplorer(Selected?.Path);

    async void Kill_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        if (MessageBox.Show(this, $"Avsluta {p.Name} (PID {p.Pid})?\n\nOsparat arbete i programmet går förlorat. Att avsluta systemprocesser kan krascha Windows.",
                "Avsluta process", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            using var pr = Process.GetProcessById(p.Pid);
            pr.Kill();
            pr.WaitForExit(3000);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Kunde inte avsluta"); }
        await RefreshProcesses();
    }

    void ExportProc_Click(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } p) return;
        var file = AskSave($"process_{p.Name}_{p.Pid}");
        if (file == null) return;
        var sections = new List<(string, string)> { ("Detaljer", DetailsBox.Text) };
        if (_filesPid == p.Pid && _files != null)
            sections.Add(($"Öppna filer ({_files.Count})", string.Join("\n", _files.Select(f => f.Path))));
        if (_dllsPid == p.Pid && _dlls != null)
            sections.Add(($"DLL:er ({_dlls.Count})", string.Join("\n", _dlls.Select(d => $"[{d.RiskText}] {d.Path}  |  {d.SigText} {d.Signer}  |  {d.FlagsText}"))));
        var net = _net.Where(n => n.Pid == p.Pid).ToList();
        if (net.Count > 0) sections.Add(("Nätverk", string.Join("\n", net.Select(n => $"{n.Proto} {n.Local} → {n.Remote} {n.State}"))));
        Report.SaveSections(file, $"{p.Name} ({p.Pid})", sections);
        OpenFile(file);
    }

    void ExportList_Click(object sender, RoutedEventArgs e)
    {
        var file = AskSave("processlista");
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
        if (!_map.TryGetValue(pid, out var p)) { SetStatus($"Process {pid} finns inte i listan (uppdatera?)."); return; }
        if (!FilterProc(p)) { FilterBox.Text = ""; OnlyFlagged.IsChecked = false; _view.Refresh(); }
        ProcTab.IsSelected = true;
        ProcGrid.SelectedItem = p;
        ProcGrid.ScrollIntoView(p);
    }

    // =====================================================================
    // Processträd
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
    // Nätverk
    // =====================================================================
    async void RefreshNet_Click(object sender, RoutedEventArgs e)
    {
        _net = await Task.Run(() => { try { return NetScanner.GetAll(); } catch { return new List<NetConn>(); } });
        ShowNet();
        SetStatus($"{_net.Count} nätverksanslutningar.");
        await LookupNet();
    }

    bool _lookingUp;

    /// <summary>Slår upp domännamn (och land om det är valt) för fjärradresserna i bakgrunden.</summary>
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
            0 => q.Where(n => n.Direction == "Ut" && n.IsExternal),
            1 => q.Where(n => n.Direction is "Ut" or "In" && n.IsExternal),
            2 => q.Where(n => n.Direction == "In" && n.IsExternal),
            3 => q.Where(n => n.Direction == "Lyssnar"),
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
    // Filanalys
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
            FileReportBox.Text = "Analyserar " + path + " …";
            SetStatus("Analyserar fil…");
            try
            {
                var auto = _auto;
                var rep = await Task.Run(() => FileAnalyzer.Analyze(path, auto ?? AutoStart.Load()));
                if (_filePath != path) return;
                _fileReport = rep;
                FileReportBox.Text = rep.ToText();
            }
            catch (Exception ex) { FileReportBox.Text = "Fel vid analys: " + ex.Message; }
        }
        else if (Directory.Exists(path))
        {
            FileReportBox.Text = $"Mapp: {path}\n\nVisar nedan vilka processer som har filer öppna i mappen (eller undermappar).";
        }
        else
        {
            FileReportBox.Text = "Filen eller mappen finns inte: " + path;
            return;
        }
        await FindFileUsers(path);
    }

    async Task FindFileUsers(string path)
    {
        FileUsersHeader.Text = "Söker processer som använder filen (skannar alla öppna handtag)…";
        SetStatus("Söker processer som använder filen…");
        try
        {
            var users = await Task.Run(() => HandleScanner.FindUsers(path));
            if (_filePath != path) return;
            _fileUsers = users;
            FileUsersGrid.ItemsSource = users;
            FileUsersHeader.Text = users.Count == 0
                ? "Ingen process använder filen just nu."
                : $"{users.Select(u => u.Pid).Distinct().Count()} process(er) använder filen:";
            SetStatus("Klar.");
        }
        catch (Exception ex) { FileUsersHeader.Text = "Fel: " + ex.Message; }
    }

    async void AnalyzePath_Click(object sender, RoutedEventArgs e) => await AnalyzeFile(FilePathBox.Text);

    async void FilePathBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) await AnalyzeFile(FilePathBox.Text);
    }

    async void BrowseFile_Click(object sender, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Title = "Välj fil att undersöka", Filter = "Alla filer (*.*)|*.*", DereferenceLinks = false };
        if (d.ShowDialog(this) == true) await AnalyzeFile(d.FileName);
    }

    async void BrowseFolder_Click(object sender, RoutedEventArgs e)
    {
        var d = new OpenFolderDialog { Title = "Välj mapp" };
        if (d.ShowDialog(this) == true) await AnalyzeFile(d.FolderName);
    }

    async void FileVt_Click(object sender, RoutedEventArgs e)
    {
        if (_filePath == null || !File.Exists(_filePath)) return;
        SetStatus("Frågar VirusTotal…");
        _fileVt = await VtLookup(_filePath);
        SetStatus("VirusTotal-svar mottaget.");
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
        var file = AskSave("fil_" + Path.GetFileName(_filePath));
        if (file == null) return;
        var sections = new List<(string, string)> { ("Analys", _fileReport?.ToText() ?? FileReportBox.Text) };
        if (_fileUsers != null)
            sections.Add(("Processer som använder filen", _fileUsers.Count == 0 ? "(inga)" :
                string.Join("\n", _fileUsers.Select(u => $"{u.Pid,6}  {u.Name,-25} {u.How,-30} {u.Detail}"))));
        if (_fileVt != null) sections.Add(("VirusTotal", _fileVt));
        Report.SaveSections(file, Path.GetFileName(_filePath), sections);
        OpenFile(file);
    }

    // =====================================================================
    // Inställningar och hjälpfunktioner
    // =====================================================================
    void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        _settings.VirusTotalApiKey = VtKeyBox.Password.Trim();
        try { _settings.Save(); SetStatus("Inställningar sparade."); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Kunde inte spara"); }
    }

    async Task<string> VtLookup(string path)
    {
        try
        {
            string h = await Task.Run(() => Hashes.Sha256(path));
            return $"SHA256: {h}\n\n" + await VirusTotal.Lookup(h, _settings.VirusTotalApiKey);
        }
        catch (Exception ex) { return "Fel vid VirusTotal-uppslag: " + ex.Message; }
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
            Title = "Spara rapport",
            FileName = $"WeirdFiles_{name}_{DateTime.Now:yyyyMMdd_HHmm}.html",
            Filter = "HTML-rapport (*.html)|*.html"
        };
        return d.ShowDialog(this) == true ? d.FileName : null;
    }
}
