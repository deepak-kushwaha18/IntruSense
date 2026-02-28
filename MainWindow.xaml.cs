using System;
using System.Collections.Concurrent; // Needed for Queue
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace IntruSense
{
    public partial class MainWindow : Window
    {
        private ProcessTool _procTool = new ProcessTool();
        private MemoryTool _memTool = new MemoryTool();
        private UserManager _userTool = new UserManager();
        private NetworkTool _netTool = new NetworkTool();
        private RightsTool _rightsTool = new RightsTool();
        private EventManager _eventTool = new EventManager();
        private PacketManager _packetTool = new PacketManager();

        private DispatcherTimer? _timer;
        private DispatcherTimer? _packetTimer; // NEW: Timer for batch updates
        private ConcurrentQueue<PacketInfo> _packetQueue = new ConcurrentQueue<PacketInfo>(); // NEW: Buffer

        public ObservableCollection<ActiveProcess> ProcessList { get; set; }
        public ObservableCollection<PacketInfo> PacketList { get; set; }

        private bool _rightsLoaded = false;
        private bool _eventsLoaded = false;

        public MainWindow()
        {
            InitializeComponent();
            ProcessList = new ObservableCollection<ActiveProcess>();
            PacketList = new ObservableCollection<PacketInfo>();

            ProcessGrid.ItemsSource = ProcessList;
            if (SnifferGrid != null) SnifferGrid.ItemsSource = PacketList;

            // Load Interfaces
            try
            {
                var host = Dns.GetHostEntry(Dns.GetHostName());
                foreach (var ip in host.AddressList)
                {
                    if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        ComboInterfaces.Items.Add(ip.ToString());
                }
                if (ComboInterfaces.Items.Count > 0) ComboInterfaces.SelectedIndex = 0;
            }
            catch { }

            if (Content is Grid mainGrid && mainGrid.Children.Count > 0 && mainGrid.Children[0] is Border border && border.Child is TabControl tabControl)
                tabControl.SelectionChanged += TabControl_SelectionChanged;

            this.Loaded += MainWindow_Loaded;
        }

        private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            await UpdateDataAsync();

            // 1. Main UI Timer (1 second)
            _timer = new DispatcherTimer();
            _timer.Interval = TimeSpan.FromSeconds(1);
            _timer.Tick += async (s, args) => await UpdateDataAsync();
            _timer.Start();

            // 2. Packet Buffer Timer (100ms) - Wireshark Style Batching
            _packetTimer = new DispatcherTimer();
            _packetTimer.Interval = TimeSpan.FromMilliseconds(100);
            _packetTimer.Tick += PacketTimer_Tick;
            _packetTimer.Start();
        }

        // BATCH PROCESSING to prevent StackOverflow/Lag
        private void PacketTimer_Tick(object? sender, EventArgs e)
        {
            if (_packetQueue.IsEmpty) return;

            // Process up to 50 packets per tick to keep UI responsive
            int count = 0;
            while (_packetQueue.TryDequeue(out PacketInfo packet) && count < 50)
            {
                PacketList.Add(packet);
                count++;
            }

            // Cleanup old packets
            while (PacketList.Count > 2000) PacketList.RemoveAt(0);

            // Auto-scroll
            if (ViewSniffer.Visibility == Visibility.Visible && count > 0 && SnifferGrid.Items.Count > 0)
            {
                SnifferGrid.ScrollIntoView(PacketList[PacketList.Count - 1]);
            }
        }

        // FIXED: Async keyword added
        private async void TabControl_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (e.Source is TabControl tc)
            {
                var selected = (TabItem)tc.SelectedItem;
                string header = selected.Header.ToString();

                if (ViewProcesses == null || ViewNetwork == null || ViewEvents == null || ViewSniffer == null) return;

                ViewProcesses.Visibility = Visibility.Collapsed;
                ViewMemory.Visibility = Visibility.Collapsed;
                ViewUsers.Visibility = Visibility.Collapsed;
                ViewNetwork.Visibility = Visibility.Collapsed;
                ViewRights.Visibility = Visibility.Collapsed;
                ViewEvents.Visibility = Visibility.Collapsed;
                ViewSniffer.Visibility = Visibility.Collapsed;

                if (header == "Processes") ViewProcesses.Visibility = Visibility.Visible;
                else if (header == "Memory") ViewMemory.Visibility = Visibility.Visible;
                else if (header == "Users") ViewUsers.Visibility = Visibility.Visible;
                else if (header == "Network") ViewNetwork.Visibility = Visibility.Visible;
                else if (header == "Rights")
                {
                    ViewRights.Visibility = Visibility.Visible;
                    if (!_rightsLoaded) { var r = await Task.Run(() => _rightsTool.GetSystemUsers()); RightsGrid.ItemsSource = r; _rightsLoaded = true; }
                }
                else if (header == "Events")
                {
                    ViewEvents.Visibility = Visibility.Visible;
                    if (!_eventsLoaded) { await LoadLogsAsync("Application"); _eventsLoaded = true; }
                }
                else if (header == "Sniffer")
                {
                    ViewSniffer.Visibility = Visibility.Visible;
                }
            }
        }

        private void BtnStartSniff_Click(object sender, RoutedEventArgs e)
        {
            if (ComboInterfaces.SelectedItem == null) return;
            string ip = ComboInterfaces.SelectedItem.ToString();

            PacketList.Clear();
            while (_packetQueue.TryDequeue(out _)) { } // Clear buffer

            // Pass packet to Queue instead of UI directly
            _packetTool.StartCapture(ip, (packet) => _packetQueue.Enqueue(packet));

            BtnStartSniff.IsEnabled = false;
            BtnStopSniff.IsEnabled = true;
            TxtStatus.Text = $"Sniffing on {ip}...";
        }

        private void BtnStopSniff_Click(object sender, RoutedEventArgs e)
        {
            _packetTool.StopCapture();
            BtnStartSniff.IsEnabled = true;
            BtnStopSniff.IsEnabled = false;
            TxtStatus.Text = "Sniffer Stopped.";
        }

        // --- Standard Data Updates ---
        private async Task UpdateDataAsync()
        {
            if (ViewNetwork == null) return;

            var mem = _memTool.GetMemoryStatus();
            if (TxtMemTitle != null) TxtMemTitle.Text = mem.TotalDisplay;
            if (TxtInUse != null) TxtInUse.Text = mem.InUseDisplay;
            if (TxtAvailable != null) TxtAvailable.Text = mem.AvailableDisplay;
            if (TxtCommitted != null) TxtCommitted.Text = mem.CommittedDisplay;
            if (TxtCached != null) TxtCached.Text = mem.CachedDisplay;
            if (TxtPaged != null) TxtPaged.Text = mem.PagedPoolDisplay;
            if (TxtNonPaged != null) TxtNonPaged.Text = mem.NonPagedPoolDisplay;
            if (MemProgressBar != null) MemProgressBar.Value = mem.MemoryLoad;
            if (TxtMemPercent != null) TxtMemPercent.Text = $"{mem.MemoryLoad}%";

            if (ViewNetwork.Visibility == Visibility.Visible)
            {
                var net = _netTool.GetNetworkActivity();
                if (TxtNetTitle != null) TxtNetTitle.Text = net.AdapterName;
                if (TxtNetDesc != null) TxtNetDesc.Text = net.DeviceName;
                if (TxtSendSpeed != null) TxtSendSpeed.Text = net.SendDisplay;
                if (TxtRecvSpeed != null) TxtRecvSpeed.Text = net.RecvDisplay;
                if (TxtIPv4 != null) TxtIPv4.Text = net.IPv4;
                if (TxtIPv6 != null) TxtIPv6.Text = net.IPv6;
                if (TxtMac != null) TxtMac.Text = net.MacAddress;
                if (TxtConnType != null) TxtConnType.Text = net.ConnectionType;

                if (BarSend != null) BarSend.Value = Math.Min(net.SendSpeedKbps / 1024.0, 100);
                if (BarRecv != null) BarRecv.Value = Math.Min(net.RecvSpeedKbps / 1024.0, 100);

                var connections = _netTool.GetActiveConnections();
                if (NetworkGrid != null) NetworkGrid.ItemsSource = connections;
            }

            var allProcesses = await Task.Run(() => _procTool.GetAllProcesses());

            if (ViewProcesses != null && ViewProcesses.Visibility == Visibility.Visible)
                UpdateProcessTab(allProcesses);

            if (ViewUsers != null && ViewUsers.Visibility == Visibility.Visible)
            {
                var userStats = _userTool.GetActiveUsers(allProcesses);
                if (UsersGrid != null) UsersGrid.ItemsSource = userStats;
            }

            _procTool.ResolveUsernames(allProcesses);
        }

        // --- Helper Methods ---
        private async Task LoadLogsAsync(string logName)
        {
            if (TxtStatus != null) TxtStatus.Text = $"Loading {logName} Logs...";
            var logs = await _eventTool.GetLogEntriesAsync(logName);
            if (EventsGrid != null) EventsGrid.ItemsSource = logs;
            if (TxtStatus != null) TxtStatus.Text = $"{logs.Count} Events Loaded.";
        }

        private async void ComboLogs_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (ComboLogs.SelectedItem is ComboBoxItem item && ViewEvents.Visibility == Visibility.Visible)
                await LoadLogsAsync(item.Content.ToString());
        }

        private async void BtnRefreshLogs_Click(object sender, RoutedEventArgs e)
        {
            if (ComboLogs.SelectedItem is ComboBoxItem item) await LoadLogsAsync(item.Content.ToString());
        }

        private void EventsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (EventsGrid.SelectedItem is LogEntry entry)
                TxtEventDetails.Text = $"{entry.Message}\n\n[Details]\nSource: {entry.Source}\nID: {entry.EventID}\nUser: {entry.User}";
        }

        private void UpdateProcessTab(List<ActiveProcess> freshData)
        {
            var query = TxtSearch.Text.ToLower();
            if (!string.IsNullOrEmpty(query))
                freshData = freshData.Where(x => x.Name.ToLower().Contains(query) || x.PID.ToString().Contains(query)).ToList();

            freshData = ApplySorting(freshData);

            var currentMap = new Dictionary<int, ActiveProcess>(ProcessList.Count);
            foreach (var item in ProcessList) currentMap[item.PID] = item;

            foreach (var fresh in freshData)
            {
                if (currentMap.TryGetValue(fresh.PID, out var existing))
                {
                    existing.CpuPercent = fresh.CpuPercent;
                    existing.MemoryMB = fresh.MemoryMB;
                    existing.Status = fresh.Status;
                    if (existing.User == "System" && fresh.User != "System") existing.User = fresh.User
                            ;
                }
                else { ProcessList.Add(fresh); }
            }

            var freshIds = new HashSet<int>(freshData.Select(x => x.PID));
            for (int i = ProcessList.Count - 1; i >= 0; i--)
            {
                if (!freshIds.Contains(ProcessList[i].PID)) ProcessList.RemoveAt(i);
            }

            if (TxtStatus != null) TxtStatus.Text = $"Processes: {ProcessList.Count} | RAM Load: {TxtMemPercent.Text}";
        }

        private List<ActiveProcess> ApplySorting(List<ActiveProcess> list)
        {
            bool desc = CheckDesc.IsChecked == true;
            string sort = (ComboSort.SelectedItem as ComboBoxItem)?.Content.ToString() ?? "Memory";

            if (sort == "CPU") return desc ? list.OrderByDescending(x => x.CpuPercent).ToList() : list.OrderBy(x => x.CpuPercent).ToList();
            if (sort == "Name") return desc ? list.OrderByDescending(x => x.Name).ToList() : list.OrderBy(x => x.Name).ToList();
            return desc ? list.OrderByDescending(x => x.MemoryMB).ToList() : list.OrderBy(x => x.MemoryMB).ToList();
        }

        private async void TxtSearch_TextChanged(object sender, TextChangedEventArgs e) { await UpdateDataAsync(); }
        private async void SortOption_Changed(object sender, RoutedEventArgs e) { await UpdateDataAsync(); }
    }
}