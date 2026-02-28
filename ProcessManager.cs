using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;

namespace IntruSense
{
    public class ActiveProcess : INotifyPropertyChanged
    {
        private double _cpuPercent;
        private double _memoryMB;
        private string _user = "Loading...";
        private string _status;

        public int PID { get; set; }
        public string Name { get; set; } = "";

        public string User
        {
            get => _user;
            set { if (_user != value) { _user = value; OnPropertyChanged(); } }
        }

        public string Status
        {
            get => _status;
            set { if (_status != value) { _status = value; OnPropertyChanged(); } }
        }

        public double CpuPercent
        {
            get => _cpuPercent;
            set
            {
                if (Math.Abs(_cpuPercent - value) > 0.01)
                {
                    _cpuPercent = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CpuDisplay));
                }
            }
        }

        public double MemoryMB
        {
            get => _memoryMB;
            set
            {
                if (Math.Abs(_memoryMB - value) > 0.1)
                {
                    _memoryMB = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(MemoryDisplay));
                }
            }
        }

        public string CpuDisplay => $"{CpuPercent:0.0}%";
        public string MemoryDisplay => $"{MemoryMB:0.0} MB";

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string name = null)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }

    public class ProcessHistory
    {
        public TimeSpan TotalProcessorTime { get; set; }
        public DateTime LastCheck { get; set; }
    }

    public class ProcessTool
    {
        private Dictionary<int, ProcessHistory> _history = new Dictionary<int, ProcessHistory>();
        private static Dictionary<int, string> _userCache = new Dictionary<int, string>();
        private static bool _isResolving = false;

        public List<ActiveProcess> GetAllProcesses()
        {
            var rawList = Process.GetProcesses();
            var results = new List<ActiveProcess>(rawList.Length);
            var now = DateTime.Now;

            foreach (var p in rawList)
            {
                int pid;
                string name;
                try { pid = p.Id; name = p.ProcessName; } catch { continue; }

                double cpu = 0;
                double mem = 0;
                string status = "Unknown";

                try
                {
                    mem = p.WorkingSet64 / 1024.0 / 1024.0;
                    status = p.Responding ? "Running" : "Suspended";

                    if (_history.TryGetValue(pid, out var last))
                    {
                        var timeDiff = (now - last.LastCheck).TotalMilliseconds;
                        if (timeDiff > 0)
                        {
                            double cpuUsedMs = (p.TotalProcessorTime - last.TotalProcessorTime).TotalMilliseconds;
                            cpu = (cpuUsedMs / timeDiff) * 100 / Environment.ProcessorCount;
                        }
                    }
                    _history[pid] = new ProcessHistory { TotalProcessorTime = p.TotalProcessorTime, LastCheck = now };
                }
                catch { }

                string user = _userCache.TryGetValue(pid, out var u) ? u : "System";

                results.Add(new ActiveProcess
                {
                    PID = pid,
                    Name = name,
                    User = user,
                    Status = status,
                    CpuPercent = Math.Round(cpu, 1),
                    MemoryMB = Math.Round(mem, 1)
                });
            }
            return results;
        }

        public void ResolveUsernames(List<ActiveProcess> currentItems)
        {
            if (_isResolving) return;

            _isResolving = true;
            Task.Run(() =>
            {
                try
                {
                    int checks = 0;
                    foreach (var item in currentItems)
                    {
                        if (item.User == "System" && !_userCache.ContainsKey(item.PID))
                        {
                            string u = GetProcessOwner(item.PID);
                            if (u != "System")
                            {
                                _userCache[item.PID] = u;
                                item.User = u;
                            }
                            checks++;
                            if (checks > 10) break;
                        }
                    }
                }
                finally { _isResolving = false; }
            });
        }

        private string GetProcessOwner(int processId)
        {
            try
            {
                string query = "Select * From Win32_Process Where ProcessID = " + processId;
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(query))
                using (ManagementObjectCollection processList = searcher.Get())
                {
                    foreach (ManagementObject obj in processList)
                    {
                        string[] argList = new string[] { string.Empty, string.Empty };
                        int returnVal = Convert.ToInt32(obj.InvokeMethod("GetOwner", argList));
                        if (returnVal == 0) return argList[0];
                    }
                }
            }
            catch { }
            return "System";
        }
    }
}