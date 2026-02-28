using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace IntruSense
{
    public class SystemMemoryInfo
    {
        public string TotalDisplay { get; set; } = "0 GB";
        public string AvailableDisplay { get; set; } = "0 GB";
        public string InUseDisplay { get; set; } = "0 GB";
        public string CommittedDisplay { get; set; } = "Loading...";
        public string CachedDisplay { get; set; } = "Loading...";
        public string PagedPoolDisplay { get; set; } = "Loading...";
        public string NonPagedPoolDisplay { get; set; } = "Loading...";
        public int MemoryLoad { get; set; }
    }

    public class MemoryTool
    {
        private PerformanceCounter? _counterCommitted, _counterCommitLimit, _counterPagedPool, _counterNonPagedPool;
        private PerformanceCounter? _counterCacheBytes, _counterStandbyCore, _counterStandbyNormal, _counterStandbyReserve, _counterModified;
        private bool _isInitialized = false;

        public MemoryTool()
        {
            Task.Run(() => InitializeCounters());
        }

        private void InitializeCounters()
        {
            try
            {
                _counterCommitted = new PerformanceCounter("Memory", "Committed Bytes");
                _counterCommitLimit = new PerformanceCounter("Memory", "Commit Limit");
                _counterPagedPool = new PerformanceCounter("Memory", "Pool Paged Bytes");
                _counterNonPagedPool = new PerformanceCounter("Memory", "Pool Nonpaged Bytes");
                _counterCacheBytes = new PerformanceCounter("Memory", "Cache Bytes");
                _counterStandbyCore = new PerformanceCounter("Memory", "Standby Cache Core Bytes");
                _counterStandbyNormal = new PerformanceCounter("Memory", "Standby Cache Normal Priority Bytes");
                _counterStandbyReserve = new PerformanceCounter("Memory", "Standby Cache Reserve Bytes");
                _counterModified = new PerformanceCounter("Memory", "Modified Page List Bytes");
                _isInitialized = true;
            }
            catch { }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        private class MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
            public MEMORYSTATUSEX() { this.dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX)); }
        }

        [return: MarshalAs(UnmanagedType.Bool)]
        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

        public SystemMemoryInfo GetMemoryStatus()
        {
            var result = new SystemMemoryInfo();
            var memStatus = new MEMORYSTATUSEX();

            if (GlobalMemoryStatusEx(memStatus))
            {
                double totalGb = memStatus.ullTotalPhys / 1024.0 / 1024.0 / 1024.0;
                double availGb = memStatus.ullAvailPhys / 1024.0 / 1024.0 / 1024.0;
                double inUseGb = totalGb - availGb;

                result.TotalDisplay = $"{totalGb:0.0} GB";
                result.AvailableDisplay = $"{availGb:0.0} GB";
                result.InUseDisplay = $"{inUseGb:0.0} GB";
                result.MemoryLoad = (int)memStatus.dwMemoryLoad;
            }

            if (_isInitialized && _counterCommitted != null)
            {
                try
                {
                    double committedGb = _counterCommitted.NextValue() / 1024.0 / 1024.0 / 1024.0;
                    double commitLimitGb = _counterCommitLimit.NextValue() / 1024.0 / 1024.0 / 1024.0;
                    result.CommittedDisplay = $"{committedGb:0.0}/{commitLimitGb:0.0} GB";

                    double pagedMb = _counterPagedPool.NextValue() / 1024.0 / 1024.0;
                    result.PagedPoolDisplay = $"{pagedMb:0} MB";

                    double nonPagedMb = _counterNonPagedPool.NextValue() / 1024.0 / 1024.0;
                    result.NonPagedPoolDisplay = $"{nonPagedMb:0} MB";

                    double totalCachedBytes = _counterCacheBytes.NextValue() + _counterStandbyCore.NextValue() +
                                            _counterStandbyNormal.NextValue() + _counterStandbyReserve.NextValue() +
                                            _counterModified.NextValue();
                    double totalCachedGb = totalCachedBytes / 1024.0 / 1024.0 / 1024.0;
                    result.CachedDisplay = totalCachedGb > 1.0 ? $"{totalCachedGb:0.0} GB" : $"{(totalCachedBytes / 1024.0 / 1024.0):0} MB";
                }
                catch { }
            }
            return result;
        }
    }
}