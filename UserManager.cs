using System;
using System.Collections.Generic;
using System.Linq;

namespace IntruSense
{
    public class UserStats
    {
        public string Username { get; set; } = "Unknown";
        public string Status { get; set; } = "Active";
        public int ProcessCount { get; set; }
        public double CpuTotal { get; set; }
        public double MemTotal { get; set; }

        // Formatted Strings for UI
        public string CpuDisplay => $"{CpuTotal:0.0}%";
        public string MemDisplay => $"{MemTotal:0.0} MB";
        public string AppCountDisplay => $"{ProcessCount}"; // Just the number
    }

    public class UserManager
    {
        public List<UserStats> GetActiveUsers(List<ActiveProcess> allProcesses)
        {
            var userList = new List<UserStats>();

            // Group processes by User
            // Note: We include "System" because typically the System account uses resources too.
            var grouped = allProcesses
                .Where(p => !string.IsNullOrEmpty(p.User) && p.User != "Loading...")
                .GroupBy(p => p.User);

            foreach (var group in grouped)
            {
                double totalCpu = group.Sum(x => x.CpuPercent);
                double totalMem = group.Sum(x => x.MemoryMB);
                int count = group.Count();

                userList.Add(new UserStats
                {
                    Username = group.Key,
                    Status = "Active",
                    ProcessCount = count,
                    CpuTotal = Math.Round(totalCpu, 1),
                    MemTotal = Math.Round(totalMem, 1)
                });
            }

            // Sort: CPU usage first
            return userList.OrderByDescending(u => u.CpuTotal).ToList();
        }
    }
}