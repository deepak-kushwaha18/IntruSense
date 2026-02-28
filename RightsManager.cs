using System;
using System.Collections.Generic;
using System.Linq;
using System.Management; // Using standard WMI

namespace IntruSense
{
    public class UserRightInfo
    {
        public string Username { get; set; }
        public string AccountType { get; set; } // Administrator, Standard, Guest
        public string Status { get; set; }      // Active, Disabled
        public string Description { get; set; }
        public string Domain { get; set; }
    }

    public class RightsTool
    {
        public List<UserRightInfo> GetSystemUsers()
        {
            var users = new List<UserRightInfo>();
            var adminNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                // 1. Find all users who are in the 'Administrators' group
                // We query the group relationships directly
                string adminQuery = "SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent = \"Win32_Group.Domain='" + Environment.MachineName + "',Name='Administrators'\"";

                using (var searcher = new ManagementObjectSearcher(adminQuery))
                using (var results = searcher.Get())
                {
                    foreach (var result in results)
                    {
                        // The format comes back like: \\HOSTNAME\root\cimv2:Win32_UserAccount.Domain="HOSTNAME",Name="Administrator"
                        string part = result["PartComponent"]?.ToString() ?? "";
                        int nameIndex = part.LastIndexOf("Name=\"");
                        if (nameIndex >= 0)
                        {
                            string name = part.Substring(nameIndex + 6).Trim('"');
                            adminNames.Add(name);
                        }
                    }
                }

                // 2. Get details for ALL Local Accounts
                var query = new SelectQuery("Win32_UserAccount", $"LocalAccount=True AND Domain='{Environment.MachineName}'");
                using (var searcher = new ManagementObjectSearcher(query))
                using (var results = searcher.Get())
                {
                    foreach (ManagementObject user in results)
                    {
                        string name = user["Name"]?.ToString() ?? "Unknown";
                        bool disabled = (bool)(user["Disabled"] ?? false);
                        string desc = user["Description"]?.ToString() ?? "";
                        string domain = user["Domain"]?.ToString() ?? "";

                        // Determine Privilege Level
                        string type = "Standard User";
                        if (adminNames.Contains(name)) type = "Administrator";
                        if (name.ToLower() == "guest") type = "Guest";

                        users.Add(new UserRightInfo
                        {
                            Username = name,
                            AccountType = type,
                            Status = disabled ? "Disabled" : "Active",
                            Description = desc,
                            Domain = domain
                        });
                    }
                }
            }
            catch
            {
                // Fallback if WMI fails (rare)
                users.Add(new UserRightInfo { Username = "Error reading users", AccountType = "-", Status = "-", Description = "Run as Admin required" });
            }

            // Sort: Admins on top, then Active users
            return users.OrderByDescending(u => u.AccountType == "Administrator")
                        .ThenBy(u => u.Status)
                        .ToList();
        }
    }
}