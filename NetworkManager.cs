using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net.NetworkInformation;

namespace IntruSense
{
    public class NetworkStats
    {
        public string AdapterName { get; set; } = "No Connection";
        public string DeviceName { get; set; } = "Unknown";
        public string IPv4 { get; set; } = "-";
        public string IPv6 { get; set; } = "-";
        public string MacAddress { get; set; } = "-";

        // NEW: Specific Connection Details
        public string ConnectionType { get; set; } = "Ethernet"; // e.g. "802.11ax (Wi-Fi 6)"

        public double SendSpeedKbps { get; set; }
        public double RecvSpeedKbps { get; set; }

        public string SendDisplay => FormatSpeed(SendSpeedKbps);
        public string RecvDisplay => FormatSpeed(RecvSpeedKbps);

        private string FormatSpeed(double kbps)
        {
            if (kbps > 1024) return $"{kbps / 1024.0:0.0} Mbps";
            return $"{kbps:0.0} Kbps";
        }
    }

    public class ConnectionInfo
    {
        public string Protocol { get; set; }
        public string LocalAddress { get; set; }
        public string RemoteAddress { get; set; }
        public string State { get; set; }
    }

    public class NetworkTool
    {
        private long _prevSent = 0;
        private long _prevRecv = 0;
        private string _activeId = "";

        // Cache the Wi-Fi details so we don't run 'netsh' every single second (prevents CPU spikes)
        private string _cachedWifiType = "";
        private DateTime _lastWifiCheck = DateTime.MinValue;

        public NetworkStats GetNetworkActivity()
        {
            var result = new NetworkStats();

            // 1. Find Active Interface
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            var activeNic = interfaces
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                            (n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ||
                             n.NetworkInterfaceType == NetworkInterfaceType.Ethernet))
                .OrderByDescending(n => n.GetIPStatistics().BytesReceived)
                .FirstOrDefault();

            if (activeNic == null) return result;

            // 2. IP & Hardware Details
            var ipProps = activeNic.GetIPProperties();
            var ipv4 = ipProps.UnicastAddresses.FirstOrDefault(ip => ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
            var ipv6 = ipProps.UnicastAddresses.FirstOrDefault(ip => ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6);

            result.AdapterName = activeNic.Name;
            result.DeviceName = activeNic.Description;
            result.MacAddress = string.Join(":", activeNic.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2")));
            result.IPv4 = ipv4?.Address.ToString() ?? "-";
            result.IPv6 = ipv6?.Address.ToString() ?? "-";

            // 3. DETERMINE EXACT CONNECTION TYPE (ax, ac, n, or Ethernet)
            if (activeNic.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
            {
                // For Ethernet, we can get link speed (e.g. 1000 Mbps)
                long speed = activeNic.Speed / 1000000;
                result.ConnectionType = $"Ethernet ({speed} Mbps)";
            }
            else
            {
                // For Wi-Fi, we dig deeper
                result.ConnectionType = GetWifiDetails(activeNic.Name);
            }

            // 4. Calculate Throughput
            var stats = activeNic.GetIPStatistics();
            long currentSent = stats.BytesSent;
            long currentRecv = stats.BytesReceived;

            if (_activeId == activeNic.Id && _prevSent > 0)
            {
                result.SendSpeedKbps = (currentSent - _prevSent) * 8.0 / 1024.0;
                result.RecvSpeedKbps = (currentRecv - _prevRecv) * 8.0 / 1024.0;
                if (result.SendSpeedKbps < 0) result.SendSpeedKbps = 0;
                if (result.RecvSpeedKbps < 0) result.RecvSpeedKbps = 0;
            }

            _prevSent = currentSent;
            _prevRecv = currentRecv;
            _activeId = activeNic.Id;

            return result;
        }

        // Helper: Runs 'netsh' to get "802.11ax", "Signal", "Band"
        private string GetWifiDetails(string adapterName)
        {
            // Only update this every 5 seconds to be efficient
            if ((DateTime.Now - _lastWifiCheck).TotalSeconds < 5 && !string.IsNullOrEmpty(_cachedWifiType))
                return _cachedWifiType;

            try
            {
                var info = new ProcessStartInfo
                {
                    FileName = "netsh",
                    Arguments = "wlan show interfaces",
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                using (var p = Process.Start(info))
                {
                    string output = p.StandardOutput.ReadToEnd();
                    p.WaitForExit();

                    // Parse output for "Radio type"
                    // Example Line: "    Radio type             : 802.11ax"
                    string radio = ParseNetshLine(output, "Radio type");
                    string band = ParseNetshLine(output, "Channel"); // Often hints band, or we assume based on radio
                    string signal = ParseNetshLine(output, "Signal");

                    if (!string.IsNullOrEmpty(radio))
                    {
                        // Map radio to friendly names if desired
                        string display = radio;
                        if (radio.Contains("ax")) display += " (Wi-Fi 6)";
                        else if (radio.Contains("ac")) display += " (Wi-Fi 5)";
                        else if (radio.Contains("n")) display += " (Wi-Fi 4)";

                        if (!string.IsNullOrEmpty(signal)) display += $" | {signal}";

                        _cachedWifiType = display;
                    }
                    else
                    {
                        _cachedWifiType = "Wi-Fi";
                    }
                }
            }
            catch
            {
                _cachedWifiType = "Wi-Fi";
            }

            _lastWifiCheck = DateTime.Now;
            return _cachedWifiType;
        }

        private string ParseNetshLine(string output, string key)
        {
            var line = output.Split('\n').FirstOrDefault(l => l.Contains(key));
            if (line == null) return "";
            var parts = line.Split(':');
            if (parts.Length > 1) return parts[1].Trim();
            return "";
        }

        public List<ConnectionInfo> GetActiveConnections()
        {
            // (Same connection logic as before)
            var connections = new List<ConnectionInfo>();
            var props = IPGlobalProperties.GetIPGlobalProperties();

            try
            {
                foreach (var conn in props.GetActiveTcpConnections())
                {
                    connections.Add(new ConnectionInfo { Protocol = "TCP", LocalAddress = $"{conn.LocalEndPoint}", RemoteAddress = $"{conn.RemoteEndPoint}", State = conn.State.ToString() });
                }
                foreach (var ep in props.GetActiveTcpListeners())
                {
                    connections.Add(new ConnectionInfo { Protocol = "TCP", LocalAddress = $"{ep}", RemoteAddress = "0.0.0.0:0", State = "Listening" });
                }
                foreach (var ep in props.GetActiveUdpListeners())
                {
                    connections.Add(new ConnectionInfo { Protocol = "UDP", LocalAddress = $"{ep}", RemoteAddress = "*:*", State = "Open" });
                }
            }
            catch { }
            return connections.OrderBy(c => c.State == "Established" ? 0 : 1).ThenBy(c => c.Protocol).ToList();
        }
    }
}