using System;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace IntruSense
{
    public class PacketInfo
    {
        public int No { get; set; }
        public string Time { get; set; }
        public string Source { get; set; }
        public string Destination { get; set; }
        public string Protocol { get; set; } // Now shows DNS, TLS, etc.
        public int Length { get; set; }
        public string Info { get; set; }     // Detailed summary

        // Color Coding based on App Protocol
        public string RowColor => Protocol switch
        {
            "TCP" => "#E7E6FF",       // Light Purple
            "UDP" => "#DAEEFF",       // Light Blue
            "HTTP" => "#E4FFC7",      // Light Green
            "TLSv1.2" => "#F0F0F0",   // Light Grey
            "TLSv1.3" => "#F0F0F0",
            "DNS" => "#E1F5FE",       // Light Cyan
            "ICMP" => "#FCE0FF",      // Pink
            "QUIC" => "#FFF3E0",      // Light Orange
            _ => "#FFFFFF"
        };
    }

    public class PacketManager
    {
        private Socket _socket;
        private byte[] _buffer;
        private bool _isCapturing;
        private int _packetCount = 0;
        private Action<PacketInfo> _onPacketReceived;

        public void StartCapture(string localIp, Action<PacketInfo> onPacketReceived)
        {
            if (_isCapturing) return;

            _packetCount = 0;
            _onPacketReceived = onPacketReceived;
            _buffer = new byte[65535];
            _isCapturing = true;

            try
            {
                _socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                _socket.Bind(new IPEndPoint(IPAddress.Parse(localIp), 0));

                _socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                byte[] inValue = new byte[] { 1, 0, 0, 0 };
                byte[] outValue = new byte[4];
                _socket.IOControl(IOControlCode.ReceiveAll, inValue, outValue);

                BeginReceive();
            }
            catch (Exception ex)
            {
                _onPacketReceived?.Invoke(new PacketInfo { Info = $"Error: {ex.Message}. Run as Admin!", Protocol = "ERROR" });
                _isCapturing = false;
            }
        }

        public void StopCapture()
        {
            _isCapturing = false;
            if (_socket != null) { try { _socket.Close(); } catch { } _socket = null; }
        }

        private void BeginReceive()
        {
            if (!_isCapturing || _socket == null) return;
            try { _socket.BeginReceive(_buffer, 0, _buffer.Length, SocketFlags.None, new AsyncCallback(OnReceive), null); } catch { }
        }

        private void OnReceive(IAsyncResult ar)
        {
            if (!_isCapturing) return;
            try
            {
                int received = _socket.EndReceive(ar);
                if (received > 0) ParsePacket(_buffer, received);
                BeginReceive();
            }
            catch { }
        }

        private void ParsePacket(byte[] data, int length)
        {
            if (length < 20) return;

            // 1. Parse IP Header
            int ipHeaderLen = (data[0] & 0x0F) * 4;
            byte protocolByte = data[9];
            IPAddress srcIp = new IPAddress(BitConverter.ToUInt32(data, 12));
            IPAddress dstIp = new IPAddress(BitConverter.ToUInt32(data, 16));

            string baseProtocol = protocolByte switch { 6 => "TCP", 17 => "UDP", 1 => "ICMP", _ => "IP" };
            string appProtocol = baseProtocol;
            string info = "";
            int srcPort = 0, dstPort = 0;

            // 2. Parse Transport Header (TCP/UDP) to get Ports
            if (protocolByte == 6 && length >= ipHeaderLen + 20) // TCP
            {
                srcPort = (data[ipHeaderLen] << 8) + data[ipHeaderLen + 1];
                dstPort = (data[ipHeaderLen + 2] << 8) + data[ipHeaderLen + 3];

                // Get TCP Flags for Info
                byte flags = data[ipHeaderLen + 13];
                info = GetTcpFlags(flags) + $" {srcPort} -> {dstPort}";

                // Identify TLS / HTTP
                if (srcPort == 443 || dstPort == 443) appProtocol = DetectTLS(data, ipHeaderLen + 20, length); // Deep Check
                else if (srcPort == 80 || dstPort == 80) appProtocol = "HTTP";
            }
            else if (protocolByte == 17 && length >= ipHeaderLen + 8) // UDP
            {
                srcPort = (data[ipHeaderLen] << 8) + data[ipHeaderLen + 1];
                dstPort = (data[ipHeaderLen + 2] << 8) + data[ipHeaderLen + 3];
                int udpLen = (data[ipHeaderLen + 4] << 8) + data[ipHeaderLen + 5];
                info = $"Len={udpLen}";

                // Identify UDP Protocols
                if (srcPort == 53 || dstPort == 53) { appProtocol = "DNS"; info = "Standard Query"; }
                else if (srcPort == 443 || dstPort == 443) { appProtocol = "QUIC"; info = "QUIC Payload"; }
                else if (srcPort == 1900 || dstPort == 1900) { appProtocol = "SSDP"; info = "Notify / Search"; }
                else if (srcPort == 5353 || dstPort == 5353) { appProtocol = "mDNS"; info = "Multicast DNS"; }
            }
            else if (protocolByte == 1) // ICMP
            {
                info = "Echo Request/Reply";
            }

            // 3. Construct Output
            _packetCount++;
            var p = new PacketInfo
            {
                No = _packetCount,
                Time = DateTime.Now.ToString("HH:mm:ss.fff"),
                Source = srcIp.ToString(),
                Destination = dstIp.ToString(),
                Protocol = appProtocol,
                Length = length,
                Info = string.IsNullOrEmpty(info) ? "Application Data" : info
            };

            _onPacketReceived?.Invoke(p);
        }

        // Helper: Basic TLS Version Detection
        private string DetectTLS(byte[] data, int payloadStart, int totalLength)
        {
            if (payloadStart >= totalLength) return "TCP"; // No payload

            // First byte of TLS Record: 0x16 = Handshake, 0x17 = App Data
            byte contentType = data[payloadStart];

            if (contentType == 0x17) return "TLSv1.3"; // Usually Encrypted App Data
            if (contentType == 0x16) // Handshake (Client Hello)
            {
                // To be accurate we'd check the Version bytes (0x0303 = TLS 1.2, 0x0304 = TLS 1.3)
                // located a few bytes in. For now, assume modern TLS.
                return "TLSv1.2";
            }
            return "TLS";
        }

        private string GetTcpFlags(byte flags)
        {
            var f = new System.Collections.Generic.List<string>();
            if ((flags & 0x02) != 0) f.Add("SYN");
            if ((flags & 0x10) != 0) f.Add("ACK");
            if ((flags & 0x01) != 0) f.Add("FIN");
            if ((flags & 0x08) != 0) f.Add("PSH");
            if ((flags & 0x04) != 0) f.Add("RST");
            return f.Count > 0 ? $"[{string.Join(", ", f)}]" : "";
        }
    }
}