using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;

namespace IntruSense
{
    public class LogEntry
    {
        public string Type { get; set; } = "";
        public string Time { get; set; } = "";
        public string Source { get; set; } = "";
        public int EventID { get; set; }
        public string Message { get; set; } = "";
        public string User { get; set; } = "";

        public string ColorStatus => Type switch
        {
            "Error" => "#D80000",
            "Warning" => "#FFB900",
            "FailureAudit" => "#D80000",
            _ => "#0078D7"
        };
    }

    public class EventManager
    {
        public async Task<List<LogEntry>> GetLogEntriesAsync(string logName)
        {
            return await Task.Run(() =>
            {
                var logs = new List<LogEntry>();
                try
                {
                    EventLog el = new EventLog(logName);
                    int count = 0;
                    for (int i = el.Entries.Count - 1; i >= 0; i--)
                    {
                        var entry = el.Entries[i];
                        logs.Add(new LogEntry
                        {
                            Type = entry.EntryType.ToString(),
                            Time = entry.TimeGenerated.ToString("g"),
                            Source = entry.Source,
                            EventID = entry.InstanceId < 0 ? (int)-entry.InstanceId : (int)entry.InstanceId,
                            Message = entry.Message,
                            User = entry.UserName ?? "N/A"
                        });

                        count++;
                        if (count >= 500) break;
                    }
                }
                catch
                {
                    logs.Add(new LogEntry { Type = "Error", Time = "-", Source = "IntruSense", Message = "Access Denied. Run as Administrator." });
                }
                return logs;
            });
        }
    }
}