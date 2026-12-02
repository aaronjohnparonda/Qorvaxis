using System.Text;
using Qorvaxis.Core.Common;

namespace Qorvaxis.Core.Logging;

/// <summary>Keeps every received message in a daily text file: logs\syslog-yyyyMMdd.log.</summary>
public static class SyslogArchive
{
    private static readonly Lock Sync = new();

    public static string Folder => AppPaths.Folder("logs");

    public static string TodayFile => Path.Combine(Folder, $"syslog-{DateTime.Now:yyyyMMdd}.log");

    public static void Append(IReadOnlyCollection<SyslogMessage> messages)
    {
        if (messages.Count == 0)
        {
            return;
        }

        var text = new StringBuilder();
        foreach (SyslogMessage m in messages)
        {
            text.Append(m.ReceivedAt.ToString("yyyy-MM-dd HH:mm:ss.fff"))
                .Append("  ").Append(m.SourceIp.PadRight(15))
                .Append("  ").Append(m.Raw).AppendLine();
        }

        try
        {
            lock (Sync)
            {
                File.AppendAllText(TodayFile, text.ToString());
            }
        }
        catch (IOException)
        {
            // Archiving is best effort; the live view still has the messages.
        }
    }
}
