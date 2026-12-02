namespace Qorvaxis.Core.Common;

/// <summary>
/// Qorvaxis's own activity log: every scan, backup and alert decision, with time and user.
/// </summary>
/// <remarks>
/// Security concept: an audit trail. A security tool must be accountable too, so you can
/// always answer "who scanned what, when?" and "who marked that alert as a false positive?".
/// </remarks>
public static class AppAuditLog
{
    private static readonly Lock Sync = new();

    public static string FilePath => AppPaths.File("audit.log");

    public static void Write(string action)
    {
        string line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {Environment.UserName,-16}  {action}{Environment.NewLine}";
        try
        {
            lock (Sync)
            {
                System.IO.File.AppendAllText(FilePath, line);
            }
        }
        catch (IOException)
        {
            // Never let logging failures break the action being logged.
        }
    }
}
