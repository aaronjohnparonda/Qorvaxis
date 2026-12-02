namespace Qorvaxis.Core.Common;

/// <summary>User settings, saved in settings.json.</summary>
public sealed class AppSettings
{
    /// <summary>Syslog's standard port is UDP 514. Use 5514 if 514 is taken.</summary>
    public int SyslogPort { get; set; } = 514;

    public bool StartSyslogOnLaunch { get; set; }

    public string LastScanTarget { get; set; } = "127.0.0.1";

    public static string FilePath => AppPaths.File("settings.json");

    public static AppSettings Load() => JsonFile.Read<AppSettings>(FilePath) ?? new AppSettings();

    public void Save() => JsonFile.Write(FilePath, this);
}
