using System.Globalization;
using Qorvaxis.Core.Common;

namespace Qorvaxis.Core.Devices;

/// <summary>A saved configuration backup.</summary>
public sealed record ConfigBackup(string Path, DateTime TakenAt)
{
    public string ReadText() => File.ReadAllText(Path);
}

/// <summary>
/// Stores configuration backups as text files: backups\&lt;device&gt;\yyyyMMdd-HHmmss.txt.
/// </summary>
/// <remarks>
/// Networking concept: configuration backups are how a network recovers from a failed change
/// or a dead device. Comparing backups over time is also how you detect unapproved changes.
/// </remarks>
public sealed class ConfigBackupStore(string? root = null)
{
    private const string StampFormat = "yyyyMMdd-HHmmss";

    private string Root => root ?? AppPaths.Folder("backups");

    public ConfigBackup Save(DeviceProfile device, string config, DateTime takenAt)
    {
        string folder = FolderFor(device);
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, takenAt.ToString(StampFormat, CultureInfo.InvariantCulture) + ".txt");
        File.WriteAllText(path, config);
        return new ConfigBackup(path, takenAt);
    }

    /// <summary>All backups of a device, newest first.</summary>
    public IReadOnlyList<ConfigBackup> List(DeviceProfile device)
    {
        string folder = FolderFor(device);
        if (!Directory.Exists(folder))
        {
            return [];
        }

        return Directory.GetFiles(folder, "*.txt")
            .Select(path => DateTime.TryParseExact(
                    System.IO.Path.GetFileNameWithoutExtension(path), StampFormat,
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime taken)
                ? new ConfigBackup(path, taken)
                : null)
            .OfType<ConfigBackup>()
            .OrderByDescending(b => b.TakenAt)
            .ToList();
    }

    public string FolderFor(DeviceProfile device)
    {
        string safeName = string.Concat(device.Name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_'));
        return Path.Combine(Root, $"{safeName}-{device.Id.ToString("N")[..8]}");
    }
}
