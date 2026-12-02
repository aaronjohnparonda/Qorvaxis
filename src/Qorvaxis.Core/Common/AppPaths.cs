namespace Qorvaxis.Core.Common;

/// <summary>Where Qorvaxis keeps its data: %LOCALAPPDATA%\Qorvaxis on Windows.</summary>
public static class AppPaths
{
    private static string? _root;

    /// <summary>The data folder. Tests can point it somewhere else.</summary>
    public static string Root
    {
        get => _root ??= Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Qorvaxis");
        set => _root = value;
    }

    public static string File(string name) => Path.Combine(EnsureFolder(Root), name);

    public static string Folder(params string[] parts) => EnsureFolder(Path.Combine([Root, .. parts]));

    private static string EnsureFolder(string path)
    {
        Directory.CreateDirectory(path);
        return path;
    }
}
