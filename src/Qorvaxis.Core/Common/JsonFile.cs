using System.Text.Json;
using System.Text.Json.Serialization;

namespace Qorvaxis.Core.Common;

/// <summary>Reads and writes small JSON files safely (write to a temp file, then swap).</summary>
public static class JsonFile
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static T? Read<T>(string path)
    {
        if (!System.IO.File.Exists(path))
        {
            return default;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(System.IO.File.ReadAllText(path), Options);
        }
        catch (JsonException)
        {
            return default; // a damaged file is treated as empty rather than crashing the app
        }
    }

    public static void Write<T>(string path, T value)
    {
        string? folder = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(folder))
        {
            Directory.CreateDirectory(folder);
        }

        string temp = path + ".tmp";
        System.IO.File.WriteAllText(temp, JsonSerializer.Serialize(value, Options));
        System.IO.File.Move(temp, path, overwrite: true);
    }
}
