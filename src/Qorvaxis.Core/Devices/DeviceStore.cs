using Qorvaxis.Core.Common;

namespace Qorvaxis.Core.Devices;

/// <summary>The list of managed devices, saved in devices.json (passwords encrypted).</summary>
public sealed class DeviceStore
{
    private readonly string _path;
    private readonly List<DeviceProfile> _devices;
    private readonly Lock _sync = new();

    public DeviceStore(string? path = null)
    {
        _path = path ?? AppPaths.File("devices.json");
        _devices = JsonFile.Read<List<DeviceProfile>>(_path) ?? [];
    }

    public IReadOnlyList<DeviceProfile> All
    {
        get
        {
            lock (_sync)
            {
                return _devices.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
            }
        }
    }

    public void Save(DeviceProfile device)
    {
        lock (_sync)
        {
            int index = _devices.FindIndex(d => d.Id == device.Id);
            if (index >= 0)
            {
                _devices[index] = device;
            }
            else
            {
                _devices.Add(device);
            }

            JsonFile.Write(_path, _devices);
        }
    }

    public void Remove(Guid id)
    {
        lock (_sync)
        {
            _devices.RemoveAll(d => d.Id == id);
            JsonFile.Write(_path, _devices);
        }
    }
}
