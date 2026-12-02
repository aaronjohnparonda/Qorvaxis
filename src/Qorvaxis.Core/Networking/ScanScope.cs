namespace Qorvaxis.Core.Networking;

/// <summary>
/// Decides which targets are "in scope": safe to scan without extra confirmation.
/// </summary>
/// <remarks>
/// Security concept: scanning networks you don't own or aren't authorized to test can be
/// illegal and is treated as an attack by most organizations. Professionals always agree a
/// written scope first. Qorvaxis enforces one: this PC (loopback) and the home lab network.
/// </remarks>
public static class ScanScope
{
    public static IReadOnlyList<Ipv4Range> SafeRanges { get; } =
    [
        Ipv4Range.Parse("127.0.0.0/8"),   // this PC only (loopback)
        Ipv4Range.Parse("10.20.0.0/16"),  // the Qorvaxis home lab
    ];

    public static string SafeRangesText => string.Join(" and ", SafeRanges.Select(r => r.ToString()));

    public static bool IsInSafeScope(Ipv4Range target) => SafeRanges.Any(r => r.Contains(target));
}
