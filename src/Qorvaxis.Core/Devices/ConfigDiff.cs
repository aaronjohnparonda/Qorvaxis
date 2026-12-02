using System.Text.RegularExpressions;

namespace Qorvaxis.Core.Devices;

public enum DiffKind
{
    Same,
    Added,
    Removed,
    Gap,
}

public sealed record DiffLine(DiffKind Kind, string Text)
{
    public string Display => Kind switch
    {
        DiffKind.Added => "+ " + Text,
        DiffKind.Removed => "- " + Text,
        DiffKind.Gap => "  …",
        _ => "  " + Text,
    };
}

public sealed record DiffResult(IReadOnlyList<DiffLine> Lines, int Added, int Removed)
{
    public bool HasChanges => Added + Removed > 0;

    public string Summary => HasChanges ? $"{Added} line(s) added, {Removed} removed" : "No changes";
}

/// <summary>
/// Compares two configuration versions line by line, like "git diff".
/// </summary>
/// <remarks>
/// Lines that change on every backup (timestamps, byte counts) are ignored, so only real
/// configuration changes show up.
/// </remarks>
public static partial class ConfigDiff
{
    [GeneratedRegex(@"^(! Last configuration change|! NVRAM config last updated|! No configuration change since last restart|Current configuration\s*:|Building configuration|ntp clock-period)")]
    private static partial Regex VolatileLinePattern();

    /// <summary>Normalizes a configuration: Unix line endings, no trailing spaces, no volatile lines.</summary>
    public static IReadOnlyList<string> Normalize(string config) =>
        config.Replace("\r\n", "\n").Replace('\r', '\n')
            .Split('\n')
            .Select(line => line.TrimEnd())
            .Where(line => !VolatileLinePattern().IsMatch(line))
            .ToList();

    /// <summary>Compares two configurations and returns only the changed lines with some context.</summary>
    public static DiffResult Compare(string oldConfig, string newConfig, int context = 2)
    {
        IReadOnlyList<string> a = Normalize(oldConfig);
        IReadOnlyList<string> b = Normalize(newConfig);
        List<DiffLine> full = FullDiff(a, b);

        int added = full.Count(l => l.Kind == DiffKind.Added);
        int removed = full.Count(l => l.Kind == DiffKind.Removed);
        return new DiffResult(Compact(full, context), added, removed);
    }

    private static List<DiffLine> FullDiff(IReadOnlyList<string> a, IReadOnlyList<string> b)
    {
        // Trim the common start and end first; configs usually differ only in a few places.
        int start = 0;
        while (start < a.Count && start < b.Count && a[start] == b[start])
        {
            start++;
        }

        int endA = a.Count;
        int endB = b.Count;
        while (endA > start && endB > start && a[endA - 1] == b[endB - 1])
        {
            endA--;
            endB--;
        }

        var result = new List<DiffLine>();
        for (int i = 0; i < start; i++)
        {
            result.Add(new DiffLine(DiffKind.Same, a[i]));
        }

        // Longest common subsequence on the middle part.
        int n = endA - start;
        int m = endB - start;

        if ((long)n * m > 4_000_000)
        {
            // Too large to align line by line: report the whole middle as replaced.
            result.AddRange(Enumerable.Range(start, n).Select(i => new DiffLine(DiffKind.Removed, a[i])));
            result.AddRange(Enumerable.Range(start, m).Select(i => new DiffLine(DiffKind.Added, b[i])));
            result.AddRange(Enumerable.Range(endA, a.Count - endA).Select(i => new DiffLine(DiffKind.Same, a[i])));
            return result;
        }

        int[,] lcs = new int[n + 1, m + 1];
        for (int i = n - 1; i >= 0; i--)
        {
            for (int j = m - 1; j >= 0; j--)
            {
                lcs[i, j] = a[start + i] == b[start + j]
                    ? lcs[i + 1, j + 1] + 1
                    : Math.Max(lcs[i + 1, j], lcs[i, j + 1]);
            }
        }

        int x = 0;
        int y = 0;
        while (x < n && y < m)
        {
            if (a[start + x] == b[start + y])
            {
                result.Add(new DiffLine(DiffKind.Same, a[start + x]));
                x++;
                y++;
            }
            else if (lcs[x + 1, y] >= lcs[x, y + 1])
            {
                result.Add(new DiffLine(DiffKind.Removed, a[start + x]));
                x++;
            }
            else
            {
                result.Add(new DiffLine(DiffKind.Added, b[start + y]));
                y++;
            }
        }

        for (; x < n; x++)
        {
            result.Add(new DiffLine(DiffKind.Removed, a[start + x]));
        }

        for (; y < m; y++)
        {
            result.Add(new DiffLine(DiffKind.Added, b[start + y]));
        }

        for (int i = endA; i < a.Count; i++)
        {
            result.Add(new DiffLine(DiffKind.Same, a[i]));
        }

        return result;
    }

    private static List<DiffLine> Compact(List<DiffLine> full, int context)
    {
        bool[] keep = new bool[full.Count];
        for (int i = 0; i < full.Count; i++)
        {
            if (full[i].Kind is DiffKind.Added or DiffKind.Removed)
            {
                for (int k = Math.Max(0, i - context); k <= Math.Min(full.Count - 1, i + context); k++)
                {
                    keep[k] = true;
                }
            }
        }

        var compact = new List<DiffLine>();
        bool skipped = false;
        for (int i = 0; i < full.Count; i++)
        {
            if (keep[i])
            {
                if (skipped && compact.Count > 0)
                {
                    compact.Add(new DiffLine(DiffKind.Gap, string.Empty));
                }

                compact.Add(full[i]);
                skipped = false;
            }
            else
            {
                skipped = true;
            }
        }

        return compact;
    }
}
