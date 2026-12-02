namespace Qorvaxis.Core.Detection;

public enum AlertSeverity
{
    Low,
    Medium,
    High,
}

/// <summary>Where an alert is in the analyst's workflow.</summary>
public enum AlertStatus
{
    /// <summary>New, nobody has looked at it yet.</summary>
    Open,

    /// <summary>An analyst has seen it and is investigating.</summary>
    Acknowledged,

    /// <summary>Investigated and dealt with.</summary>
    Resolved,

    /// <summary>Investigated: it wasn't a real threat. Tracking these is how rules get tuned.</summary>
    FalsePositive,
}

/// <summary>A detection: something suspicious, the evidence behind it, and what to do about it.</summary>
public sealed class Alert
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public string RuleId { get; set; } = string.Empty;

    public string Title { get; set; } = string.Empty;

    public AlertSeverity Severity { get; set; }

    public AlertStatus Status { get; set; } = AlertStatus.Open;

    /// <summary>The suspected origin: an attacker IP, or the device the alert is about.</summary>
    public string Source { get; set; } = string.Empty;

    public string Target { get; set; } = string.Empty;

    public string Summary { get; set; } = string.Empty;

    /// <summary>MITRE ATT&amp;CK technique, e.g. "T1110 · Brute Force". Empty for operational alerts.</summary>
    public string Mitre { get; set; } = string.Empty;

    /// <summary>What an analyst should do next, including example commands.</summary>
    public string Response { get; set; } = string.Empty;

    public DateTime FirstSeen { get; set; }

    public DateTime LastSeen { get; set; }

    /// <summary>How many times the rule matched (e.g. number of failed logins).</summary>
    public int Count { get; set; } = 1;

    /// <summary>The raw lines that triggered the alert, newest last.</summary>
    public List<string> Evidence { get; set; } = [];

    public bool IsActive => Status is AlertStatus.Open or AlertStatus.Acknowledged;

    public string DedupeKey => $"{RuleId}|{Source}|{Target}";
}
