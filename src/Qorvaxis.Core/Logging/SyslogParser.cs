using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Qorvaxis.Core.Logging;

/// <summary>
/// Turns raw syslog packets into <see cref="SyslogMessage"/>s. Understands the classic BSD
/// format (RFC 3164, used by most Linux servers), the newer RFC 5424 format, and Cisco IOS.
/// </summary>
/// <remarks>
/// Security concept: anything on the network can send a UDP packet to port 514, so every
/// message is untrusted input. The parser caps the size, strips control characters and never
/// throws on garbage: a malformed packet must not crash the monitoring tool.
/// </remarks>
public static partial class SyslogParser
{
    /// <summary>Largest message accepted. RFC 5424 requires at least 480 bytes; 8 KB is generous.</summary>
    public const int MaxMessageBytes = 8192;

    private const int DefaultPriority = 13; // user.notice, per RFC 3164 when PRI is missing

    [GeneratedRegex(@"^<(?<pri>\d{1,3})>")]
    private static partial Regex PriorityPattern();

    [GeneratedRegex(@"^\d+:\s+")]
    private static partial Regex CiscoSequencePattern();

    [GeneratedRegex(@"^[\*\.]?(?<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+(?:\d{4}\s+)?\d{1,2}:\d{2}:\d{2}(?:\.\d+)?)(?:\s+[A-Z]{2,5})?:?\s+")]
    private static partial Regex BsdTimestampPattern();

    [GeneratedRegex(@"^(?<host>[\w\-\.:]+)\s+(?<tag>[\w\-\.\/]+)(?:\[(?<pid>\d+)\])?:\s?(?<msg>.*)$", RegexOptions.Singleline)]
    private static partial Regex HostAndTagPattern();

    [GeneratedRegex(@"^(?<tag>[\w\-\.\/]+)(?:\[(?<pid>\d+)\])?:\s(?<msg>.*)$", RegexOptions.Singleline)]
    private static partial Regex TagOnlyPattern();

    [GeneratedRegex(@"^%(?<facility>[A-Z0-9_]+)-(?<sev>[0-7])-(?<mnemonic>[A-Z0-9_]+):")]
    private static partial Regex CiscoMnemonicPattern();

    public static SyslogMessage Parse(byte[] packet, string sourceIp, DateTime receivedAt)
    {
        int length = Math.Min(packet.Length, MaxMessageBytes);
        string text = Encoding.UTF8.GetString(packet, 0, length);
        return Parse(text, sourceIp, receivedAt);
    }

    public static SyslogMessage Parse(string text, string sourceIp, DateTime receivedAt)
    {
        string raw = Clean(text);
        string rest = raw;
        int priority = DefaultPriority;

        Match pri = PriorityPattern().Match(rest);
        if (pri.Success && int.TryParse(pri.Groups["pri"].Value, out int value) && value <= 191)
        {
            priority = value;
            rest = rest[pri.Length..];
        }

        int facility = priority / 8;
        int severity = priority % 8;

        return rest.StartsWith("1 ", StringComparison.Ordinal)
            ? ParseRfc5424(rest[2..], raw, sourceIp, receivedAt, facility, severity)
            : ParseBsd(rest, raw, sourceIp, receivedAt, facility, severity);
    }

    private static SyslogMessage ParseBsd(string rest, string raw, string sourceIp, DateTime receivedAt, int facility, int severity)
    {
        // Cisco IOS puts a sequence number first when "service sequence-numbers" is on: "45: "
        Match sequence = CiscoSequencePattern().Match(rest);
        if (sequence.Success)
        {
            rest = rest[sequence.Length..];
        }

        Match timestamp = BsdTimestampPattern().Match(rest);
        if (timestamp.Success)
        {
            rest = rest[timestamp.Length..];
        }

        string hostname = string.Empty;
        string app = string.Empty;
        string message = rest;

        if (rest.StartsWith('%'))
        {
            // Cisco style: "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down"
            Match mnemonic = CiscoMnemonicPattern().Match(rest);
            if (mnemonic.Success)
            {
                app = mnemonic.Groups["facility"].Value;
            }
        }
        else if (HostAndTagPattern().Match(rest) is { Success: true } hostAndTag)
        {
            hostname = hostAndTag.Groups["host"].Value;
            app = hostAndTag.Groups["tag"].Value;
            message = hostAndTag.Groups["msg"].Value;
        }
        else if (TagOnlyPattern().Match(rest) is { Success: true } tagOnly)
        {
            app = tagOnly.Groups["tag"].Value;
            message = tagOnly.Groups["msg"].Value;
        }

        return new SyslogMessage(receivedAt, sourceIp, facility, severity, hostname, app, message.Trim(), raw);
    }

    private static SyslogMessage ParseRfc5424(string rest, string raw, string sourceIp, DateTime receivedAt, int facility, int severity)
    {
        // VERSION was "1". Next: TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]
        string[] header = rest.Split(' ', 6);
        if (header.Length < 6)
        {
            return new SyslogMessage(receivedAt, sourceIp, facility, severity, string.Empty, string.Empty, rest.Trim(), raw);
        }

        string hostname = Nil(header[1]);
        string app = Nil(header[2]);
        string afterHeader = header[5];
        string message = SkipStructuredData(afterHeader);

        if (message.StartsWith('﻿'))
        {
            message = message[1..]; // UTF-8 byte order mark allowed by RFC 5424
        }

        return new SyslogMessage(receivedAt, sourceIp, facility, severity, hostname, app, message.Trim(), raw);
    }

    /// <summary>Skips RFC 5424 structured data: "-" or one or more [id key="value"] blocks.</summary>
    private static string SkipStructuredData(string text)
    {
        if (text.StartsWith('-'))
        {
            return text.Length > 1 ? text[1..] : string.Empty;
        }

        int i = 0;
        while (i < text.Length && text[i] == '[')
        {
            bool inQuotes = false;
            i++;
            while (i < text.Length)
            {
                char c = text[i];
                if (c == '\\' && i + 1 < text.Length)
                {
                    i += 2;
                    continue;
                }

                if (c == '"')
                {
                    inQuotes = !inQuotes;
                }
                else if (c == ']' && !inQuotes)
                {
                    i++;
                    break;
                }

                i++;
            }
        }

        return i < text.Length ? text[i..] : string.Empty;
    }

    private static string Nil(string field) => field == "-" ? string.Empty : field;

    /// <summary>Removes control characters (except tab) so log lines can't break the display.</summary>
    private static string Clean(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            if (c == '\t')
            {
                builder.Append(' ');
            }
            else if (!char.IsControl(c))
            {
                builder.Append(c);
            }
            else if (c is '\n' or '\r')
            {
                builder.Append(' ');
            }
        }

        return builder.ToString().Trim();
    }

    /// <summary>Builds a classic RFC 3164 message, as sent by Qorvaxis's "Send test message".</summary>
    public static string Format(int facility, int severity, string hostname, string app, string message, DateTime timestamp)
    {
        string day = timestamp.Day.ToString(CultureInfo.InvariantCulture).PadLeft(2, ' ');
        string stamp = $"{timestamp.ToString("MMM", CultureInfo.InvariantCulture)} {day} {timestamp:HH:mm:ss}";
        return $"<{facility * 8 + severity}>{stamp} {hostname} {app}: {message}";
    }
}
