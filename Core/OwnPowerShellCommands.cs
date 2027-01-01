using System.Collections.Concurrent;

namespace RoamSentinel.Core;

/// <summary>
/// The encoded PowerShell commands this process started itself, so its own checks are not reported as an attack.
/// A command is its own only when both the process id and the whole encoded text match what was started, and only for a
/// short time: another program cannot qualify by copying the text, its name or its parent.
/// </summary>
public static class OwnPowerShellCommands
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private static readonly ConcurrentDictionary<int, (string Encoded, DateTimeOffset At)>
        Started = new();

    public static void Record(
        int processId,
        string encodedCommand,
        DateTimeOffset? at = null)
    {
        var now = at ?? DateTimeOffset.UtcNow;
        foreach (var item in Started)
        {
            if (now - item.Value.At > Lifetime)
            {
                Started.TryRemove(item);
            }
        }

        Started[processId] = (encodedCommand, now);
    }

    public static bool IsOwn(
        int processId,
        string commandLine,
        DateTimeOffset? at = null) =>
        Started.TryGetValue(processId, out var item) &&
        item.Encoded.Length > 0 &&
        (at ?? DateTimeOffset.UtcNow) - item.At <= Lifetime &&
        commandLine
            .Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(argument => argument.Trim('"'))
            .Contains(item.Encoded, StringComparer.Ordinal);
}
