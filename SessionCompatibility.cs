using System;
using System.Runtime.InteropServices;

namespace Apap.Windows;

// Shared by the workbench and the separately built child-session host.
internal readonly record struct SessionCompatibility(bool Experimental, string? Reason)
{
    public bool Ok => Reason == null;

    public static SessionCompatibility Evaluate(Version version, Architecture architecture, string? edition,
        object? denyConnections, int? remoteAllowed)
    {
        if (version < new Version(10, 0, 17763)) return new(false, "session.system.version");
        if (architecture != Architecture.X64) return new(false, "session.system.arch");
        if (denyConnections is not (null or 0)) return new(false, "session.system.policy");
        if (string.IsNullOrWhiteSpace(edition)) return new(false, "session.system.unknown");

        // Incoming RDP hosting and a native child session are different capabilities.
        // Only known Home client editions may try the latter without a positive hosting flag.
        string id = edition.ToUpperInvariant();
        if (id is "CORE" or "COREN" or "CORECOUNTRYSPECIFIC" or "CORESINGLELANGUAGE" or "HOME" or "HOMEN")
            return new(true, null);
        if (remoteAllowed == 0 || id.StartsWith("STARTER", StringComparison.Ordinal) ||
            id.StartsWith("CLOUD", StringComparison.Ordinal) || id.StartsWith("CORE", StringComparison.Ordinal) ||
            id.StartsWith("HOME", StringComparison.Ordinal)) return new(false, "session.system.edition");
        if (remoteAllowed == null && !id.StartsWith("PROFESSIONAL", StringComparison.Ordinal) &&
            !id.StartsWith("ENTERPRISE", StringComparison.Ordinal) && !id.StartsWith("EDUCATION", StringComparison.Ordinal) &&
            !id.StartsWith("SERVER", StringComparison.Ordinal)) return new(false, "session.system.unknown");
        return new(false, null);
    }
}
