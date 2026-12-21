using System.Security.Cryptography;
using Gml.Models.Sessions;
using Gml.Models.User;
using GmlCore.Interfaces;
using GmlCore.Interfaces.Auth;
using GmlCore.Interfaces.Enums;
using Microsoft.Extensions.Caching.Memory;

namespace Gml.Web.Api.Core.Handlers;

// Like the signed request replay cache, this is local to the single API process.
// Issue and consume run under the account stripe shared with revocation.
internal static class AndlineDeviceProofs
{
    internal enum Purpose { Launch, Overlay }
    private sealed record Binding(string SessionId, string TokenHash);

    internal static bool IsHex(string? value, int length) =>
        value?.Length == length && value.All(char.IsAsciiHexDigitLower);

    internal static LauncherAuthSession? Active(IEnumerable<AuthUser> users, string? sessionId, string? tokenHash)
    {
        if (sessionId is null && string.IsNullOrEmpty(tokenHash)) return null;
        var now = DateTime.UtcNow;
        LauncherAuthSession? found = null;
        foreach (var user in users)
        {
            if (user.IsBanned) return null;
            foreach (var entry in user.LauncherAuthSessions ?? [])
            {
                if (entry.RevokedAtUtc != null || entry.ExpiresAtUtc <= now) continue;
                if (sessionId != null && !string.Equals(entry.SessionId, sessionId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (tokenHash != null && entry.TokenHash != tokenHash) continue;
                if (found != null || !IsHex(entry.SessionId, 32) || entry.TokenHash is not { Length: 64 }
                    || !entry.TokenHash.All(char.IsAsciiHexDigit)) return null;
                found = entry;
            }
        }
        return found;
    }

    private static object Key(Guid uuid, Purpose purpose, string code) =>
        (uuid, purpose, AuthIntegrationHandler.HashToken(code));

    internal static string? Issue(IMemoryCache cache, Guid uuid, Purpose purpose, LauncherAuthSession session)
    {
        var ttl = TimeSpan.FromSeconds(purpose == Purpose.Launch ? 60 : 30);
        var remaining = session.ExpiresAtUtc - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero) return null;

        var rateKey = (uuid, purpose, session.SessionId, DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        var count = cache.Get<int>(rateKey);
        if (count >= 30) return null;
        cache.Set(rateKey, count + 1, TimeSpan.FromSeconds(30));

        var code = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32));
        cache.Set(Key(uuid, purpose, code), new Binding(session.SessionId, session.TokenHash),
            remaining < ttl ? remaining : ttl);
        return code;
    }

    internal static async Task<IResult> Redeem(IGmlManager manager, IMemoryCache cache, Guid uuid,
        Purpose purpose, string? code)
    {
        if (!IsHex(code, 64)) return Results.BadRequest();
        var key = Key(uuid, purpose, code!);
        if (!cache.TryGetValue<Binding>(key, out var binding) || binding is null) return Results.NotFound();

        var users = (await manager.Users.GetUsers()).OfType<AuthUser>()
            .Where(user => Guid.TryParse(user.Uuid, out var id) && id == uuid);
        var active = Active(users, binding.SessionId, binding.TokenHash);
        // A slow storage read may have crossed the proof deadline.
        if (!cache.TryGetValue(key, out _)) return Results.NotFound();
        cache.Remove(key);
        return active == null ? Results.NotFound() : Results.Ok(new { ok = true, session_id = active.SessionId });
    }

    public static async Task<IResult> Overlay(HttpContext context, IGmlManager manager,
        IAccessTokenService tokens, IMemoryCache cache)
    {
        context.Response.Headers.CacheControl = "private, no-store";
        var user = await AuthIntegrationHandler.GetCurrentLauncherUser(context, manager, tokens);
        if (user is null || !Guid.TryParse(user.Uuid, out var uuid) || uuid == Guid.Empty
            || await manager.Integrations.GetAuthType() != AuthType.Andline)
            return Results.Unauthorized();

        var stripe = AuthIntegrationHandler.SessionLockForUuid(uuid);
        await stripe.WaitAsync(context.RequestAborted);
        try
        {
            user = await AuthIntegrationHandler.GetCurrentLauncherUser(context, manager, tokens);
            if (user is null || !Guid.TryParse(user.Uuid, out var current) || current != uuid)
                return Results.Unauthorized();
            var token = context.Request.Headers.Authorization.ToString()["Bearer ".Length..].Trim();
            var active = Active([user], null, AuthIntegrationHandler.HashToken(token));
            if (active == null) return Results.Unauthorized();
            var proof = Issue(cache, uuid, Purpose.Overlay, active);
            return proof == null ? Results.StatusCode(429) : Results.Ok(new { proof, uuid = uuid.ToString("D") });
        }
        finally { stripe.Release(); }
    }
}
