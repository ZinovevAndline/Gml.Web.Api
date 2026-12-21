using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gml.Models.User;
using GmlCore.Interfaces;
using GmlCore.Interfaces.Enums;
using Gml.Web.Api.Core.Hubs;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Caching.Memory;

namespace Gml.Web.Api.Core.Handlers;

/// <summary>
/// HMAC-protected server-to-server control plane used by ANDLINE Laravel.
/// It never accepts client-supplied bearer tokens or exposes token digests.
/// </summary>
public static class AndlineLauncherSessionHandler
{
    private const string Prefix = "v1";
    private static readonly object NonceLock = new();

    public sealed class SessionRequest
    {
        public string? Uuid { get; set; }
        public string? SessionId { get; set; }
        public string? FlowId { get; set; }
        public string? Code { get; set; }
        public string? Username { get; set; }
    }

    public static async Task<IResult> Execute(
        HttpContext context,
        IGmlManager manager,
        IMemoryCache cache,
        IHubContext<LauncherHub> hub,
        string action)
    {
        context.Response.Headers.CacheControl = "private, no-store";
        if (action is not ("list" or "revoke" or "revoke-all" or "browser-inspect" or "browser-approve"
            or "redeem-launch" or "redeem-overlay" or "keep-only" or "check-device"))
            return Results.NotFound();

        var secret = Environment.GetEnvironmentVariable("ANDLINE_GML_SESSION_SECRET");
        if (string.IsNullOrEmpty(secret) || secret.Length < 32)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

        if (context.Request.ContentLength is > 4096)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

        using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
        var body = await reader.ReadToEndAsync(context.RequestAborted);
        if (Encoding.UTF8.GetByteCount(body) > 4096)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

        var timestampText = context.Request.Headers["X-Andline-Timestamp"].ToString();
        var nonce = context.Request.Headers["X-Andline-Nonce"].ToString();
        var signature = context.Request.Headers["X-Andline-Signature"].ToString();

        if (timestampText.Length != 10
            || !long.TryParse(timestampText, NumberStyles.None, CultureInfo.InvariantCulture, out var timestamp)
            || Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - timestamp) > 60
            || !Guid.TryParseExact(nonce, "N", out _)
            || signature.Length != 64)
            return Results.Unauthorized();

        var signed = string.Join("\n", Prefix, timestampText, nonce,
            context.Request.Path.Value, body);
        var expected = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(signed));
        byte[] actual;
        try
        {
            actual = Convert.FromHexString(signature);
        }
        catch (FormatException)
        {
            return Results.Unauthorized();
        }

        if (!CryptographicOperations.FixedTimeEquals(expected, actual))
            return Results.Unauthorized();

        // Single-process Pterodactyl API: reject replays within the accepted
        // timestamp skew. Behind multiple API replicas use shared nonce storage.
        lock (NonceLock)
        {
            var key = "andline:gml:nonce:" + nonce;
            if (cache.TryGetValue(key, out _))
                return Results.Unauthorized();

            cache.Set(key, true, TimeSpan.FromMinutes(3));
        }

        SessionRequest? input;
        try
        {
            input = JsonSerializer.Deserialize<SessionRequest>(body,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException)
        {
            return Results.BadRequest();
        }

        if (input is null || !Guid.TryParse(input.Uuid, out var playerUuid)
            || playerUuid == Guid.Empty)
            return Results.BadRequest();

        if (action == "browser-inspect")
            return BrowserLauncherAuthHandler.Inspect(input.FlowId, input.Code);

        if (action == "browser-approve")
            return BrowserLauncherAuthHandler.Approve(
                input.FlowId, input.Code, input.Username, input.Uuid);

        // Serialize revocations with sign-in and last-seen updates, otherwise
        // an activity heartbeat can overwrite a recently revoked bearer.
        // Listing also requires a consistent account snapshot. Without this
        // lock, a concurrent logout may race the display of active tokens.
        var stripe = AuthIntegrationHandler.SessionLockForUuid(playerUuid);
        await stripe.WaitAsync(context.RequestAborted);
        try
        {
            if (action is "redeem-launch" or "redeem-overlay" or "keep-only" or "check-device")
            {
                if (await manager.Integrations.GetAuthType() != AuthType.Andline)
                    return Results.StatusCode(409);
                if (action == "check-device")
                {
                    if (string.IsNullOrWhiteSpace(input.Username) || !AndlineDeviceProofs.IsHex(input.SessionId, 32))
                        return Results.BadRequest();

                    // Login is the storage key. Do not enumerate other users or return device history on a pulse.
                    var row = await manager.Storage.GetUserAsync<AuthUser>(input.Username,
                        new JsonSerializerOptions { Converters = { new Gml.Models.Converters.SessionConverter() } });
                    var active = row != null && string.Equals(row.Name, input.Username, StringComparison.Ordinal)
                        && Guid.TryParse(row.Uuid, out var owner) && owner == playerUuid
                        && AndlineDeviceProofs.Active([row], input.SessionId, null) != null;
                    return Results.Ok(new { ok = true, active });
                }
                if (action == "keep-only")
                    return await KeepOnly(manager, hub, playerUuid, input.SessionId);
                var purpose = action == "redeem-launch"
                    ? AndlineDeviceProofs.Purpose.Launch : AndlineDeviceProofs.Purpose.Overlay;
                return await AndlineDeviceProofs.Redeem(manager, cache, playerUuid, purpose, input.Code);
            }

            if (action == "revoke-all")
                BrowserLauncherAuthHandler.CancelPendingForUser(playerUuid);
            // Old GML data can contain multiple Login primary keys associated
            // with one canonical player UUID. A single GetUserByUuid() returns the
            // first row (which may have no current tokens), hiding newly created
            // launcher sessions from ANDLINE and making revocation incomplete.
            var users = (await manager.Users.GetUsers())
                .OfType<AuthUser>()
                .Where(item => Guid.TryParse(item.Uuid, out var id) && id == playerUuid)
                .ToArray();
            if (users.Length == 0)
                return action == "list" ? Results.Ok(new { sessions = Array.Empty<object>(), history = Array.Empty<object>() }) : Results.NotFound();
    
            var now = DateTime.UtcNow;
    
            if (action == "list")
            {
                // Sessions remain individually revocable, while a bounded
                // 90-day login history supports investigation of unusual IPs.
                var history = users.SelectMany(item => item.LauncherAuthSessions ?? [])
                    .Where(entry => entry.CreatedAtUtc >= now.AddDays(-90))
                    .GroupBy(entry => entry.SessionId, StringComparer.OrdinalIgnoreCase)
                    .Select(group => group.OrderByDescending(entry => entry.CreatedAtUtc).First())
                    .OrderByDescending(entry => entry.CreatedAtUtc)
                    .Take(80)
                    .Select(entry => new
                    {
                        session_id = entry.SessionId,
                        device_name = entry.DeviceName,
                        os = entry.OperatingSystem,
                        architecture = entry.Architecture,
                        cpu = entry.Processor,
                        gpu = entry.Graphics,
                        memory_gb = entry.MemoryGb,
                        logical_processors = entry.ProcessorCores,
                        launcher_version = entry.LauncherVersion,
                        ip_address = entry.IpAddress,
                        last_seen_at = entry.LastSeenAtUtc ?? entry.CreatedAtUtc,
                        created_at = entry.CreatedAtUtc,
                        expires_at = entry.ExpiresAtUtc,
                        status = entry.RevokedAtUtc is not null ? "revoked"
                            : entry.ExpiresAtUtc <= now ? "expired" : "active"
                    }).ToArray();
                var sessions = history.Where(entry => entry.status == "active")
                    .Select(entry => new {
                        entry.session_id, entry.device_name, entry.ip_address,
                        entry.last_seen_at, entry.created_at, entry.expires_at
                    }).ToArray();
                return Results.Ok(new { sessions, history });
            }
    
            if (action == "revoke"
                && (string.IsNullOrWhiteSpace(input.SessionId)
                    || !Guid.TryParseExact(input.SessionId, "N", out _)))
                return Results.BadRequest();
    
            var found = action == "revoke-all";
            var revokedHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var user in users)
            {
                user.LauncherAuthSessions ??= [];
                var changed = false;
                if (action == "revoke")
                {
                    foreach (var entry in user.LauncherAuthSessions.Where(entry =>
                        string.Equals(entry.SessionId, input!.SessionId, StringComparison.OrdinalIgnoreCase)))
                    {
                        found = true;
                        if (entry.RevokedAtUtc is null)
                        {
                            entry.RevokedAtUtc = now;
                            revokedHashes.Add(entry.TokenHash);
                            changed = true;
                        }
                    }
                }
                else
                {
                    foreach (var entry in user.LauncherAuthSessions)
                    {
                        if (entry.RevokedAtUtc is not null) continue;
                        entry.RevokedAtUtc = now;
                        revokedHashes.Add(entry.TokenHash);
                        changed = true;
                    }
                }
    
                // Invalidate an in-flight game join for every matching account row
                // if and only if a session on that row was revoked.
                if (!changed) continue;
                user.PendingJoinTokenHash = null;
                user.ServerExpiredDate = DateTime.MinValue;
                user.ServerUuid = string.Empty;
                await manager.Users.UpdateUser(user);
            }
    
            if (!found) return Results.NotFound();
            await AuthIntegrationHandler.NotifyRevokedAsync(hub, revokedHashes);
            return Results.Ok(new { ok = true });
        }
        finally
        {
            stripe?.Release();
        }
    }

    private static async Task<IResult> KeepOnly(IGmlManager manager, IHubContext<LauncherHub> hub,
        Guid uuid, string? sessionId)
    {
        if (!AndlineDeviceProofs.IsHex(sessionId, 32)) return Results.BadRequest();
        var revoked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var committed = await manager.Storage.TryUpdateUsersAsync(uuid, rows =>
        {
            var users = rows.Cast<AuthUser>().ToArray();
            var current = AndlineDeviceProofs.Active(users, sessionId, null);
            if (current == null || AndlineDeviceProofs.Active(users, null, current.TokenHash) != current)
                return false;

            var now = DateTime.UtcNow;
            foreach (var user in users)
            {
                foreach (var entry in user.LauncherAuthSessions ?? [])
                {
                    if (entry == current || entry.RevokedAtUtc != null) continue;
                    entry.RevokedAtUtc = now;
                    entry.PendingServerId = null;
                    entry.PendingUntilUtc = null;
                    revoked.Add(entry.TokenHash);
                }
                user.PendingJoinTokenHash = null;
                user.ServerExpiredDate = DateTime.MinValue;
                user.ServerUuid = string.Empty;
            }
            return current.ExpiresAtUtc > DateTime.UtcNow;
        });
        if (!committed) return Results.NotFound();

        BrowserLauncherAuthHandler.CancelPendingForUser(uuid);
        await AuthIntegrationHandler.NotifyRevokedAsync(hub, revoked);
        return Results.Ok(new { ok = true });
    }
}
