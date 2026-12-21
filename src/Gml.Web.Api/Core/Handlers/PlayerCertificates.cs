using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gml.Web.Api.Core.Services;
using GmlCore.Interfaces;
using GmlCore.Interfaces.Auth;
using GmlCore.Interfaces.Enums;
using Microsoft.Extensions.Caching.Memory;

namespace Gml.Web.Api.Core.Handlers;

internal static class PlayerCertificates
{
    // RSA key generation is intentionally bounded, even for authenticated callers.
    private static readonly SemaphoreSlim Issuers = new(4, 4);

    public static async Task<IResult> Issue(HttpContext context, IGmlManager manager, IAccessTokenService tokens,
        ISystemService signer, IMemoryCache cache)
    {
        context.Response.Headers.CacheControl = "private, no-store";
        if (await manager.Integrations.GetAuthType() != AuthType.Andline) return Results.NotFound();
        var user = await AuthIntegrationHandler.GetCurrentLauncherUser(context, manager, tokens);
        if (user is null || user.IsBanned || !Guid.TryParse(user.Uuid, out var uuid) || uuid == Guid.Empty)
            return Results.Unauthorized();

        var stripe = AuthIntegrationHandler.SessionLockForUuid(uuid);
        await stripe.WaitAsync(context.RequestAborted);
        try
        {
            // Derive identity exclusively from the signed bearer and recheck revocation under the login lock.
            user = await AuthIntegrationHandler.GetCurrentLauncherUser(context, manager, tokens);
            if (user is null || user.IsBanned || !Guid.TryParse(user.Uuid, out var current) || uuid != current)
                return Results.Unauthorized();
            var token = context.Request.Headers.Authorization.ToString()["Bearer ".Length..].Trim();
            var session = AndlineDeviceProofs.Active([user], null, AuthIntegrationHandler.HashToken(token));
            if (session is null) return Results.Unauthorized();

            var limit = ("minecraft-certificate", uuid);
            if (cache.TryGetValue(limit, out _) || !Issuers.Wait(0))
                return Results.StatusCode(StatusCodes.Status429TooManyRequests);
            try
            {
                var now = DateTimeOffset.UtcNow;
                var expiry = DateTimeOffset.FromUnixTimeMilliseconds(Math.Min(
                    now.AddHours(24).ToUnixTimeMilliseconds(),
                    new DateTimeOffset(DateTime.SpecifyKind(session.ExpiresAtUtc, DateTimeKind.Utc)).ToUnixTimeMilliseconds()));
                if (expiry <= now) return Results.Unauthorized();
                using var issuer = RSA.Create();
                issuer.ImportFromPem(await signer.GetPrivateKey());
                using var player = RSA.Create(2048);
                var publicKey = player.ExportSubjectPublicKeyInfo();
                var expires = expiry.ToUnixTimeMilliseconds();
                // Minecraft ProfilePublicKey.Data.signedPayload: UUID, epoch millis (both big-endian), SPKI.
                var payload = new byte[24 + publicKey.Length];
                uuid.TryWriteBytes(payload, bigEndian: true, out _);
                BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(16), expires);
                publicKey.CopyTo(payload, 24);

                // Authlib uses SHA1withRSA for both certificate formats.
                string Sign(byte[] data) => Convert.ToBase64String(issuer.SignData(data,
                    HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1));
                // The original 1.19 certificate covers Mojang's 76-column PEM, including the final LF.
                var pem = "-----BEGIN RSA PUBLIC KEY-----\n"
                    + Convert.ToBase64String(publicKey, Base64FormattingOptions.InsertLineBreaks).Replace("\r\n", "\n")
                    + "\n-----END RSA PUBLIC KEY-----\n";
                var legacy = expires.ToString(CultureInfo.InvariantCulture) + pem;
                cache.Set(limit, true, TimeSpan.FromSeconds(2));
                return Results.Ok(new
                {
                    keyPair = new
                    {
                        publicKey = pem,
                        privateKey = PemEncoding.WriteString("RSA PRIVATE KEY", player.ExportPkcs8PrivateKey()) + "\n"
                    },
                    publicKeySignature = Sign(Encoding.ASCII.GetBytes(legacy)),
                    publicKeySignatureV2 = Sign(payload),
                    expiresAt = expiry.UtcDateTime,
                    refreshedAfter = (now + (expiry - now) * 0.75).UtcDateTime
                });
            }
            finally { Issuers.Release(); }
        }
        finally { stripe.Release(); }
    }
}
