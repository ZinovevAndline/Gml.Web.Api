using GmlCore.Interfaces.Procedures;
using GmlCore.Interfaces.User;
using Microsoft.Extensions.Caching.Memory;

namespace Gml.Web.Api.Core.Services;

internal static class PlayerTextures
{
    // Old entries may point to a maintenance page returned as HTTP 200. Minecraft
    // discards the entire profile's textures if even the optional cape fails.
    internal static async Task<byte[]?> CapeAsync(IUserProcedures users, IUser user, IMemoryCache cache)
    {
        if (string.IsNullOrWhiteSpace(user.TextureCloakGuid) || string.IsNullOrWhiteSpace(user.TextureCloakUrl))
            return null;

        var key = ("verified-cape", user.TextureCloakGuid, user.TextureCloakUrl);
        if (cache.TryGetValue(key, out byte[]? cached)) return cached;

        try
        {
            var bytes = await ReadAsync(() => users.GetCloak(user)).WaitAsync(TimeSpan.FromSeconds(1));
            // Share small checked files between the profile and texture requests.
            if (bytes is null || bytes.Length <= 128 * 1024)
                cache.Set(key, bytes, TimeSpan.FromSeconds(bytes is null ? 10 : 30));
            return bytes;
        }
        catch (TimeoutException)
        {
            // Optional cosmetics must not hold up the login while storage is down.
            return null;
        }
    }

    internal static async Task<byte[]?> ReadAsync(Func<Task<Stream>> open)
    {
        try
        {
            await using var source = await open();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;
            while ((read = await source.ReadAsync(chunk, timeout.Token)) > 0)
            {
                if (buffer.Length + read > 16 * 1024 * 1024) return null;
                buffer.Write(chunk, 0, read);
            }
            return IsPng(buffer.GetBuffer().AsSpan(0, (int)buffer.Length)) ? buffer.ToArray() : null;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException
            or InvalidOperationException or NotSupportedException or ArgumentException or UriFormatException)
        {
            return null;
        }
    }

    private static bool IsPng(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 45 &&
        bytes.StartsWith((ReadOnlySpan<byte>)[137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82]) &&
        bytes.EndsWith((ReadOnlySpan<byte>)[0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130]);
}
