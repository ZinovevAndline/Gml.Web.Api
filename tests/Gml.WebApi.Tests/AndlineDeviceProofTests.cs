using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Gml.Core.Constants;
using Gml.Core.Launcher;
using Gml.Dto.Minecraft.AuthLib;
using Gml.Dto.User;
using GmlCore.Interfaces.Integrations;
using GmlCore.Interfaces.User;
using Gml.Models.Sessions;
using Gml.Models.User;
using Gml.Web.Api.Core.Handlers;
using Gml.Web.Api.Core.Hubs;
using Gml.Web.Api.Core.Options;
using Gml.Web.Api.Core.Services;
using GmlCore.Interfaces.Enums;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;

namespace Gml.WebApi.Tests;

[NonParallelizable]
public class AndlineDeviceProofTests
{
    private sealed class TestTextures(byte[]? skin = null, byte[]? cape = null) : ITextureProvider
    {
        public Task<string> SetSkin(IUser user, string url) => Task.FromResult("");
        public Task<string> SetCloak(IUser user, string url) => Task.FromResult("");
        public Task<Stream> GetSkinStream(string? url) =>
            Task.FromResult<Stream>(new MemoryStream(skin ?? throw new NotSupportedException()));
        public Task<Stream> GetCloakStream(string? url) =>
            Task.FromResult<Stream>(new MemoryStream(cape ?? throw new NotSupportedException()));
        public Task<Stream> GetHeadByNameStream(string? name) => throw new NotSupportedException();
    }

    private sealed class Clock : Microsoft.Extensions.Internal.ISystemClock
    {
        public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
    }

    private const string SecretName = "ANDLINE_GML_SESSION_SECRET";
    private const string Hash = "-123456789abcedf";
    private readonly string _secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    private readonly Clock _clock = new();
    private readonly Guid _uuid = Guid.NewGuid();
    private string? _previous;
    private DirectoryInfo _root = null!;
    private MemoryCache _cache = null!;
    private GmlManager _manager = null!;
    private AccessTokenService _tokens = null!;
    private SystemService _signer = null!;
    private ServiceProvider _services = null!;
    private string _current = null!, _other = null!, _legacy = null!, _id = null!;

    [SetUp]
    public async Task SetUp()
    {
        _previous = Environment.GetEnvironmentVariable(SecretName);
        Environment.SetEnvironmentVariable(SecretName, _secret);
        _root = Directory.CreateTempSubdirectory();
        _cache = new MemoryCache(new MemoryCacheOptions { Clock = _clock });
        var services = new ServiceCollection();
        services.AddLogging().AddSignalR();
        _services = services.BuildServiceProvider();
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        _manager = new GmlManager(new GmlSettings("proofs", key, _root.FullName)
        {
            TextureServiceEndpoint = "http://localhost/"
        });
        _manager.Integrations.TextureProvider = new TestTextures();
        _tokens = new AccessTokenService(new ServerSettings { SecurityKey = key });
        _signer = new SystemService(_root.FullName, _root.FullName);
        await _manager.Storage.SetAsync(StorageConstants.AuthType, AuthType.Andline);

        var user = new AuthUser { Name = "Alex", Uuid = _uuid.ToString("D") };
        _current = AddDevice(user);
        _id = user.LauncherAuthSessions[0].SessionId;
        _other = AddDevice(user);
        await _manager.Users.UpdateUser(user);
        var legacy = new AuthUser { Name = "alex", Uuid = _uuid.ToString("N").ToUpperInvariant() };
        _legacy = AddDevice(legacy);
        await _manager.Users.UpdateUser(legacy);
    }

    private string AddDevice(AuthUser user)
    {
        var token = _tokens.GenerateAccessToken(user.Uuid!, user.Name, user.Name, ["Player"], [], 60);
        user.LauncherAuthSessions.Add(new LauncherAuthSession
        {
            SessionId = Guid.NewGuid().ToString("N"), TokenHash = AuthIntegrationHandler.HashToken(token),
            CreatedAtUtc = DateTime.UtcNow, ExpiresAtUtc = DateTime.UtcNow.AddHours(1)
        });
        return token;
    }

    [TearDown]
    public void TearDown()
    {
        Environment.SetEnvironmentVariable(SecretName, _previous);
        _cache.Dispose();
        _services.Dispose();
        _root.Delete(true);
    }

    private static int? Status(IResult result) => ((IStatusCodeHttpResult)result).StatusCode;
    private static JsonElement Json(IResult result)
    {
        Assert.That(Status(result), Is.EqualTo(200));
        return JsonSerializer.SerializeToElement(((IValueHttpResult)result).Value, JsonSerializerOptions.Web);
    }

    private Task<IResult> Signed(string action, object data, bool valid = true, string? nonce = null)
    {
        var context = new DefaultHttpContext();
        var request = context.Request;
        request.Path = "/api/v1/internal/andline/launcher-sessions/" + action;
        var body = JsonSerializer.Serialize(data);
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();
        nonce ??= Guid.NewGuid().ToString("N");
        request.Headers["X-Andline-Timestamp"] = timestamp;
        request.Headers["X-Andline-Nonce"] = nonce;
        var signed = $"v1\n{timestamp}\n{nonce}\n{request.Path}\n{body}";
        request.Headers["X-Andline-Signature"] = valid ? Convert.ToHexStringLower(
            HMACSHA256.HashData(Encoding.UTF8.GetBytes(_secret), Encoding.UTF8.GetBytes(signed))) : new string('0', 64);
        return AndlineLauncherSessionHandler.Execute(context, _manager, _cache,
            _services.GetRequiredService<IHubContext<LauncherHub>>(), action);
    }

    private Task<IResult> Overlay(string token)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = "Bearer " + token;
        return AndlineDeviceProofs.Overlay(context, _manager, _tokens, _cache);
    }

    [Test]
    public async Task ChatCertificateIsSignedForTheActiveLauncherIdentityOnly()
    {
        var request = new DefaultHttpContext();
        request.Request.Host = new HostString("example.org");
        request.Request.Scheme = "https";
        var config = Microsoft.Extensions.Options.Options.Create(new ServerSettings());
        await _manager.Storage.SetAsync(StorageConstants.SkinUrl, "https://example.org/skin");
        await _manager.Storage.SetAsync(StorageConstants.CloakUrl, "https://example.org/cape");
        var metadata = Json(await MinecraftHandler.GetMetaData(request, _signer, _manager, config));
        Assert.That(metadata.GetProperty("meta").GetProperty("feature.enable_profile_key").GetBoolean(), Is.True);
        Task<IResult> Certificate(string token)
        {
            request.Request.Headers.Authorization = "Bearer " + token;
            return PlayerCertificates.Issue(request, _manager, _tokens, _signer, _cache);
        }

        Assert.That(Status(await Certificate("invalid")), Is.EqualTo(401));
        Assert.That(Status(await Keep(_id)), Is.EqualTo(200));
        Assert.That(Status(await Certificate(_other)), Is.EqualTo(401));
        var cert = Json(await Certificate(_current));
        Assert.That(request.Response.Headers.CacheControl.ToString(), Does.Contain("no-store"));
        Assert.That(Status(await Certificate(_current)), Is.EqualTo(429));
        var keys = cert.GetProperty("keyPair");
        static byte[] Key(JsonElement field) => Convert.FromBase64String(string.Concat(
            field.GetString()!.Split('\n').Where(line => !line.StartsWith("-----"))));
        var publicKey = Key(keys.GetProperty("publicKey"));
        using var player = RSA.Create();
        player.ImportPkcs8PrivateKey(Key(keys.GetProperty("privateKey")), out _);
        Assert.That(player.ExportSubjectPublicKeyInfo(), Is.EqualTo(publicKey));

        var expiry = cert.GetProperty("expiresAt").GetDateTimeOffset();
        Assert.That(expiry, Is.GreaterThan(DateTimeOffset.UtcNow).And.LessThanOrEqualTo(DateTimeOffset.UtcNow.AddHours(1)));
        Assert.That(cert.GetProperty("refreshedAfter").GetDateTimeOffset(), Is.LessThan(expiry));
        using var issuer = RSA.Create();
        issuer.ImportFromPem(metadata.GetProperty("signaturePublickey").GetString());
        var legacy = expiry.ToUnixTimeMilliseconds().ToString(System.Globalization.CultureInfo.InvariantCulture)
                     + keys.GetProperty("publicKey").GetString();
        Assert.That(issuer.VerifyData(Encoding.ASCII.GetBytes(legacy),
            cert.GetProperty("publicKeySignature").GetBytesFromBase64(),
            HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1), Is.True);
        var signature = cert.GetProperty("publicKeySignatureV2").GetBytesFromBase64();
        var payload = Convert.FromHexString(_uuid.ToString("N") + expiry.ToUnixTimeMilliseconds().ToString("x16"))
            .Concat(publicKey).ToArray();
        bool Verify() => issuer.VerifyData(payload, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        Assert.That(Verify(), Is.True);
        payload[0] ^= 1;
        Assert.That(Verify(), Is.False);
        payload[0] ^= 1;
        payload[23] ^= 1;
        Assert.That(Verify(), Is.False);
        Assert.That(Status(await Join(_current)), Is.EqualTo(204));
    }

    private Task<IResult> Join(string token, string hash = Hash) => MinecraftHandler.Join(_manager, new JoinRequest
        { AccessToken = token, SelectedProfile = _uuid.ToString("N"), ServerId = hash });

    private Task<IResult> HasJoined(string hash = Hash) => MinecraftHandler.HasJoined(
        new DefaultHttpContext(), _manager, _signer, _cache, "Alex", hash, null);

    private Task<IResult> Keep(string id) => Signed("keep-only", new { uuid = _uuid, sessionId = id });

    private static string LaunchCode(IResult response)
    {
        var properties = Json(response).GetProperty("properties").EnumerateArray().ToArray();
        Assert.That(properties.Select(x => x.GetProperty("name").GetString()),
            Is.EquivalentTo(new[] { "textures", "andline_launch" }));
        var code = properties.Single(x => x.GetProperty("name").GetString() == "andline_launch")
            .GetProperty("value").GetString()!;
        Assert.That(code, Does.Match("^[a-f0-9]{64}$"));
        return code;
    }

    [Test]
    public async Task OnlyOneHasJoinedAndOneSignedRedemptionWin()
    {
        Assert.That(Status(await Join(_current, "")), Is.EqualTo(401));
        Assert.That(Status(await Join("invalid")), Is.EqualTo(401));
        Assert.That(Status(await Join(_current)), Is.EqualTo(204));
        Assert.That(Status(await HasJoined("bad")), Is.EqualTo(204));
        var profiles = await Task.WhenAll(HasJoined(), HasJoined());
        var code = LaunchCode(profiles.Single(r => Status(r) == 200));
        Assert.That(profiles.Count(r => Status(r) == 204), Is.EqualTo(1));
        var body = new { uuid = _uuid, code };
        Assert.That(Status(await Signed("redeem-launch", body, false)), Is.EqualTo(401));
        Assert.That(Status(await Signed("redeem-overlay", body)), Is.EqualTo(404));
        Assert.That(Status(await Signed("redeem-launch", new { uuid = Guid.NewGuid(), code })), Is.EqualTo(404));
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Signed("redeem-launch", body)));
        Assert.That(Json(results.Single(r => Status(r) == 200)).GetProperty("session_id").GetString(), Is.EqualTo(_id));
        Assert.That(results.Count(r => Status(r) == 404), Is.EqualTo(7));
    }

    [Test]
    public async Task OverlayRequiresLiveBearerAndSeparateOneUseSignature()
    {
        Assert.That(Status(await Overlay("invalid")), Is.EqualTo(401));
        var issued = Json(await Overlay(_current));
        Assert.That(issued.GetProperty("uuid").GetString(), Is.EqualTo(_uuid.ToString("D")));
        var code = issued.GetProperty("proof").GetString();
        Assert.That(code, Does.Match("^[a-f0-9]{64}$"));
        var body = new { uuid = _uuid, code };
        var nonce = Guid.NewGuid().ToString("N");
        Assert.That(Status(await Signed("redeem-launch", body)), Is.EqualTo(404));
        var response = Json(await Signed("redeem-overlay", body, nonce: nonce));
        Assert.That(response.GetProperty("ok").GetBoolean(), Is.True);
        Assert.That(response.GetProperty("session_id").GetString(), Is.EqualTo(_id));
        Assert.That(Status(await Signed("redeem-overlay", body, nonce: nonce)), Is.EqualTo(401));
        Assert.That(Status(await Signed("redeem-overlay", body)), Is.EqualTo(404));
    }

    [Test]
    public async Task ExpirationUsesSeparateDeadlines()
    {
        await Join(_current);
        var launch = LaunchCode(await HasJoined());
        var overlay = Json(await Overlay(_current)).GetProperty("proof").GetString();
        _clock.UtcNow = _clock.UtcNow.AddSeconds(30);
        Assert.That(Status(await Signed("redeem-overlay", new { uuid = _uuid, code = overlay })), Is.EqualTo(404));
        _clock.UtcNow = _clock.UtcNow.AddSeconds(30);
        Assert.That(Status(await Signed("redeem-launch", new { uuid = _uuid, code = launch })), Is.EqualTo(404));
    }

    [Test]
    public async Task KeepOnlySurvivesStaleProfileSaveAndReconnectAcrossLegacyRows()
    {
        var stale = (AuthUser)(await _manager.Users.GetUserByAccessToken(_other))!;
        var overlay = Json(await Overlay(_other)).GetProperty("proof").GetString();
        await Join(_legacy);
        var launch = LaunchCode(await HasJoined());
        await Join(_current);
        Assert.That(Status(await Keep(Guid.NewGuid().ToString("N"))), Is.EqualTo(404));
        Assert.That(await _manager.Users.GetUserByAccessToken(_other), Is.Not.Null);
        Assert.That(Json(await Keep(_id)).GetProperty("ok").GetBoolean(), Is.True);
        await stale.SaveUserAsync();
        Assert.That(await _manager.Users.GetUserByAccessToken(_other), Is.Null);
        Assert.That(await _manager.Users.GetUserByAccessToken(_legacy), Is.Null);
        Assert.That(Status(await Overlay(_other)), Is.EqualTo(401));
        Assert.That(Status(await Signed("redeem-overlay", new { uuid = _uuid, code = overlay })), Is.EqualTo(404));
        Assert.That(Status(await Signed("redeem-launch", new { uuid = _uuid, code = launch })), Is.EqualTo(404));
        Assert.That(Status(await Keep(stale.LauncherAuthSessions[1].SessionId)), Is.EqualTo(404));
        Assert.That(Status(await Keep(_id)), Is.EqualTo(200));
        Task<IResult> Restore(string token) => AuthIntegrationHandler.AuthWithToken(
            new DefaultHttpContext(), _manager, new MapsterMapper.Mapper(), _tokens, null!,
            new BaseUserPassword { AccessToken = token });
        Assert.That(Status(await Restore(_current)), Is.EqualTo(200));
        Assert.That(Status(await Restore(_other)), Is.EqualTo(400));
        var code = LaunchCode(await HasJoined());
        Assert.That(Json(await Signed("redeem-launch", new { uuid = _uuid, code }))
            .GetProperty("session_id").GetString(), Is.EqualTo(_id));
        Assert.That(Status(await Join(_other)), Is.EqualTo(401));
        Assert.That(Status(await Join(_current)), Is.EqualTo(204));
        Assert.That(LaunchCode(await HasJoined()), Is.Not.EqualTo(code));
    }

    [Test]
    public async Task StorageFailureRollsBackEveryDevice()
    {
        using var db = new SQLite.SQLiteConnection(Path.Combine(_root.FullName, "proofs", "data.db"));
        db.Execute("CREATE TABLE writes (id INTEGER)");
        db.Execute("""
            CREATE TRIGGER reject_second BEFORE UPDATE ON UserStorageItem BEGIN
              INSERT INTO writes VALUES(1);
              SELECT CASE WHEN (SELECT count(*) FROM writes) = 2 THEN RAISE(ABORT, 'test failure') END;
            END
            """);
        Assert.CatchAsync<SQLite.SQLiteException>(async () => await Keep(_id));
        Assert.That(await _manager.Users.GetUserByAccessToken(_other), Is.Not.Null);
        Assert.That(await _manager.Users.GetUserByAccessToken(_legacy), Is.Not.Null);
        Assert.That(db.ExecuteScalar<int>("SELECT count(*) FROM writes"), Is.Zero);
    }

    [Test]
    public async Task BanAndExpirationPreventKeepAndRedemption()
    {
        var proof = Json(await Overlay(_current)).GetProperty("proof").GetString();
        var account = (AuthUser)(await _manager.Users.GetUserByAccessToken(_current))!;
        await account.Block(false);
        Assert.That(Status(await Keep(_id)), Is.EqualTo(404));
        Assert.That(Status(await Signed("redeem-overlay", new { uuid = _uuid, code = proof })), Is.EqualTo(404));
        await account.Unblock(false);
        account.LauncherAuthSessions[0].ExpiresAtUtc = DateTime.UtcNow.AddSeconds(-1);
        await _manager.Users.UpdateUser(account);
        Assert.That(Status(await Keep(_id)), Is.EqualTo(404));
        Assert.That(await _manager.Users.GetUserByAccessToken(_other), Is.Not.Null);
    }

    [Test]
    public async Task InterleavedJoinsOnTwoDevicesStayIndependent()
    {
        var other = (AuthUser)(await _manager.Users.GetUserByAccessToken(_other))!;
        var otherId = other.LauncherAuthSessions[1].SessionId;
        await Join(_current);
        await Join(_other, "ab12");
        var first = LaunchCode(await HasJoined());
        var second = LaunchCode(await HasJoined("ab12"));
        Assert.That(Json(await Signed("redeem-launch", new { uuid = _uuid, code = second }))
            .GetProperty("session_id").GetString(), Is.EqualTo(otherId));
        Assert.That(Json(await Signed("redeem-launch", new { uuid = _uuid, code = first }))
            .GetProperty("session_id").GetString(), Is.EqualTo(_id));
    }

    [Test]
    public async Task DeviceCheckIsSignedAndBoundToOneLoginAndUuid()
    {
        var request = new { uuid = _uuid, username = "Alex", sessionId = _id };
        Assert.That(Status(await Signed("check-device", request, false)), Is.EqualTo(401));
        var result = Json(await Signed("check-device", request));
        Assert.That(result.EnumerateObject().Select(p => p.Name), Is.EquivalentTo(new[] { "ok", "active" }));
        Assert.That(result.GetProperty("active").GetBoolean(), Is.True);
        Assert.That(Json(await Signed("check-device", new { uuid = Guid.NewGuid(), username = "Alex", sessionId = _id }))
            .GetProperty("active").GetBoolean(), Is.False);
        Assert.That(Json(await Signed("check-device", new { uuid = _uuid, username = "alex", sessionId = _id }))
            .GetProperty("active").GetBoolean(), Is.False);
        Assert.That(Status(await Signed("revoke", request)), Is.EqualTo(200));
        Assert.That(Json(await Signed("check-device", request)).GetProperty("active").GetBoolean(), Is.False);
    }

    [TestCase(true)]
    [TestCase(false)]
    public async Task InvalidCapeDoesNotInvalidateSkinOrAppearInSignedProfile(bool validCape)
    {
        var png = await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "skin.png"));
        var offlinePage = Encoding.UTF8.GetBytes("<!doctype html><title>Сайт временно закрыт</title>");
        _manager.Integrations.TextureProvider = new TestTextures(png, validCape ? png : offlinePage);
        var user = (AuthUser)(await _manager.Users.GetUserByName("Alex"))!;
        user.TextureSkinGuid = Guid.NewGuid().ToString();
        user.TextureCloakGuid = Guid.NewGuid().ToString();
        user.TextureSkinUrl = "https://textures.example/skin";
        user.TextureCloakUrl = "https://textures.example/cape";
        await _manager.Users.UpdateUser(user);

        void CheckTextures(IResult response)
        {
            var property = Json(response).GetProperty("properties").EnumerateArray()
                .Single(x => x.GetProperty("name").GetString() == "textures");
            using var json = JsonDocument.Parse(property.GetProperty("value").GetBytesFromBase64());
            var textures = json.RootElement.GetProperty("textures");
            Assert.That(textures.GetProperty("SKIN").GetProperty("url").GetString(), Does.EndWith(user.TextureSkinGuid));
            Assert.That(textures.TryGetProperty("CAPE", out _), Is.EqualTo(validCape));
        }

        Assert.That(Status(await Join(_current)), Is.EqualTo(204));
        CheckTextures(await HasJoined());
        CheckTextures(await MinecraftHandler.GetProfile(new DefaultHttpContext(), _manager, _signer,
            _cache, _uuid.ToString("N")));
        var cape = await TextureIntegrationHandler.GetUserCloak(_manager, _cache, user.TextureCloakGuid);
        if (validCape) Assert.That(((IFileHttpResult)cape).ContentType, Is.EqualTo("image/png"));
        else Assert.That(Status(cape), Is.EqualTo(404));
        var skin = await TextureIntegrationHandler.GetUserSkin(_manager, user.TextureSkinGuid);
        Assert.That(((IFileHttpResult)skin).ContentType, Is.EqualTo("image/png"));
    }

    [Test]
    public async Task OtherProvidersKeepVanillaProfile()
    {
        await _manager.Storage.SetAsync(StorageConstants.AuthType, AuthType.Any);
        Assert.That(Status(await Join(_current)), Is.EqualTo(204));
        var properties = Json(await HasJoined()).GetProperty("properties").EnumerateArray();
        Assert.That(properties.Select(p => p.GetProperty("name").GetString()), Is.EqualTo(new[] { "textures" }));
    }
}
