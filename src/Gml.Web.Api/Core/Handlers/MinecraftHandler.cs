using System.Diagnostics;
using System.Text;
using Gml.Core.Helpers.User;
using Gml.Dto.Minecraft.AuthLib;
using Gml.Models.Converters;
using Gml.Models.User;
using Microsoft.Extensions.Caching.Memory;
using Gml.Web.Api.Core.Options;
using Gml.Web.Api.Core.Services;
using GmlCore.Interfaces;
using GmlCore.Interfaces.Enums;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;
using Newtonsoft.Json;

namespace Gml.Web.Api.Core.Handlers;

public class MinecraftHandler : IMinecraftHandler
{
    public static async Task<IResult> GetMetaData(HttpContext context, ISystemService systemService,
        IGmlManager gmlManager,
        IOptions<ServerSettings> options)
    {
        var skinsAddresses = options.Value.SkinDomains.ToList();
        var hostValue = context.Request.Headers["X-Forwarded-Host"].FirstOrDefault() ?? context.Request.Host.Value;
        var address = new Uri($"{context.Request.Scheme}://{hostValue}");

        skinsAddresses.AddRange(await GetEnvironmentAddress(gmlManager));
        skinsAddresses.Add($"{address.Host}");
        skinsAddresses.Add($".{address.Host}");

        skinsAddresses = skinsAddresses.Distinct().ToList();

        var metadataResponse = new MetadataResponse
        {
            SkinDomains = skinsAddresses.ToArray(),
            Meta =
            {
                ServerName = options.Value.ProjectName,
                ImplementationVersion = options.Value.ProjectVersion
            },
            SignaturePublicKey = await systemService.GetPublicKey()
        };

        return Results.Ok(metadataResponse);
    }

    private static async Task<string[]> GetEnvironmentAddress(IGmlManager gmlManager)
    {
        var domains = new List<string>();
        var skinService = await gmlManager.Integrations.GetSkinServiceAsync();
        var cloakService = await gmlManager.Integrations.GetCloakServiceAsync();

        if (!string.IsNullOrWhiteSpace(skinService))
        {
            var skinUri = new Uri(skinService);

            domains.Add(skinUri.Host);
            domains.Add($".{skinUri.Host}");
        }

        if (!string.IsNullOrWhiteSpace(cloakService))
        {
            var cloakUri = new Uri(cloakService);

            domains.Add(cloakUri.Host);
            domains.Add($".{cloakUri.Host}");
        }

        return domains.ToArray();
    }

    public static async Task<IResult> HasJoined(HttpContext context, IGmlManager gmlManager,
        ISystemService systemService, IMemoryCache cache, string userName,
        string serverId,
        string? ip)
    {
        context.Response.Headers.CacheControl = "private, no-store";
        GmlCore.Interfaces.User.IUser? user;
        string? launch = null;
        if (await gmlManager.Integrations.GetAuthType() != AuthType.Andline)
        {
            user = await gmlManager.Users.GetUserByName(userName);
            if (user is null || string.IsNullOrEmpty(userName) || user.IsBanned ||
                !await gmlManager.Users.CanJoinToServer(user, serverId))
                return Results.NoContent();
        }
        else
        {
            if (string.IsNullOrWhiteSpace(userName) || string.IsNullOrWhiteSpace(serverId))
                return Results.NoContent();

            // Select the pending handshake, including historical case-variant rows.
            // Re-read by login under the UUID lock before consuming anything.
            var candidates = (await gmlManager.Users.GetUsers()).OfType<AuthUser>()
                .Where(row => string.Equals(row.Name, userName, StringComparison.OrdinalIgnoreCase)
                    && UserProcedures.PendingDevice(row, serverId) != null)
                .Take(2).ToArray();
            if (candidates.Length != 1 || !Guid.TryParse(candidates[0].Uuid, out var uuid) || uuid == Guid.Empty)
                return Results.NoContent();

            var stripe = AuthIntegrationHandler.SessionLockForUuid(uuid);
            await stripe.WaitAsync(context.RequestAborted);
            try
            {
                var deviceUser = await gmlManager.Storage.GetUserAsync<AuthUser>(candidates[0].Name,
                    new System.Text.Json.JsonSerializerOptions { Converters = { new SessionConverter() } });
                user = deviceUser;
                if (deviceUser == null || user.IsBanned || !Guid.TryParse(user.Uuid, out var current) || current != uuid
                    || !string.Equals(user.Name, userName, StringComparison.OrdinalIgnoreCase))
                    return Results.NoContent();

                var device = UserProcedures.PendingDevice(deviceUser, serverId);
                if (device == null || AndlineDeviceProofs.Active([deviceUser], null, device.TokenHash) != device
                    || !await gmlManager.Users.CanJoinToServer(user, serverId))
                    return Results.NoContent();

                launch = AndlineDeviceProofs.Issue(cache, uuid, AndlineDeviceProofs.Purpose.Launch, device);
                if (launch == null) return Results.NoContent();
            }
            finally { stripe.Release(); }
        }

        var profile = new Profile
        {
            Id = user.Uuid,
            Name = user.Name,
            Properties = []
        };

        var textureProtocol = EnumExtensions.GetDisplayName(gmlManager.LauncherInfo.StorageSettings.TextureProtocol)
                                  ?.ToLower()
                              ?? EnumExtensions.GetDisplayName(TextureProtocol.Https).ToLower();

        var hostValue = context.Request.Headers["X-Forwarded-Host"].FirstOrDefault() ?? context.Request.Host.Value;
        var address = $"{textureProtocol}://{hostValue}";

        var texture = new PropertyTextures
        {
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ProfileName = user.Name,
            ProfileId = user.Uuid,
            Textures = new Textures
            {
                Skin = !string.IsNullOrEmpty(user.TextureSkinGuid)
                    ? new SkinCape
                    {
                        Url = string.Concat(address, $"/api/v1/integrations/texture/skins/{user.TextureSkinGuid}"),
                        Metadata = user.IsSlim ? new SkinMetadata { Model = "slim" } : null
                    }
                    : null,
                Cape = !string.IsNullOrEmpty(user.TextureCloakGuid)
                    ? new SkinCape
                    {
                        Url = string.Concat(address, $"/api/v1/integrations/texture/capes/{user.TextureCloakGuid}")
                    }
                    : null
            }
        };

        if (!string.IsNullOrEmpty(user.TextureSkinGuid))
        {
            texture.Textures.Skin = new SkinCape
            {
                Url = string.Concat(address, $"/api/v1/integrations/texture/skins/{user.TextureSkinGuid}"),
                Metadata = user.IsSlim ? new SkinMetadata { Model = "slim" } : null
            };
        }

        if (!string.IsNullOrEmpty(user.TextureCloakGuid))
        {
            texture.Textures.Cape = new SkinCape
            {
                Url = string.Concat(address, $"/api/v1/integrations/texture/capes/{user.TextureCloakGuid}")
            };
        }

        Debug.WriteLine(string.Join(Environment.NewLine, texture.Textures.Skin?.Url, texture.Textures.Cape?.Url));

        var jsonData = JsonConvert.SerializeObject(texture);

        Debug.WriteLine($"New user {jsonData}");

        var base64Value = Convert.ToBase64String(Encoding.UTF8.GetBytes(jsonData));
        var signature = await systemService.GetSignature(base64Value);

        profile.Properties.Add(new ProfileProperties
        {
            Value = base64Value,
            Signature = signature
        });

        if (launch != null)
        {
            profile.Properties.Add(new ProfileProperties
            {
                Name = "andline_launch",
                Value = launch,
                Signature = await systemService.GetSignature(launch)
            });
        }
        return Results.Ok(profile);
    }

    public static async Task<IResult> Join(IGmlManager gmlManager, JoinRequest joinDto)
    {
        if (!Guid.TryParse(joinDto.SelectedProfile, out var uuid) || uuid == Guid.Empty
            || string.IsNullOrWhiteSpace(joinDto.ServerId))
            return Results.Unauthorized();

        // In online mode Minecraft sends the signed hexadecimal SHA-1
        // server hash. The server must also enforce online-mode=true.
        if (await gmlManager.Integrations.GetAuthType() == AuthType.Andline)
        {
            var hash = joinDto.ServerId.StartsWith('-') ? joinDto.ServerId[1..] : joinDto.ServerId;
            if (hash.Length is < 1 or > 40 || !hash.All(char.IsAsciiHexDigitLower))
                return Results.Unauthorized();
        }

        var stripe = AuthIntegrationHandler.SessionLockForUuid(uuid);
        await stripe.WaitAsync();
        try
        {
            return await gmlManager.Users.ValidateUser(joinDto.SelectedProfile, joinDto.ServerId, joinDto.AccessToken)
                ? Results.NoContent() : Results.Unauthorized();
        }
        finally { stripe.Release(); }
    }

    public static async Task<IResult> GetProfile(HttpContext context, IGmlManager gmlManager,
        ISystemService systemService, string uuid,
        bool unsigned = false)
    {
        var guid = Guid.Parse(uuid);

        var guidUuid = guid.ToString().ToUpper();

        var user = await gmlManager.Users.GetUserByUuid(guidUuid);

        if (user is null || string.IsNullOrEmpty(guidUuid) || user.IsBanned) return Results.NoContent();

        var profile = new Profile
        {
            Id = uuid,
            Name = user.Name,
            Properties = []
        };

        var textureProtocol = EnumExtensions.GetDisplayName(gmlManager.LauncherInfo.StorageSettings.TextureProtocol)
                                  ?.ToLower()
                              ?? EnumExtensions.GetDisplayName(TextureProtocol.Https).ToLower();

        var hostValue = context.Request.Headers["X-Forwarded-Host"].FirstOrDefault() ?? context.Request.Host.Value;
        var address = $"{textureProtocol}://{hostValue}";

        var texture = new PropertyTextures
        {
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
            ProfileName = user.Name,
            ProfileId = uuid,
            SignatureRequired = !unsigned,
            Textures = new Textures
            {
                Skin = !string.IsNullOrEmpty(user.TextureSkinGuid)
                    ? new SkinCape
                    {
                        Url = string.Concat(address, $"/api/v1/integrations/texture/skins/{user.TextureSkinGuid}"),
                        Metadata = user.IsSlim ? new SkinMetadata { Model = "slim" } : null
                    }
                    : null,
                Cape = !string.IsNullOrEmpty(user.TextureCloakGuid)
                    ? new SkinCape
                    {
                        Url = string.Concat(address, $"/api/v1/integrations/texture/capes/{user.TextureCloakGuid}")
                    }
                    : null
            }
        };

        //Debug.WriteLine(string.Join(Environment.NewLine, texture.Textures.Skin.Url, texture.Textures.Cape?.Url));

        var jsonData = JsonConvert.SerializeObject(texture);

        Debug.WriteLine($"New user {jsonData}");

        var base64Value = Convert.ToBase64String(Encoding.UTF8.GetBytes(jsonData));
        var signature = await systemService.GetSignature(base64Value);

        profile.Properties.Add(new ProfileProperties
        {
            Value = base64Value,
            Signature = signature
        });

        return Results.Ok(profile);
    }

    public static Task<IResult> GetPlayersUuids(ISystemService systemService)
    {
        return Task.FromResult(Results.Ok());
    }

    public static Task<IResult> GetPlayerAttribute(ISystemService systemService)
    {
        return Task.FromResult(Results.Ok());
    }

    public static async Task<IResult> GetUserUuidByName(HttpContext context, IGmlManager gmlManager, string name)
    {
        var user = await gmlManager.Users.GetUserByName(name);

        if (user is null)
        {
            return Results.Ok(new
            {
                name = name,
                id = Guid.Empty.ToString().Replace("-", string.Empty).ToLower()
            });
        }

        return Results.Ok(new
        {
            name = user.Name,
            id = user.Uuid.Replace("-", string.Empty).ToLower()
        });
    }

    public static async Task<IResult> GetUsersUuidByNames(HttpContext context, IGmlManager gmlManager,
        [FromBody] string[] names)
    {
        List<object> items = new();

        foreach (var name in names)
        {
            var user = await gmlManager.Users.GetUserByName(name);

            if (user is not null)
            {
                items.Add(new
                {
                    name = user.Name,
                    id = user.Uuid.Replace("-", string.Empty).ToLower()
                });
            }
        }

        return Results.Ok(items);
    }
}
