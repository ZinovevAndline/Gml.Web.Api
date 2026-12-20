using System.Security.Cryptography;
using System.Text;

namespace Gml.Web.Api.Core.Services;

public class SystemService : ISystemService
{
    private static readonly SemaphoreSlim KeyLock = new(1, 1);
    private readonly string _privateKey;
    private readonly string[] _legacyKeys;

    public SystemService() : this(Directory.GetCurrentDirectory(), "/home/container") { }

    internal SystemService(string workingDirectory, string container)
    {
        var local = Path.Combine(workingDirectory, "private.key");
        if (workingDirectory == Path.Combine(container, "gml", "api"))
        {
            // The updater replaces the whole api directory on each release.
            _privateKey = Path.Combine(container, "data", "authlib-keys", "private.key");
            _legacyKeys = [local, Path.Combine(container, "data", ".gml-backend-updater", "previous-api", "private.key")];
        }
        else
        {
            _privateKey = local;
            _legacyKeys = [];
        }
    }

    public async Task<string> GetPublicKey()
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(await GetPrivateKey());
        return rsa.ExportSubjectPublicKeyInfoPem();
    }

    public async Task<string> GetPrivateKey()
    {
        if (File.Exists(_privateKey))
            return await File.ReadAllTextAsync(_privateKey);

        await KeyLock.WaitAsync();
        try
        {
            if (File.Exists(_privateKey))
                return await File.ReadAllTextAsync(_privateKey);

            var previous = _legacyKeys.FirstOrDefault(File.Exists);
            using var rsa = RSA.Create(4096);
            if (previous != null)
                rsa.ImportFromPem(await File.ReadAllTextAsync(previous));

            var pem = rsa.ExportPkcs8PrivateKeyPem();
            Directory.CreateDirectory(Path.GetDirectoryName(_privateKey)!);
            var temp = _privateKey + "." + Guid.NewGuid().ToString("N");
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                await using (var stream = new FileStream(temp, options))
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(pem));
                File.Move(temp, _privateKey);
                return pem;
            }
            finally
            {
                File.Delete(temp);
            }
        }
        finally
        {
            KeyLock.Release();
        }
    }

    public async Task<string> GetSignature(string data)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(await GetPrivateKey());
        // Authlib property signatures use the SHA1withRSA wire format.
        var signature = rsa.SignData(Encoding.UTF8.GetBytes(data), HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        return Convert.ToBase64String(signature);
    }

    public async Task<string> GetBase64FromImageFile(IFormFile file)
    {
        using var ms = new MemoryStream();
        await file.CopyToAsync(ms);
        return Convert.ToBase64String(ms.ToArray());
    }
}
