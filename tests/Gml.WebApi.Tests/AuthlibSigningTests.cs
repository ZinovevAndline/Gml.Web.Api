using System.Security.Cryptography;
using System.Text;
using Gml.Web.Api.Core.Services;
using NUnit.Framework;

namespace Gml.WebApi.Tests;

[TestFixture]
public class AuthlibSigningTests
{
    [Test]
    public async Task ConcurrentInitializationAndRedeployKeepOneSigningIdentity()
    {
        var container = Directory.CreateTempSubdirectory();
        try
        {
            var api = Path.Combine(container.FullName, "gml", "api");
            var service = new SystemService(api, container.FullName);
            var keys = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => service.GetPublicKey()));
            Assert.That(keys.Distinct().Count(), Is.EqualTo(1));
            var afterUpdate = new SystemService(api, container.FullName);
            using var verifier = RSA.Create();
            verifier.ImportFromPem(keys[0]);
            var data = "dGVzdA==";
            var signature = Convert.FromBase64String(await afterUpdate.GetSignature(data));
            Assert.That(verifier.VerifyData(Encoding.UTF8.GetBytes(data), signature,
                HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1), Is.True);
        }
        finally { container.Delete(true); }
    }

    [Test]
    public async Task ReusesSigningKeyFromPriorApiOnFirstUpdate()
    {
        var container = Directory.CreateTempSubdirectory();
        try
        {
            using var prior = RSA.Create(2048);
            var backup = container.CreateSubdirectory("data/.gml-backend-updater/previous-api");
            var key = Path.Combine(backup.FullName, "private.key");
            await File.WriteAllTextAsync(key, prior.ExportRSAPrivateKeyPem());
            var service = new SystemService(Path.Combine(container.FullName, "gml", "api"), container.FullName);
            Assert.That(await service.GetPublicKey(), Is.EqualTo(prior.ExportSubjectPublicKeyInfoPem()));
            File.Delete(key);
            Assert.That(await service.GetPublicKey(), Is.EqualTo(prior.ExportSubjectPublicKeyInfoPem()));
        }
        finally { container.Delete(true); }
    }
}
