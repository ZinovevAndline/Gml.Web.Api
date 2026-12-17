using Gml.Web.Api.Core.Handlers;
using Microsoft.AspNetCore.Http;
using NUnit.Framework;

namespace Gml.WebApi.Tests;

[TestFixture]
public class LauncherEconomyTests
{
    [TestCase("")]
    [TestCase("Basic example")]
    public async Task QueryUuidCannotReplaceLauncherSession(string authorization)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = authorization;
        context.Request.QueryString = new QueryString("?uuid=" + Guid.NewGuid());
        var result = await AuthIntegrationHandler.PlayerEconomy(context, null!, null!);
        Assert.That(((IStatusCodeHttpResult)result).StatusCode, Is.EqualTo(401));
        Assert.That(context.Response.Headers.CacheControl.ToString(), Does.Contain("no-store"));
    }
}
