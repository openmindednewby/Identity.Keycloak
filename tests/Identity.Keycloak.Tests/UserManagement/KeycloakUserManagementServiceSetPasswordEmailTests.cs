using System.Net;
using Identity.Keycloak.Configuration;
using Identity.Keycloak.Services;
using Identity.Keycloak.Tests.Admin;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.Keycloak.Tests.UserManagement;

public sealed class KeycloakUserManagementServiceSetPasswordEmailTests
{
    private const string Authority = "https://kc.test/realms/tenant";
    private const string AdminBase = "https://kc.test/admin/realms/tenant";
    private const string TokenJson = """{"access_token":"tok","expires_in":300,"refresh_expires_in":0,"token_type":"Bearer","scope":"profile email"}""";

    [Fact]
    public async Task SendSetPasswordEmailAsync_WithExistingUser_PutsUpdatePasswordAction()
    {
        var handler = CreateHandler(HttpStatusCode.NoContent);
        var service = CreateService(handler);

        var sent = await service.SendSetPasswordEmailAsync("u-1");

        Assert.True(sent);
        var request = handler.Requests.Single(r => r.Url == $"{AdminBase}/users/u-1/execute-actions-email");
        Assert.Equal(HttpMethod.Put, request.Method);
        Assert.Equal("Bearer tok", request.Authorization);
        Assert.Equal("""["UPDATE_PASSWORD"]""", request.Body);
    }

    [Fact]
    public async Task SendSetPasswordEmailAsync_WhenKeycloakRejects_ReturnsFalse()
    {
        var handler = CreateHandler(HttpStatusCode.InternalServerError);
        var service = CreateService(handler);

        var sent = await service.SendSetPasswordEmailAsync("u-1");

        Assert.False(sent);
    }

    private static FakeHttpMessageHandler CreateHandler(HttpStatusCode executeActionsStatus) =>
        new(request => request.RequestUri!.AbsoluteUri.EndsWith("/protocol/openid-connect/token", StringComparison.Ordinal)
            ? FakeHttpMessageHandler.Json(HttpStatusCode.OK, TokenJson)
            : FakeHttpMessageHandler.Json(executeActionsStatus, "{}"));

    private static KeycloakUserManagementService CreateService(FakeHttpMessageHandler handler) =>
        new(
            new HttpClient(handler),
            Options.Create(new KeycloakOptions { Authority = Authority }),
            Options.Create(new KeycloakAdminOptions { AdminClientId = "tenant-admin-cli", AdminClientSecret = "secret" }),
            NullLogger<KeycloakUserManagementService>.Instance);
}
