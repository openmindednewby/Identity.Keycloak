using System.Globalization;
using System.Net;
using System.Text.Json;
using Identity.Keycloak.Configuration;
using Identity.Keycloak.Services;
using Identity.Keycloak.Tests.Admin;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Identity.Keycloak.Tests.UserManagement;

internal sealed class FakeRealmUsers
{
    private const int KeycloakDefaultMax = 100;
    private const string Authority = "https://kc.test/realms/sample";
    private const string UsersPath = "/admin/realms/sample/users";

    private readonly FakeHttpMessageHandler _handler;

    public FakeRealmUsers(int count)
    {
        UserIds = Enumerable.Range(0, count).Select(IdOf).ToList();
        _handler = new FakeHttpMessageHandler(Respond);
    }

    public List<string> UserIds { get; }

    public Func<HttpResponseMessage>? TokenResponse { get; init; }

    public Func<int, HttpResponseMessage?>? PageResponse { get; init; }

    public Action<int>? AfterPage { get; set; }

    public IReadOnlyList<string> PageUrls => _handler.Requests.Select(r => r.Url).Where(IsPage).ToList();

    public static string IdOf(int number) => $"u-{number:D6}";

    public KeycloakUserManagementService CreateService() => new(
        new HttpClient(_handler),
        Options.Create(new KeycloakOptions { Authority = Authority }),
        Options.Create(new KeycloakAdminOptions { AdminClientId = "admin-cli", AdminClientSecret = "secret" }),
        NullLogger<KeycloakUserManagementService>.Instance);

    private static bool IsPage(string url) => new Uri(url).AbsolutePath == UsersPath;

    private static int Number(string url, string name, int otherwise) =>
        QueryHelpers.ParseQuery(new Uri(url).Query).TryGetValue(name, out var value)
            ? int.Parse(value.ToString(), CultureInfo.InvariantCulture)
            : otherwise;

    private HttpResponseMessage Respond(HttpRequestMessage request)
    {
        var url = request.RequestUri!.AbsoluteUri;
        if (url.EndsWith("/token", StringComparison.Ordinal))
            return TokenResponse?.Invoke() ?? FakeHttpMessageHandler.Json(HttpStatusCode.OK, """{"access_token":"tok"}""");
        return IsPage(url) ? RespondWithPage(url) : FakeHttpMessageHandler.Json(HttpStatusCode.OK, "[]");
    }

    private HttpResponseMessage RespondWithPage(string url)
    {
        var page = PageUrls.Count;
        if (PageResponse?.Invoke(page) is { } response)
            return response;
        var users = UserIds.Skip(Number(url, "first", 0)).Take(Number(url, "max", KeycloakDefaultMax))
            .Select(id => new { id, username = id, enabled = true }).ToList();
        AfterPage?.Invoke(page);
        return FakeHttpMessageHandler.Json(HttpStatusCode.OK, JsonSerializer.Serialize(users));
    }
}
