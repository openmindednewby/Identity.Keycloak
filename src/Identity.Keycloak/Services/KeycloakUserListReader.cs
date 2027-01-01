using System.Net.Http.Json;
using Identity.Keycloak.Admin;

namespace Identity.Keycloak.Services;

internal static class KeycloakUserListReader
{
    private const int PageSize = 500;
    private const int MaxPages = 100;
    private const int MaxTries = 3;

    public static async Task<IReadOnlyList<KeycloakUser>> ReadAsync(
        HttpClient httpClient,
        Func<string, string> adminApiUrl,
        Guid? tenantId,
        CancellationToken cancellationToken)
    {
        var attributeQuery = tenantId.HasValue ? $"tenantId:{tenantId}" : null;
        for (var attempt = 0; attempt < MaxTries; attempt++)
        {
            var users = await ReadUnchangedAsync(first => ReadPageAsync(httpClient, adminApiUrl, attributeQuery, first, cancellationToken));
            if (users is not null)
                return users;
        }

        throw new KeycloakUserListException($"it changed during each of {MaxTries} tries");
    }

    private static async Task<IReadOnlyList<KeycloakUser>?> ReadUnchangedAsync(Func<int, Task<List<KeycloakUser>>> readPage)
    {
        var page = await readPage(0);
        var users = new List<KeycloakUser>(page);
        var pages = 1;
        while (page.Count >= PageSize)
        {
            if (pages == MaxPages)
                throw new KeycloakUserListException($"it is longer than {MaxPages} pages of {PageSize}");

            page = await readPage(users.Count - 1);
            var startsAtLastUser = page.Count > 0 && string.Equals(page[0].Id, users[^1].Id, StringComparison.Ordinal);
            if (!startsAtLastUser)
                return null;
            users.AddRange(page.Skip(1));
            pages++;
        }

        return users;
    }

    private static async Task<List<KeycloakUser>> ReadPageAsync(
        HttpClient httpClient,
        Func<string, string> adminApiUrl,
        string? attributeQuery,
        int first,
        CancellationToken cancellationToken)
    {
        var query = new KeycloakUserQuery { AttributeQuery = attributeQuery, First = first, Max = PageSize };
        using var response = await httpClient.GetAsync(adminApiUrl("users" + query.ToQueryString()), cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<KeycloakUser>>(cancellationToken)
            ?? throw new KeycloakUserListException("the response holds no list", response.StatusCode);
    }
}
