using System.Net;
using Identity.Keycloak.Services;
using Identity.Keycloak.Tests.Admin;

namespace Identity.Keycloak.Tests.UserManagement;

public sealed class KeycloakUserManagementServiceUserListTests
{
    [Fact]
    public async Task GetUsersAsync_WhenUsersGetFails_ThrowsWithItsStatus()
    {
        var realm = new FakeRealmUsers(1) { PageResponse = _ => FakeHttpMessageHandler.Json(HttpStatusCode.ServiceUnavailable, "{}") };

        var act = () => realm.CreateService().GetUsersAsync();

        var ex = await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ex.StatusCode);
    }

    [Fact]
    public async Task GetUsersAsync_WhenTokenRequestFails_ThrowsWithItsStatus()
    {
        var realm = new FakeRealmUsers(1) { TokenResponse = () => FakeHttpMessageHandler.Json(HttpStatusCode.Unauthorized, "{}") };

        var act = () => realm.CreateService().GetUsersAsync();

        var ex = await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Equal(HttpStatusCode.Unauthorized, ex.StatusCode);
    }

    [Fact]
    public async Task GetUsersAsync_WhenConnectionFails_ThrowsKeycloakUserListException()
    {
        var refused = new HttpRequestException("Connection refused");
        var realm = new FakeRealmUsers(1) { PageResponse = _ => throw refused };

        var act = () => realm.CreateService().GetUsersAsync();

        var ex = await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Same(refused, ex.InnerException);
    }

    [Fact]
    public async Task GetUsersAsync_WhenRequestTimesOut_ThrowsKeycloakUserListException()
    {
        var timeout = new TaskCanceledException("The request timed out");
        var realm = new FakeRealmUsers(1) { PageResponse = _ => throw timeout };

        var act = () => realm.CreateService().GetUsersAsync();

        var ex = await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Same(timeout, ex.InnerException);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("<html>")]
    public async Task GetUsersAsync_WhenBodyIsNotAList_ThrowsKeycloakUserListException(string body)
    {
        var realm = new FakeRealmUsers(1) { PageResponse = _ => FakeHttpMessageHandler.Json(HttpStatusCode.OK, body) };

        var act = () => realm.CreateService().GetUsersAsync();

        await Assert.ThrowsAsync<KeycloakUserListException>(act);
    }

    [Fact]
    public async Task GetUsersAsync_WithNoUsers_ReturnsEmptyList()
    {
        var realm = new FakeRealmUsers(0);

        var users = await realm.CreateService().GetUsersAsync();

        Assert.Empty(users);
    }

    [Theory]
    [InlineData(101)]
    [InlineData(499)]
    [InlineData(500)]
    [InlineData(501)]
    [InlineData(999)]
    [InlineData(1200)]
    public async Task GetUsersAsync_WithMoreUsersThanTheServerDefault_ReturnsEveryUserOnce(int count)
    {
        var realm = new FakeRealmUsers(count);

        var users = await realm.CreateService().GetUsersAsync();

        Assert.Equal(Enumerable.Range(0, count).Select(FakeRealmUsers.IdOf), users.Select(u => u.Id));
    }

    [Fact]
    public async Task GetUsersAsync_WhenALaterPageFails_ThrowsKeycloakUserListException()
    {
        var realm = new FakeRealmUsers(1200)
        {
            PageResponse = page => page == 2 ? FakeHttpMessageHandler.Json(HttpStatusCode.BadGateway, "{}") : null,
        };

        var act = () => realm.CreateService().GetUsersAsync();

        var ex = await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Equal(HttpStatusCode.BadGateway, ex.StatusCode);
    }

    [Fact]
    public async Task GetUsersAsync_WhenAUserIsDeletedBetweenPages_ReturnsEveryRemainingUser()
    {
        var realm = new FakeRealmUsers(1200);
        realm.AfterPage = page =>
        {
            if (page == 1)
                realm.UserIds.RemoveAt(3);
        };

        var users = await realm.CreateService().GetUsersAsync();

        Assert.Equal(Enumerable.Range(0, 1200).Where(n => n != 3).Select(FakeRealmUsers.IdOf), users.Select(u => u.Id));
    }

    [Fact]
    public async Task GetUsersAsync_WhenTheListChangesOnEveryPage_ThrowsAfterThreeTries()
    {
        var realm = new FakeRealmUsers(1200);
        realm.AfterPage = _ => realm.UserIds.RemoveAt(0);

        var act = () => realm.CreateService().GetUsersAsync();

        await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Equal(6, realm.PageUrls.Count);
    }

    [Fact]
    public async Task GetUsersAsync_WhenTheRealmIsOverTheLimit_ThrowsInsteadOfCuttingTheList()
    {
        var realm = new FakeRealmUsers(50_001);

        var act = () => realm.CreateService().GetUsersAsync();

        await Assert.ThrowsAsync<KeycloakUserListException>(act);
        Assert.Equal(100, realm.PageUrls.Count);
    }

    [Fact]
    public async Task GetUsersAsync_WithATenant_FiltersEveryPageByIt()
    {
        var tenantId = Guid.Parse("7c9e6679-7425-40de-944b-e07fc1f90ae7");
        var realm = new FakeRealmUsers(501);

        await realm.CreateService().GetUsersAsync(tenantId);

        Assert.Equal(2, realm.PageUrls.Count);
        Assert.All(realm.PageUrls, url => Assert.Contains("q=tenantId%3A7c9e6679-7425-40de-944b-e07fc1f90ae7", url));
    }

    [Fact]
    public async Task GetUsersAsync_WhenTheCallerCancelsBetweenPages_StopsWithTheCancellation()
    {
        using var source = new CancellationTokenSource();
        var realm = new FakeRealmUsers(1200) { AfterPage = _ => source.Cancel() };

        var act = () => realm.CreateService().GetUsersAsync(cancellationToken: source.Token);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(act);
        Assert.Single(realm.PageUrls);
    }
}
