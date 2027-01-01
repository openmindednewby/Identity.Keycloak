using System.Net;

namespace Identity.Keycloak.Services;

/// <summary>Thrown when Keycloak does not return the complete list of users.</summary>
public sealed class KeycloakUserListException : HttpRequestException
{
    /// <summary>Creates the exception with the reason the list is not complete.</summary>
    public KeycloakUserListException(string reason, HttpStatusCode? statusCode = null, Exception? inner = null)
        : base($"Failed to read the complete list of users: {reason}. Status: {statusCode}", inner, statusCode)
    {
    }
}
