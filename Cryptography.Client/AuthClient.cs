using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class AuthClient(HttpClient http) : IDisposable
{
    private LoginResponse? session;

    public async Task RegisterAsync(RegisterRequest request, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await http.PostAsJsonAsync("api/auth/register", request, cancellationToken);
        response.EnsureSuccessStatusCode();
    }

    public async Task<UserResponse> LoginAsync(LoginRequest request, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await http.PostAsJsonAsync("api/auth/login", request, cancellationToken);
        response.EnsureSuccessStatusCode();

        LoginResponse? login = await response.Content.ReadFromJsonAsync<LoginResponse>(cancellationToken);
        if (login?.User == null || string.IsNullOrEmpty(login.AccessToken))
            throw new JsonException();

        session = login;
        return login.User;
    }

    public async Task LogoutAsync(CancellationToken cancellationToken)
    {
        LoginResponse? current = session;
        session = null;
        if (current == null)
            return;

        using HttpRequestMessage request = new(HttpMethod.Post, "api/auth/logout");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", current.AccessToken);
        using HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
            response.EnsureSuccessStatusCode();
    }

    public void Dispose()
    {
        session = null;
        http.Dispose();
    }
}
