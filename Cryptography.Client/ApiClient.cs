using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class ApiClient(HttpClient http, FileTransferLimits? limits = null) : IDisposable
{
    private LoginResponse? session;
    public FileTransferLimits TransferLimits { get; } = limits ?? new FileTransferLimits();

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

        using HttpResponseMessage response = await SendAsync(HttpMethod.Post, "api/auth/logout", current, cancellationToken);
        if (response.StatusCode != HttpStatusCode.Unauthorized)
            response.EnsureSuccessStatusCode();
    }

    public async Task<ContactsResponse> GetContactsAsync(CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, "api/contacts", RequireSession(), cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<ContactsResponse>(cancellationToken) ?? throw new JsonException();
    }

    public async Task<UserResponse?> SearchContactAsync(string login, CancellationToken cancellationToken)
    {
        string path = "api/contacts/search?login=" + Uri.EscapeDataString(login);
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, path, RequireSession(), cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
            return null;

        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<UserResponse>(cancellationToken) ?? throw new JsonException();
    }

    public Task SendContactRequestAsync(ContactTarget target, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Post, "api/contacts/requests", cancellationToken, target);

    public Task AcceptContactAsync(Guid requestId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Post, $"api/contacts/requests/{requestId}/accept", cancellationToken);

    public Task RejectContactAsync(Guid requestId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Delete, $"api/contacts/requests/{requestId}", cancellationToken);

    public Task RemoveContactAsync(Guid contactId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Delete, $"api/contacts/{contactId}", cancellationToken);

    public async Task<List<RoomResponse>> GetRoomsAsync(CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, "api/rooms", RequireSession(), cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<List<RoomResponse>>(cancellationToken) ?? throw new JsonException();
    }

    public Task CreateRoomAsync(CreateRoomRequest room, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Post, "api/rooms", cancellationToken, room);

    public Task JoinRoomAsync(Guid roomId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Put, $"api/rooms/{roomId}/connection", cancellationToken);

    public Task LeaveRoomAsync(Guid roomId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Delete, $"api/rooms/{roomId}/connection", cancellationToken);

    public Task CloseRoomAsync(Guid roomId, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Delete, $"api/rooms/{roomId}", cancellationToken);

    public async Task<Guid> StartKeyExchangeAsync(Guid roomId, CancellationToken cancellationToken) =>
        (await ReadKeyExchangeAsync(HttpMethod.Post, $"api/rooms/{roomId}/key-exchange", cancellationToken)).Id;

    public Task<RoomKeyExchangeResponse> GetKeyExchangeAsync(Guid roomId, Guid exchangeId, CancellationToken cancellationToken) =>
        ReadKeyExchangeAsync(HttpMethod.Get, $"api/rooms/{roomId}/key-exchange/{exchangeId}", cancellationToken);

    public Task PublishRoomKeyAsync(Guid roomId, Guid exchangeId, byte[] publicKey, CancellationToken cancellationToken) =>
        ChangeAsync(HttpMethod.Put, $"api/rooms/{roomId}/key-exchange/{exchangeId}", cancellationToken,
            new PublishRoomKeyRequest { PublicKey = publicKey });

    public async Task SendFragmentAsync(Guid roomId, Guid exchangeId, CiphertextFragment fragment, CancellationToken cancellationToken)
    {
        string path = $"api/rooms/{roomId}/key-exchange/{exchangeId}/fragments";
        long started = Environment.TickCount64;
        bool retried = false;
        while (true)
        {
            try
            {
                using HttpResponseMessage response = await SendAsync(HttpMethod.Post, path, RequireSession(), cancellationToken,
                    JsonContent.Create(fragment));
                if (response.StatusCode != HttpStatusCode.TooManyRequests || Environment.TickCount64 - started >= 120_000)
                {
                    response.EnsureSuccessStatusCode();
                    return;
                }
            }
            catch (Exception exception) when (!retried && !cancellationToken.IsCancellationRequested && IsTemporarySendError(exception))
            {
                retried = true;
                await Task.Delay(250, cancellationToken);
                continue;
            }

            await Task.Delay(1000, cancellationToken);
        }
    }

    private static bool IsTemporarySendError(Exception exception) =>
        exception is OperationCanceledException or HttpRequestException
        { StatusCode: null or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout or HttpStatusCode.RequestTimeout };

    public async Task<CiphertextFragment?> ReceiveFragmentAsync(Guid roomId, Guid exchangeId, CancellationToken cancellationToken)
    {
        string path = $"api/rooms/{roomId}/key-exchange/{exchangeId}/fragments/receive";
        using HttpResponseMessage response = await SendAsync(HttpMethod.Post, path, RequireSession(), cancellationToken);
        if (response.StatusCode == HttpStatusCode.NoContent)
            return null;

        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<CiphertextFragment>(cancellationToken) ?? throw new JsonException();
    }

    private async Task<RoomKeyExchangeResponse> ReadKeyExchangeAsync(HttpMethod method, string path, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await SendAsync(method, path, RequireSession(), cancellationToken);
        response.EnsureSuccessStatusCode();
        RoomKeyExchangeResponse? exchange = await response.Content.ReadFromJsonAsync<RoomKeyExchangeResponse>(cancellationToken);
        return exchange == null || exchange.Id == Guid.Empty ? throw new JsonException() : exchange;
    }

    private async Task ChangeAsync(HttpMethod method, string path, CancellationToken cancellationToken, object? body = null)
    {
        using HttpResponseMessage response = await SendAsync(method, path, RequireSession(), cancellationToken,
            body == null ? null : JsonContent.Create(body));
        response.EnsureSuccessStatusCode();
    }

    private LoginResponse RequireSession() => session ?? throw new HttpRequestException("Сеанс завершён.", null, HttpStatusCode.Unauthorized);

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, LoginResponse current,
        CancellationToken cancellationToken, HttpContent? content = null)
    {
        using HttpRequestMessage request = new(method, path) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", current.AccessToken);
        HttpResponseMessage response = await http.SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.Unauthorized && ReferenceEquals(session, current))
            session = null;

        return response;
    }

    public void Dispose()
    {
        session = null;
        http.Dispose();
    }
}
