using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Cryptography.Contracts;
using Cryptography.Server.Authentication;
using Cryptography.Server.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;

namespace Cryptography.Tests;

public class AuthApiTests : ServerApiTests
{
    [Test]
    public async Task RegisterLoginAndGetCurrentUser()
    {
        UserResponse user = await Register();
        LoginResponse session = await Login("ALICE");
        Assert.That(session.User, Is.EqualTo(user));
        Assert.That(session.AccessToken, Has.Length.EqualTo(43));
        Assert.That(session.ExpiresAt, Is.EqualTo(Clock.GetUtcNow().AddHours(1)));
        using HttpResponseMessage response = await GetMe(session.AccessToken);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(response.Headers.CacheControl?.NoStore, Is.True);
        Assert.That(await response.Content.ReadFromJsonAsync<UserResponse>(), Is.EqualTo(user));
        string json = await response.Content.ReadAsStringAsync();
        Assert.That(json, Does.Not.Contain("password").IgnoreCase);
    }

    [Test]
    public async Task ConcurrentRegistrationsEnforceUniqueLogin()
    {
        Task<HttpResponseMessage>[] requests = new[] { "Alice", "alice", "ALICE" }
            .Select(login => Client.PostAsJsonAsync("api/auth/register", new RegisterRequest { Login = login, Password = "password12345" }))
            .ToArray();
        HttpResponseMessage[] responses = await Task.WhenAll(requests);
        try
        {
            Assert.That(responses.Count(response => response.StatusCode == HttpStatusCode.Created), Is.EqualTo(1));
            Assert.That(responses.Count(response => response.StatusCode == HttpStatusCode.Conflict), Is.EqualTo(2));
        }
        finally
        {
            foreach (HttpResponseMessage response in responses)
                response.Dispose();
        }
    }

    [TestCase("ab", "password12345")]
    [TestCase("имя", "password12345")]
    [TestCase("alice bob", "password12345")]
    [TestCase("alice'--", "password12345")]
    [TestCase("Alice", "short")]
    [TestCase("Alice", "")]
    [TestCase(null, "password12345")]
    [TestCase("Alice", null)]
    public async Task RejectInvalidRegistration(string? login, string? password)
    {
        using HttpResponseMessage response = await Client.PostAsJsonAsync("api/auth/register", new { Login = login, Password = password });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
    }

    [TestCase(2, 12, false)]
    [TestCase(3, 11, false)]
    [TestCase(3, 12, true)]
    [TestCase(32, 128, true)]
    [TestCase(33, 128, false)]
    [TestCase(32, 129, false)]
    public async Task ValidateCredentialLengthBoundaries(int loginLength, int passwordLength, bool valid)
    {
        using HttpResponseMessage response = await Client.PostAsJsonAsync("api/auth/register", new RegisterRequest
        {
            Login = new string('a', loginLength),
            Password = new string('x', passwordLength)
        });
        Assert.That(response.StatusCode, Is.EqualTo(valid ? HttpStatusCode.Created : HttpStatusCode.BadRequest));
    }

    [Test]
    public async Task UnknownUserAndWrongPasswordHaveSameError()
    {
        await Register();
        using HttpResponseMessage unknown = await Client.PostAsJsonAsync("api/auth/login",
            new LoginRequest { Login = "unknown", Password = "password12345" });
        using HttpResponseMessage wrong = await Client.PostAsJsonAsync("api/auth/login",
            new LoginRequest { Login = "Alice", Password = "Password12345" });
        Assert.That(unknown.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(wrong.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        ProblemDetails? unknownError = await unknown.Content.ReadFromJsonAsync<ProblemDetails>();
        ProblemDetails? wrongError = await wrong.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.That(unknownError!.Title, Is.EqualTo(wrongError!.Title));
    }

    [TestCase(null)]
    [TestCase("invalid-token")]
    public async Task RejectMissingOrInvalidToken(string? token)
    {
        using HttpResponseMessage response = await GetMe(token);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(response.Headers.WwwAuthenticate.Single().Scheme, Is.EqualTo("Bearer"));
    }

    [Test]
    public async Task LogoutRevokesOnlyCurrentSession()
    {
        await Register();
        LoginResponse first = await Login();
        LoginResponse second = await Login();
        Assert.That(first.AccessToken, Is.Not.EqualTo(second.AccessToken));
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, "api/auth/logout");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", first.AccessToken);
        using HttpResponseMessage logout = await Client.SendAsync(request);
        Assert.That(logout.StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        using HttpResponseMessage revoked = await GetMe(first.AccessToken);
        using HttpResponseMessage active = await GetMe(second.AccessToken);
        Assert.That(revoked.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(active.StatusCode, Is.EqualTo(HttpStatusCode.OK));
    }

    [Test]
    public async Task SessionExpiresAtExactBoundary()
    {
        await Register();
        LoginResponse session = await Login();
        Clock.UtcNow = session.ExpiresAt.AddSeconds(-1);
        using HttpResponseMessage valid = await GetMe(session.AccessToken);
        Assert.That(valid.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Clock.UtcNow = session.ExpiresAt;
        using HttpResponseMessage expired = await GetMe(session.AccessToken);
        Assert.That(expired.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
    }

    [Test]
    public async Task UsersAndSessionsSurviveRestart()
    {
        await Register();
        LoginResponse session = await Login();
        await StopApp();
        await StartApp();
        using HttpResponseMessage response = await GetMe(session.AccessToken);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That((await Login()).User, Is.EqualTo(session.User));
    }

    [Test]
    public async Task DatabaseStoresSaltedPasswordHashesAndTokenHashes()
    {
        await Register();
        await Register("Bob");
        LoginResponse session = await Login();
        UserStore users = App.Services.GetRequiredService<UserStore>();
        User alice = (await users.FindUserAsync("Alice", default))!;
        User bob = (await users.FindUserAsync("Bob", default))!;
        Assert.That(alice.PasswordHash, Is.Not.EqualTo("password12345"));
        Assert.That(alice.PasswordHash, Is.Not.EqualTo(bob.PasswordHash));
        PasswordHasher<User> hasher = new PasswordHasher<User>();
        Assert.That(hasher.VerifyHashedPassword(alice, alice.PasswordHash, "password12345"), Is.Not.EqualTo(PasswordVerificationResult.Failed));
        await using SqliteConnection connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DatabasePath }.ToString());
        await connection.OpenAsync();
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT TokenHash FROM Sessions;";
        string stored = (string)(await command.ExecuteScalarAsync())!;
        Assert.That(stored, Is.Not.EqualTo(session.AccessToken));
        Assert.That(stored, Is.EqualTo(BearerAuthenticationHandler.HashToken(session.AccessToken)));
    }

    [Test]
    public async Task LoginUpgradesOldPasswordHash()
    {
        User user = new User { Id = Guid.NewGuid(), Login = "Alice" };
        PasswordHasher<User> oldHasher = new PasswordHasher<User>(Microsoft.Extensions.Options.Options.Create(
            new PasswordHasherOptions { IterationCount = 10_000 }));
        user.PasswordHash = oldHasher.HashPassword(user, "password12345");
        UserStore users = App.Services.GetRequiredService<UserStore>();
        await users.CreateUserAsync(user, default);
        await Login();
        User updated = (await users.FindUserAsync("Alice", default))!;
        Assert.That(updated.PasswordHash, Is.Not.EqualTo(user.PasswordHash));
        Assert.That(new PasswordHasher<User>().VerifyHashedPassword(updated, updated.PasswordHash, "password12345"),
            Is.EqualTo(PasswordVerificationResult.Success));
    }

    [Test]
    public async Task AuthenticationRequestsAreRateLimited()
    {
        await StopApp();
        await StartApp(2);
        using HttpResponseMessage first = await Client.PostAsJsonAsync("api/auth/login", new LoginRequest { Login = "Alice", Password = "wrong" });
        using HttpResponseMessage second = await Client.PostAsJsonAsync("api/auth/register", new RegisterRequest { Login = "Bob", Password = "password12345" });
        using HttpResponseMessage third = await Client.PostAsJsonAsync("api/auth/login", new LoginRequest { Login = "Alice", Password = "wrong" });
        Assert.That(first.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(second.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        Assert.That(third.StatusCode, Is.EqualTo(HttpStatusCode.TooManyRequests));
    }

    private async Task<HttpResponseMessage> GetMe(string? token)
    {
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Get, "api/auth/me");
        if (token != null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await Client.SendAsync(request);
    }
}
