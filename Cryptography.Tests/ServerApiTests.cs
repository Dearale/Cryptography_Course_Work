using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Cryptography.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ServerProgram = Cryptography.Server.Program;

namespace Cryptography.Tests;

public abstract class ServerApiTests
{
    private X509Certificate2 certificate = null!;
    protected WebApplication App { get; private set; } = null!;
    protected HttpClient Client { get; private set; } = null!;
    private string directory = null!;
    protected TestClock Clock { get; private set; } = null!;
    protected string DatabasePath => Path.Combine(directory, "server.db");

    [OneTimeSetUp]
    public void CreateCertificate()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        SubjectAlternativeNameBuilder names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using X509Certificate2 temporary = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        certificate = X509CertificateLoader.LoadPkcs12(temporary.Export(X509ContentType.Pfx), null);
    }

    [SetUp]
    public async Task StartServer()
    {
        directory = Directory.CreateTempSubdirectory("CourseApiTests-").FullName;
        Clock = new TestClock();
        await StartApp();
    }

    protected async Task StartApp(int permitLimit = 1000)
    {
        App = await ServerProgram.CreateAppAsync([], builder =>
        {
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Database:Path"] = DatabasePath,
                ["Authentication:SessionHours"] = "1",
                ["Authentication:PasswordIterations"] = "100000",
                ["Authentication:PermitLimit"] = permitLimit.ToString()
            });
            builder.Services.AddSingleton<TimeProvider>(Clock);
            builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0, endpoint => endpoint.UseHttps(certificate)));
        });
        await App.StartAsync();
        string address = App.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        Client = new HttpClient(new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, _) => cert?.Thumbprint == certificate.Thumbprint
        }) { BaseAddress = new Uri(address) };
    }

    protected async Task StopApp()
    {
        Client.Dispose();
        await App.StopAsync();
        await App.DisposeAsync();
    }

    [TearDown]
    public async Task StopServer()
    {
        await StopApp();
        SqliteConnection.ClearAllPools();
        foreach (string suffix in new[] { "", "-wal", "-shm" })
            File.Delete(DatabasePath + suffix);
        Directory.Delete(directory);
    }

    [OneTimeTearDown]
    public void DisposeCertificate() => certificate.Dispose();

    protected async Task<UserResponse> Register(string login = "Alice")
    {
        using HttpResponseMessage response = await Client.PostAsJsonAsync("api/auth/register",
            new RegisterRequest { Login = login, Password = "password12345" });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        return (await response.Content.ReadFromJsonAsync<UserResponse>())!;
    }

    protected async Task<LoginResponse> Login(string login = "Alice")
    {
        using HttpResponseMessage response = await Client.PostAsJsonAsync("api/auth/login",
            new LoginRequest { Login = login, Password = "password12345" });
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return (await response.Content.ReadFromJsonAsync<LoginResponse>())!;
    }

    protected async Task<ContactRequestResponse> Invite(LoginResponse sender, string login)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Post, "api/contacts/requests", sender, JsonContent.Create(new ContactTarget { Login = login }));
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Created));
        return (await response.Content.ReadFromJsonAsync<ContactRequestResponse>())!;
    }

    protected async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, LoginResponse? session = null, HttpContent? content = null)
    {
        using HttpRequestMessage request = new(method, path) { Content = content };
        if (session != null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session.AccessToken);

        return await Client.SendAsync(request);
    }

    protected class TestClock : TimeProvider
    {
        public DateTimeOffset UtcNow { get; set; } = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => UtcNow;
    }
}
