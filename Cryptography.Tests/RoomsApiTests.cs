using System.Net;
using System.Net.Http.Json;
using System.Text;
using Cryptography.Contracts;
using Cryptography.Core;

namespace Cryptography.Tests;

public class RoomsApiTests : ServerApiTests
{
    [TestCase(CipherAlgorithm.Magenta, CipherMode.RandomDelta, PaddingMode.ISO10126)]
    [TestCase(CipherAlgorithm.Rc6, CipherMode.CBC, PaddingMode.PKCS7)]
    public async Task ParticipantsCanUseAndCloseRoom(CipherAlgorithm algorithm, CipherMode mode, PaddingMode padding)
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        RoomCipherSettings settings = new() { Algorithm = algorithm, Mode = mode, Padding = padding };
        RoomResponse room = await CreateRoom(alice, bob.User.Id, settings);
        string path = $"api/rooms/{room.Id}";
        string connection = path + "/connection";

        Assert.That(room, Is.EqualTo(new RoomResponse(room.Id, bob.User.Id, settings, false, false)));
        Assert.That((await ListRooms(alice)).Single(), Is.EqualTo(room));
        Assert.That((await ListRooms(bob)).Single(), Is.EqualTo(room with { ContactId = alice.User.Id }));
        await ExpectStatus(HttpMethod.Put, connection, alice, HttpStatusCode.NoContent);
        await ExpectStatus(HttpMethod.Put, connection, alice, HttpStatusCode.NoContent);
        Assert.That((await ListRooms(alice)).Single().IsJoined, Is.True);
        Assert.That((await ListRooms(bob)).Single().IsContactJoined, Is.True);
        await ExpectStatus(HttpMethod.Put, connection, bob, HttpStatusCode.NoContent);
        await ExpectStatus(HttpMethod.Delete, connection, alice, HttpStatusCode.NoContent);
        Assert.That((await ListRooms(alice)).Single(), Is.EqualTo(room with { IsContactJoined = true }));

        await StopApp();
        await StartApp();
        Assert.That((await ListRooms(bob)).Single(), Is.EqualTo(room with { ContactId = alice.User.Id, IsJoined = true }));
        await ExpectStatus(HttpMethod.Delete, path, bob, HttpStatusCode.NoContent);
        Assert.That(await ListRooms(alice), Is.Empty);
        Assert.That(await ListRooms(bob), Is.Empty);
        await ExpectStatus(HttpMethod.Put, connection, alice, HttpStatusCode.NotFound);
    }

    [Test]
    public async Task RoomRequiresAcceptedContactAndRejectsOutsiders()
    {
        await Register();
        await Register("Bob");
        await Register("Charlie");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");
        LoginResponse outsider = await Login("Charlie");
        ContactRequestResponse request = await Invite(alice, bob.User.Login);

        await ExpectStatus(HttpMethod.Get, "api/rooms", null, HttpStatusCode.Unauthorized);
        await ExpectStatus(HttpMethod.Post, "api/rooms", null, HttpStatusCode.Unauthorized, RoomContent(bob.User.Id));
        await ExpectStatus(HttpMethod.Post, "api/rooms", alice, HttpStatusCode.NotFound, RoomContent(bob.User.Id));
        await ExpectStatus(HttpMethod.Post, "api/rooms", alice, HttpStatusCode.NotFound, RoomContent(alice.User.Id));
        await ExpectStatus(HttpMethod.Post, "api/rooms", alice, HttpStatusCode.NotFound, RoomContent(Guid.NewGuid()));
        await ExpectStatus(HttpMethod.Post, $"api/contacts/requests/{request.Id}/accept", bob, HttpStatusCode.NoContent);
        RoomResponse room = await CreateRoom(bob, alice.User.Id);
        string path = $"api/rooms/{room.Id}";

        Assert.That(await ListRooms(outsider), Is.Empty);
        await ExpectStatus(HttpMethod.Put, path + "/connection", outsider, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Delete, path + "/connection", outsider, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Delete, path, outsider, HttpStatusCode.NotFound);
        Assert.That((await ListRooms(bob)).Single(), Is.EqualTo(room));
    }

    [Test]
    public async Task ConnectionsFollowTheirSessionsAndContactRemovalClosesRooms()
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        Clock.UtcNow = Clock.UtcNow.AddMinutes(10);
        LoginResponse secondSession = await Login();
        Clock.UtcNow = Clock.UtcNow.AddMinutes(10);
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        RoomResponse room = await CreateRoom(alice, bob.User.Id);
        RoomResponse secondRoom = await CreateRoom(bob, alice.User.Id);
        string connection = $"api/rooms/{room.Id}/connection";

        await ExpectStatus(HttpMethod.Put, connection, alice, HttpStatusCode.NoContent);
        Assert.That((await ListRooms(secondSession)).Single(item => item.Id == room.Id).IsJoined, Is.False);
        await ExpectStatus(HttpMethod.Delete, connection, secondSession, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Put, connection, secondSession, HttpStatusCode.NoContent);
        await ExpectStatus(HttpMethod.Post, "api/auth/logout", alice, HttpStatusCode.NoContent);
        Assert.That((await ListRooms(bob)).Single(item => item.Id == room.Id).IsContactJoined, Is.True);

        Clock.UtcNow = secondSession.ExpiresAt;
        Assert.That((await ListRooms(bob)).Single(item => item.Id == room.Id).IsContactJoined, Is.False);
        await ExpectStatus(HttpMethod.Put, connection, bob, HttpStatusCode.NoContent);
        await ExpectStatus(HttpMethod.Delete, $"api/contacts/{alice.User.Id}", bob, HttpStatusCode.NoContent);
        Assert.That(await ListRooms(bob), Is.Empty);
        Assert.That(await ListRooms(await Login()), Is.Empty);
        await ExpectStatus(HttpMethod.Put, $"api/rooms/{secondRoom.Id}/connection", bob, HttpStatusCode.NotFound);
    }

    [TestCase("{}")]
    [TestCase("null")]
    [TestCase("""{"algorithm":"Magenta","mode":"CBC"}""")]
    [TestCase("""{"algorithm":"AES","mode":"CBC","padding":"PKCS7"}""")]
    [TestCase("""{"algorithm":100,"mode":"CBC","padding":"PKCS7"}""")]
    [TestCase("""{"algorithm":"Rc6","mode":100,"padding":"PKCS7"}""")]
    [TestCase("""{"algorithm":"Rc6","mode":"CBC","padding":100}""")]
    public async Task RejectMissingOrUnsupportedCipherSettings(string settings)
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        string json = $$"""{"contactId":"{{bob.User.Id}}","settings":{{settings}}}""";

        await ExpectStatus(HttpMethod.Post, "api/rooms", alice, HttpStatusCode.BadRequest,
            new StringContent(json, Encoding.UTF8, "application/json"));
        Assert.That(await ListRooms(alice), Is.Empty);
    }

    private async Task ConfirmContact(LoginResponse sender, LoginResponse recipient)
    {
        ContactRequestResponse request = await Invite(sender, recipient.User.Login);
        await ExpectStatus(HttpMethod.Post, $"api/contacts/requests/{request.Id}/accept", recipient, HttpStatusCode.NoContent);
    }

    private async Task<RoomResponse> CreateRoom(LoginResponse creator, Guid contactId, RoomCipherSettings? settings = null)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Post, "api/rooms", creator, RoomContent(contactId, settings));
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.Created), await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<RoomResponse>())!;
    }

    private static JsonContent RoomContent(Guid contactId, RoomCipherSettings? settings = null) =>
        JsonContent.Create(new CreateRoomRequest
        {
            ContactId = contactId,
            Settings = settings ?? new RoomCipherSettings { Algorithm = CipherAlgorithm.Rc6, Mode = CipherMode.CTR, Padding = PaddingMode.Zeros }
        });

    private async Task<List<RoomResponse>> ListRooms(LoginResponse session)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, "api/rooms", session);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<List<RoomResponse>>())!;
    }

    private async Task ExpectStatus(HttpMethod method, string path, LoginResponse? session, HttpStatusCode status, HttpContent? content = null)
    {
        using HttpResponseMessage response = await SendAsync(method, path, session, content);
        Assert.That(response.StatusCode, Is.EqualTo(status), $"{method} {path}: {await response.Content.ReadAsStringAsync()}");
    }
}
