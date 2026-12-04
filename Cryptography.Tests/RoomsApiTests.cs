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

    [Test]
    public async Task ParticipantsPublishAndDeriveTheSameRoomKey()
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        RoomResponse room = await CreateRoom(alice, bob.User.Id);
        string path = $"api/rooms/{room.Id}/key-exchange";
        await JoinRoom(room.Id, alice);
        await JoinRoom(room.Id, bob);

        Guid[] exchangeIds = await Task.WhenAll(StartKeyExchange(path, alice), StartKeyExchange(path, bob));
        Guid exchangeId = exchangeIds[0];
        Assert.That(exchangeIds[1], Is.EqualTo(exchangeId));
        Assert.That(await StartKeyExchange(path, alice), Is.EqualTo(exchangeId));
        string exchange = $"{path}/{exchangeId}";
        DiffieHellman aliceDh = new();
        DiffieHellman bobDh = new();
        byte[] alicePublicKey = aliceDh.GetPublicKey();
        byte[] bobPublicKey = bobDh.GetPublicKey();

        Assert.That(await GetPeerKey(exchange, alice), Is.Null);
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.NoContent, KeyContent(alicePublicKey));
        Assert.That(await GetPeerKey(exchange, bob), Is.EqualTo(alicePublicKey));
        Assert.That(await GetPeerKey(exchange, alice), Is.Null);
        await ExpectStatus(HttpMethod.Put, exchange, bob, HttpStatusCode.Conflict, KeyContent(alicePublicKey));
        await ExpectStatus(HttpMethod.Put, exchange, bob, HttpStatusCode.NoContent, KeyContent(bobPublicKey));
        await ExpectStatus(HttpMethod.Put, exchange, bob, HttpStatusCode.NoContent, KeyContent(bobPublicKey));
        await ExpectStatus(HttpMethod.Put, exchange, bob, HttpStatusCode.Conflict, KeyContent(new DiffieHellman().GetPublicKey()));

        byte[] alicePeerKey = (await GetPeerKey(exchange, alice))!;
        byte[] bobPeerKey = (await GetPeerKey(exchange, bob))!;
        Assert.That(alicePeerKey, Is.EqualTo(bobPublicKey));
        Assert.That(bobPeerKey, Is.EqualTo(alicePublicKey));
        Assert.That(aliceDh.DeriveRoomKey(alicePeerKey, exchangeId), Is.EqualTo(bobDh.DeriveRoomKey(bobPeerKey, exchangeId)));
    }

    [Test]
    public async Task ExchangeBindsOnlyOneConnectedSessionPerParticipant()
    {
        await Register();
        await Register("Bob");
        await Register("Charlie");
        LoginResponse alice = await Login();
        LoginResponse aliceOtherSession = await Login();
        LoginResponse bob = await Login("Bob");
        LoginResponse outsider = await Login("Charlie");
        await ConfirmContact(alice, bob);
        RoomResponse room = await CreateRoom(alice, bob.User.Id);
        RoomResponse otherRoom = await CreateRoom(alice, bob.User.Id);
        string path = $"api/rooms/{room.Id}/key-exchange";

        await ExpectStatus(HttpMethod.Post, path, null, HttpStatusCode.Unauthorized);
        await ExpectStatus(HttpMethod.Post, path, alice, HttpStatusCode.NotFound);
        await JoinRoom(room.Id, alice);
        await JoinRoom(room.Id, aliceOtherSession);
        await JoinRoom(room.Id, bob);
        Guid exchangeId = await StartKeyExchange(path, alice);
        string exchange = $"{path}/{exchangeId}";
        await ExpectStatus(HttpMethod.Post, path, aliceOtherSession, HttpStatusCode.Conflict);
        await ExpectStatus(HttpMethod.Post, path, outsider, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Get, exchange, bob, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Get, exchange, aliceOtherSession, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Get, exchange, outsider, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Get, $"api/rooms/{otherRoom.Id}/key-exchange/{exchangeId}", alice, HttpStatusCode.NotFound);
        await ExpectStatus(HttpMethod.Put, exchange, aliceOtherSession, HttpStatusCode.NotFound,
            KeyContent(new DiffieHellman().GetPublicKey()));
        Assert.That(await StartKeyExchange(path, bob), Is.EqualTo(exchangeId));
    }

    [TestCase("leave")]
    [TestCase("logout")]
    [TestCase("expiry")]
    [TestCase("close")]
    [TestCase("remove")]
    public async Task EndingAParticipantConnectionInvalidatesExchange(string action)
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        Clock.UtcNow = Clock.UtcNow.AddMinutes(10);
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        RoomResponse room = await CreateRoom(alice, bob.User.Id);
        await JoinRoom(room.Id, alice);
        await JoinRoom(room.Id, bob);
        string roomPath = $"api/rooms/{room.Id}";
        string path = roomPath + "/key-exchange";
        Guid exchangeId = await StartKeyExchange(path, alice);
        string exchange = $"{path}/{exchangeId}";
        Assert.That(await StartKeyExchange(path, bob), Is.EqualTo(exchangeId));
        byte[] publicKey = new DiffieHellman().GetPublicKey();
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.NoContent, KeyContent(publicKey));

        if (action == "expiry")
        {
            Clock.UtcNow = alice.ExpiresAt;
        }
        else
        {
            (HttpMethod method, string endpoint) = action switch
            {
                "leave" => (HttpMethod.Delete, roomPath + "/connection"),
                "logout" => (HttpMethod.Post, "api/auth/logout"),
                "close" => (HttpMethod.Delete, roomPath),
                "remove" => (HttpMethod.Delete, $"api/contacts/{bob.User.Id}"),
                _ => throw new ArgumentOutOfRangeException(nameof(action))
            };
            await ExpectStatus(method, endpoint, alice, HttpStatusCode.NoContent);
        }

        await ExpectStatus(HttpMethod.Get, exchange, bob, HttpStatusCode.NotFound);
        if (action is "close" or "remove")
        {
            await ExpectStatus(HttpMethod.Post, path, bob, HttpStatusCode.NotFound);
            return;
        }

        Guid nextExchangeId = await StartKeyExchange(path, bob);
        Assert.That(nextExchangeId, Is.Not.EqualTo(exchangeId));
        if (action is "expiry" or "logout")
            alice = await Login();
        await JoinRoom(room.Id, alice);
        Assert.That(await StartKeyExchange(path, alice), Is.EqualTo(nextExchangeId));
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.NotFound, KeyContent(publicKey));
        Assert.That(await GetPeerKey($"{path}/{nextExchangeId}", bob), Is.Null);
    }

    [Test]
    public async Task RejectsInvalidKeysWithoutCompletingPublication()
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");
        await ConfirmContact(alice, bob);
        RoomResponse room = await CreateRoom(alice, bob.User.Id);
        await JoinRoom(room.Id, alice);
        await JoinRoom(room.Id, bob);
        string path = $"api/rooms/{room.Id}/key-exchange";
        Guid exchangeId = await StartKeyExchange(path, alice);
        Assert.That(await StartKeyExchange(path, bob), Is.EqualTo(exchangeId));
        string exchange = $"{path}/{exchangeId}";

        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.BadRequest, KeyContent(new byte[383]));
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.BadRequest, KeyContent(new byte[384]));
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.BadRequest, KeyContent(new byte[385]));
        Assert.That(await GetPeerKey(exchange, bob), Is.Null);
        await ExpectStatus(HttpMethod.Put, exchange, alice, HttpStatusCode.NoContent, KeyContent(new DiffieHellman().GetPublicKey()));
    }

    private Task JoinRoom(Guid roomId, LoginResponse session) =>
        ExpectStatus(HttpMethod.Put, $"api/rooms/{roomId}/connection", session, HttpStatusCode.NoContent);

    private async Task<Guid> StartKeyExchange(string path, LoginResponse session)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Post, path, session);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        RoomKeyExchangeResponse exchange = (await response.Content.ReadFromJsonAsync<RoomKeyExchangeResponse>())!;
        Assert.That(exchange.Id, Is.Not.EqualTo(Guid.Empty));
        return exchange.Id;
    }

    private async Task<byte[]?> GetPeerKey(string path, LoginResponse session)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, path, session);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK), await response.Content.ReadAsStringAsync());
        return (await response.Content.ReadFromJsonAsync<RoomKeyExchangeResponse>())!.PeerPublicKey;
    }

    private static JsonContent KeyContent(byte[] key) => JsonContent.Create(new PublishRoomKeyRequest { PublicKey = key });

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
