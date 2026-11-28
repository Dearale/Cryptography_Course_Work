using System.Net;
using System.Net.Http.Json;
using Cryptography.Contracts;

namespace Cryptography.Tests;

public class ContactsApiTests : ServerApiTests
{
    [Test]
    public async Task ContactsAreMutualAndSurviveRestart()
    {
        UserResponse alice = await Register();
        UserResponse bob = await Register("Bob");
        LoginResponse sender = await Login();
        LoginResponse recipient = await Login("Bob");

        using HttpResponseMessage search = await ContactCall(HttpMethod.Get, "/search?login=bOB", sender);
        Assert.That(search.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        Assert.That(await search.Content.ReadFromJsonAsync<UserResponse>(), Is.EqualTo(bob));

        ContactRequestResponse request = await Invite(sender, "BOB");
        ContactsResponse senderList = await GetContacts(sender);
        ContactsResponse recipientList = await GetContacts(recipient);
        Assert.That(senderList.OutgoingRequests, Is.EqualTo(new[] { request }));
        Assert.That(recipientList.IncomingRequests, Is.EqualTo(new[] { new ContactRequestResponse(request.Id, alice) }));
        Assert.That(recipientList.Contacts, Is.Empty);

        using HttpResponseMessage pendingRemoval = await ContactCall(HttpMethod.Delete, $"/{alice.Id}", recipient);
        Assert.That(pendingRemoval.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        using HttpResponseMessage accepted = await ContactCall(HttpMethod.Post, $"/requests/{request.Id}/accept", recipient);
        Assert.That(accepted.StatusCode, Is.EqualTo(HttpStatusCode.NoContent));

        await StopApp();
        await StartApp();
        senderList = await GetContacts(sender);
        recipientList = await GetContacts(recipient);
        Assert.That(senderList.Contacts, Is.EqualTo(new[] { bob }));
        Assert.That(recipientList.Contacts, Is.EqualTo(new[] { alice }));
        Assert.That(senderList.OutgoingRequests, Is.Empty);
        Assert.That(recipientList.IncomingRequests, Is.Empty);

        using HttpResponseMessage repeated = await ContactCall(HttpMethod.Post, "/requests", sender, "Bob");
        Assert.That(repeated.StatusCode, Is.EqualTo(HttpStatusCode.Conflict));
        using HttpResponseMessage removed = await ContactCall(HttpMethod.Delete, $"/{alice.Id}", recipient);
        Assert.That(removed.StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That((await GetContacts(sender)).Contacts, Is.Empty);
        Assert.That((await GetContacts(recipient)).Contacts, Is.Empty);
    }

    [Test]
    public async Task OnlyRecipientCanRespondAndRejectionAllowsNewRequest()
    {
        await Register();
        await Register("Bob");
        UserResponse outsider = await Register("Charlie");
        LoginResponse sender = await Login();
        LoginResponse recipient = await Login("Bob");
        LoginResponse other = await Login(outsider.Login);
        ContactRequestResponse request = await Invite(sender, "Bob");
        string path = $"/requests/{request.Id}";

        foreach (LoginResponse session in new[] { sender, other })
        {
            using HttpResponseMessage accept = await ContactCall(HttpMethod.Post, path + "/accept", session);
            using HttpResponseMessage reject = await ContactCall(HttpMethod.Delete, path, session);
            Assert.That(accept.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
            Assert.That(reject.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        }

        Assert.That((await GetContacts(other)).IncomingRequests, Is.Empty);
        using HttpResponseMessage rejected = await ContactCall(HttpMethod.Delete, path, recipient);
        Assert.That(rejected.StatusCode, Is.EqualTo(HttpStatusCode.NoContent));
        Assert.That((await GetContacts(sender)).OutgoingRequests, Is.Empty);
        Assert.That((await GetContacts(recipient)).IncomingRequests, Is.Empty);

        ContactRequestResponse newRequest = await Invite(sender, "Bob");
        Assert.That(newRequest.Id, Is.Not.EqualTo(request.Id));
        using HttpResponseMessage stale = await ContactCall(HttpMethod.Post, path + "/accept", recipient);
        Assert.That(stale.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That((await GetContacts(recipient)).IncomingRequests.Single().Id, Is.EqualTo(newRequest.Id));
    }

    [Test]
    public async Task ConcurrentOppositeRequestsCreateOnePendingRequest()
    {
        await Register();
        await Register("Bob");
        LoginResponse alice = await Login();
        LoginResponse bob = await Login("Bob");

        Task<HttpResponseMessage> first = ContactCall(HttpMethod.Post, "/requests", alice, "Bob");
        Task<HttpResponseMessage> second = ContactCall(HttpMethod.Post, "/requests", bob, "Alice");
        await Task.WhenAll(first, second);
        using HttpResponseMessage firstResponse = await first;
        using HttpResponseMessage secondResponse = await second;
        Assert.That(new[] { firstResponse.StatusCode, secondResponse.StatusCode },
            Is.EquivalentTo(new[] { HttpStatusCode.Created, HttpStatusCode.Conflict }));

        LoginResponse sender = firstResponse.StatusCode == HttpStatusCode.Created ? alice : bob;
        LoginResponse recipient = sender == alice ? bob : alice;
        ContactsResponse senderList = await GetContacts(sender);
        ContactsResponse recipientList = await GetContacts(recipient);
        Assert.That(senderList.Contacts, Is.Empty);
        Assert.That(senderList.OutgoingRequests.Single().Id, Is.EqualTo(recipientList.IncomingRequests.Single().Id));
        Assert.That(recipientList.OutgoingRequests, Is.Empty);
    }

    [Test]
    public async Task ContactsRequireAuthenticationAndRejectInvalidTargets()
    {
        await Register();
        LoginResponse alice = await Login();

        using HttpResponseMessage unauthenticatedList = await ContactCall(HttpMethod.Get, "");
        using HttpResponseMessage unauthenticatedPost = await ContactCall(HttpMethod.Post, "/requests", login: "Alice");
        using HttpResponseMessage self = await ContactCall(HttpMethod.Post, "/requests", alice, "ALICE");
        using HttpResponseMessage invalid = await ContactCall(HttpMethod.Post, "/requests", alice, " ");
        using HttpResponseMessage missing = await ContactCall(HttpMethod.Post, "/requests", alice, "Unknown");
        using HttpResponseMessage unknownSearch = await ContactCall(HttpMethod.Get, "/search?login=Unknown", alice);
        Assert.That(unauthenticatedList.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(unauthenticatedPost.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
        Assert.That(self.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(invalid.StatusCode, Is.EqualTo(HttpStatusCode.BadRequest));
        Assert.That(missing.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That(unknownSearch.StatusCode, Is.EqualTo(HttpStatusCode.NotFound));
        Assert.That((await GetContacts(alice)).OutgoingRequests, Is.Empty);
    }

    private async Task<ContactsResponse> GetContacts(LoginResponse session)
    {
        using HttpResponseMessage response = await ContactCall(HttpMethod.Get, "", session);
        Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
        return (await response.Content.ReadFromJsonAsync<ContactsResponse>())!;
    }

    private Task<HttpResponseMessage> ContactCall(HttpMethod method, string path, LoginResponse? session = null, string? login = null) =>
        SendAsync(method, "api/contacts" + path, session, login == null ? null : JsonContent.Create(new ContactTarget { Login = login }));
}
