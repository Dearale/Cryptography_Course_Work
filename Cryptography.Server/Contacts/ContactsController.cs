using System.Security.Claims;
using Cryptography.Contracts;
using Cryptography.Server.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Cryptography.Server.Contacts;

[ApiController]
[Route("api/contacts")]
[Authorize]
[RequestSizeLimit(4096)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class ContactsController(ContactStore contacts) : ControllerBase
{
    private Guid UserId => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    [HttpGet("search")]
    public async Task<ActionResult<UserResponse>> Search([FromQuery] ContactTarget target, CancellationToken cancellationToken)
    {
        UserResponse? user = await contacts.FindUserAsync(target.Login, cancellationToken);
        return user == null || user.Id == UserId ? NotFound() : user;
    }

    [HttpGet]
    public Task<ContactsResponse> List(CancellationToken cancellationToken) => contacts.ListAsync(UserId, cancellationToken);

    [HttpPost("requests")]
    public async Task<ActionResult<ContactRequestResponse>> SendRequest(ContactTarget target, CancellationToken cancellationToken)
    {
        UserResponse? recipient = await contacts.FindUserAsync(target.Login, cancellationToken);
        if (recipient == null)
            return NotFound();
        if (recipient.Id == UserId)
            return BadRequest(new ProblemDetails { Status = 400, Title = "Нельзя отправить заявку самому себе" });

        Guid requestId = Guid.NewGuid();
        if (!await contacts.CreateRequestAsync(requestId, UserId, recipient.Id, cancellationToken))
            return Conflict(new ProblemDetails { Status = 409, Title = "Контакт или заявка уже существует" });

        return StatusCode(StatusCodes.Status201Created, new ContactRequestResponse(requestId, recipient));
    }

    [HttpPost("requests/{requestId:guid}/accept")]
    public async Task<IActionResult> AcceptRequest(Guid requestId, CancellationToken cancellationToken) =>
        await contacts.AcceptRequestAsync(requestId, UserId, cancellationToken) ? NoContent() : NotFound();

    [HttpDelete("requests/{requestId:guid}")]
    public async Task<IActionResult> RejectRequest(Guid requestId, CancellationToken cancellationToken) =>
        await contacts.RejectRequestAsync(requestId, UserId, cancellationToken) ? NoContent() : NotFound();

    [HttpDelete("{contactId:guid}")]
    public async Task<IActionResult> RemoveContact(Guid contactId, CancellationToken cancellationToken) =>
        await contacts.RemoveContactAsync(UserId, contactId, cancellationToken) ? NoContent() : NotFound();
}
