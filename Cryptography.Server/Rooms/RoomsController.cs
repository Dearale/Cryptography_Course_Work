using System.Security.Claims;
using Cryptography.Contracts;
using Cryptography.Server.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Cryptography.Server.Rooms;

[ApiController]
[Route("api/rooms")]
[Authorize]
[RequestSizeLimit(4096)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class RoomsController(RoomStore rooms, TimeProvider clock) : ControllerBase
{
    private Guid UserId => Guid.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
    private string TokenHash => User.FindFirstValue(ClaimTypes.Sid)!;

    [HttpGet]
    public Task<List<RoomResponse>> List(CancellationToken cancellationToken) =>
        rooms.ListAsync(UserId, TokenHash, clock.GetUtcNow().ToUnixTimeSeconds(), cancellationToken);

    [HttpPost]
    public async Task<ActionResult<RoomResponse>> Create(CreateRoomRequest request, CancellationToken cancellationToken)
    {
        RoomResponse? room = await rooms.CreateAsync(UserId, request, cancellationToken);
        if (room == null)
            return NotFound(new ProblemDetails { Status = 404, Title = "Подтверждённый контакт не найден" });

        return StatusCode(StatusCodes.Status201Created, room);
    }

    [HttpPut("{roomId:guid}/connection")]
    public async Task<IActionResult> Join(Guid roomId, CancellationToken cancellationToken) =>
        await rooms.JoinAsync(roomId, UserId, TokenHash, clock.GetUtcNow().ToUnixTimeSeconds(), cancellationToken)
            ? NoContent() : NotFound();

    [HttpDelete("{roomId:guid}/connection")]
    public async Task<IActionResult> Leave(Guid roomId, CancellationToken cancellationToken) =>
        await rooms.LeaveAsync(roomId, UserId, TokenHash, cancellationToken) ? NoContent() : NotFound();

    [HttpDelete("{roomId:guid}")]
    public async Task<IActionResult> Close(Guid roomId, CancellationToken cancellationToken) =>
        await rooms.CloseAsync(roomId, UserId, cancellationToken) ? NoContent() : NotFound();
}
