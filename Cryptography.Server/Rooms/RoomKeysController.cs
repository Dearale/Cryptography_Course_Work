using System.Security.Claims;
using System.Security.Cryptography;
using Cryptography.Contracts;
using Cryptography.Server.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using DiffieHellman = Cryptography.Core.DiffieHellman;

namespace Cryptography.Server.Rooms;

[ApiController]
[Route("api/rooms/{roomId:guid}/key-exchange")]
[Authorize]
[RequestSizeLimit(2048)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class RoomKeysController(RoomKeyStore keys, TimeProvider clock) : ControllerBase
{
    private string TokenHash => User.FindFirstValue(ClaimTypes.Sid)!;
    private long Now => clock.GetUtcNow().ToUnixTimeSeconds();

    [HttpPost]
    public async Task<ActionResult<RoomKeyExchangeResponse>> Start(Guid roomId, CancellationToken cancellationToken)
    {
        (bool isConnected, Guid? exchangeId) = await keys.StartAsync(roomId, TokenHash, Now, cancellationToken);
        if (!isConnected)
            return NotFound();
        if (exchangeId == null)
            return Conflict(new ProblemDetails { Status = 409, Title = "В обмене уже участвует другой сеанс пользователя" });

        return new RoomKeyExchangeResponse(exchangeId.Value, null);
    }

    [HttpGet("{exchangeId:guid}")]
    public async Task<ActionResult<RoomKeyExchangeResponse>> Get(Guid roomId, Guid exchangeId, CancellationToken cancellationToken)
    {
        RoomKeyExchangeResponse? exchange = await keys.FindAsync(roomId, exchangeId, TokenHash, Now, cancellationToken);
        return exchange == null ? NotFound() : exchange;
    }

    [HttpPut("{exchangeId:guid}")]
    public async Task<IActionResult> Publish(Guid roomId, Guid exchangeId, PublishRoomKeyRequest request, CancellationToken cancellationToken)
    {
        if (await keys.FindAsync(roomId, exchangeId, TokenHash, Now, cancellationToken) == null)
            return NotFound();

        try
        {
            DiffieHellman.ValidatePublicKey(request.PublicKey);
        }
        catch (CryptographicException)
        {
            return BadRequest(new ProblemDetails { Status = 400, Title = "Некорректный открытый ключ ffdhe3072" });
        }

        if (!await keys.PublishAsync(roomId, exchangeId, TokenHash, request.PublicKey, Now, cancellationToken))
            return Conflict(new ProblemDetails { Status = 409, Title = "Обмен завершён или ключ конфликтует с опубликованным" });

        return NoContent();
    }
}
