using System.Security.Claims;
using Cryptography.Contracts;
using Cryptography.Server.Data;
using Cryptography.Server.Messaging;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using NATS.Client.Core;

namespace Cryptography.Server.Rooms;

[ApiController]
[Route("api/rooms/{roomId:guid}/key-exchange/{exchangeId:guid}/fragments")]
[Authorize]
[RequestSizeLimit(96 * 1024)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class RoomFragmentsController(RoomKeyStore keys, CiphertextBroker broker, FileTransferLimits limits, TimeProvider clock,
    ILogger<RoomFragmentsController> logger) : ControllerBase
{
    [HttpPost]
    public async Task<IActionResult> Send(Guid roomId, Guid exchangeId, CiphertextFragment fragment, CancellationToken cancellationToken)
    {
        if (!limits.Allows(fragment))
            return BadRequest(new ProblemDetails { Status = 400, Title = "Некорректный идентификатор или номер фрагмента" });

        bool? isFirst = await FindSlotAsync(roomId, exchangeId, cancellationToken);
        if (isFirst == null)
            return NotFound();

        try
        {
            if (!await broker.PublishAsync(exchangeId, !isFirst.Value, fragment, cancellationToken))
            {
                Response.Headers.RetryAfter = "1";
                return StatusCode(StatusCodes.Status429TooManyRequests);
            }
            return Accepted();
        }
        catch (Exception exception) when (exception is NatsException or TimeoutException)
        {
            LogBrokerError(exception);
            return StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    [HttpPost("receive")]
    public async Task Receive(Guid roomId, Guid exchangeId, CancellationToken cancellationToken)
    {
        bool? isFirst = await FindSlotAsync(roomId, exchangeId, cancellationToken);
        if (isFirst == null)
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        try
        {
            bool delivered = await broker.DeliverAsync(exchangeId, isFirst.Value, async body =>
            {
                if (await FindSlotAsync(roomId, exchangeId, cancellationToken) != isFirst)
                {
                    Response.StatusCode = StatusCodes.Status404NotFound;
                    return;
                }

                Response.ContentType = "application/json";
                Response.ContentLength = body.Length;
                await Response.Body.WriteAsync(body, cancellationToken);
                await Response.CompleteAsync();
            }, cancellationToken);
            if (!delivered)
                Response.StatusCode = StatusCodes.Status204NoContent;
        }
        catch (Exception exception) when (exception is NatsException or TimeoutException)
        {
            LogBrokerError(exception);
            if (!Response.HasStarted)
                Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        }
    }

    private Task<bool?> FindSlotAsync(Guid roomId, Guid exchangeId, CancellationToken cancellationToken) =>
        keys.FindReadySlotAsync(roomId, exchangeId, User.FindFirstValue(ClaimTypes.Sid)!,
            clock.GetUtcNow().ToUnixTimeSeconds(), cancellationToken);

    private void LogBrokerError(Exception exception) =>
        logger.LogWarning("Ошибка брокера шифротекста ({ErrorType})", exception.GetType().Name);
}
