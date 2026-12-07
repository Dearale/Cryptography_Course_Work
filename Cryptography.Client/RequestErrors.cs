using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Cryptography.Client;

public static class RequestErrors
{
    public static bool IsExpected(Exception exception) =>
        exception is HttpRequestException or OperationCanceledException or JsonException;

    public static string Message(Exception exception) => exception switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.BadRequest } => "Сервер отклонил запрос.",
        HttpRequestException { StatusCode: HttpStatusCode.TooManyRequests } => "Слишком много попыток. Попробуйте позже.",
        HttpRequestException { StatusCode: not null } => "Сервер вернул ошибку. Попробуйте ещё раз.",
        HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => "Не удалось установить HTTPS-соединение. Проверьте сертификат сервера.",
        HttpRequestException => "Не удалось подключиться к серверу.",
        OperationCanceledException => "Сервер не ответил вовремя. Попробуйте ещё раз.",
        _ => "Сервер вернул неожиданный ответ."
    };
}
