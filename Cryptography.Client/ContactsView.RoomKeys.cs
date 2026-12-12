using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows.Threading;
using Cryptography.Contracts;
using DiffieHellman = Cryptography.Core.DiffieHellman;

namespace Cryptography.Client;

public partial class ContactsView
{
    private readonly DispatcherTimer roomKeyTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Dictionary<Guid, RoomExchange> roomKeys = [];
    private CancellationTokenSource? roomKeyPoll;
    private Task closingRooms = Task.CompletedTask;

    public Task StopRoomKeys()
    {
        roomKeyTimer.Stop();
        roomKeyPoll?.Cancel();
        foreach (RoomExchange exchange in roomKeys.Values)
            CloseRoom(exchange);
        roomKeys.Clear();
        return closingRooms;
    }

    private void ForgetRoomKey(Guid roomId)
    {
        if (roomKeys.Remove(roomId, out RoomExchange? exchange))
            CloseRoom(exchange);
    }

    private void CloseRoom(RoomExchange exchange)
    {
        exchange.Close();
        Task transfers = exchange.Chat.WaitForTransfersAsync();
        closingRooms = closingRooms.IsCompletedSuccessfully ? transfers : Task.WhenAll(closingRooms, transfers);
    }

    private string? RoomKeyStatus(RoomResponse room)
    {
        if (!room.IsJoined)
            return null;

        RoomExchange? exchange = roomKeys.GetValueOrDefault(room.Id);
        if (!room.IsContactJoined || exchange?.Error != null)
            return exchange?.Error;
        return exchange?.HasKey == true ? "Ключ согласован" : "Обмен ключами…";
    }

    private async void PollRoomKeys(object? sender, EventArgs e)
    {
        if (roomKeyPoll != null || !IsEnabled || cancellationToken.IsCancellationRequested)
            return;

        using CancellationTokenSource poll = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        roomKeyPoll = poll;
        CancellationToken token = poll.Token;
        try
        {
            await LoadRoomsAsync(token);
            foreach (RoomResponse room in roomSnapshot.Where(room => room.IsJoined))
                await UpdateRoomKeyAsync(room, token);
            token.ThrowIfCancellationRequested();
            DisplayRooms();
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception) && token.IsCancellationRequested)
        {
        }
        catch (HttpRequestException exception) when (exception.StatusCode == HttpStatusCode.Unauthorized)
        {
            SessionExpired?.Invoke(this, EventArgs.Empty);
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception))
        {
            foreach (RoomExchange exchange in roomKeys.Values)
                exchange.SetError("Не удалось проверить ключ");
            DisplayRooms();
        }
        finally
        {
            roomKeyPoll = null;
        }
    }

    private async Task UpdateRoomKeyAsync(RoomResponse room, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        RoomExchange exchange = GetRoomExchange(room);
        try
        {
            await exchange.UpdateAsync(api, room, token);
        }
        catch (HttpRequestException exception) when (exception.StatusCode == HttpStatusCode.NotFound)
        {
            token.ThrowIfCancellationRequested();
            exchange.Reset();
        }
        catch (Exception exception) when ((RequestErrors.IsExpected(exception) || exception is CryptographicException) &&
            exception is not HttpRequestException { StatusCode: HttpStatusCode.Unauthorized })
        {
            token.ThrowIfCancellationRequested();
            exchange.SetError(exception is HttpRequestException { StatusCode: HttpStatusCode.Conflict }
                ? "Обмен недоступен для этого сеанса" : "Не удалось согласовать ключ");
        }
    }

    private RoomExchange GetRoomExchange(RoomResponse room)
    {
        if (!roomKeys.TryGetValue(room.Id, out RoomExchange? exchange))
        {
            exchange = new RoomExchange(new RoomChat(api, room, history, userId));
            roomKeys.Add(room.Id, exchange);
        }

        return exchange;
    }

    private class RoomExchange(RoomChat chat)
    {
        private Guid exchangeId;
        private DiffieHellman? dh;
        private bool published;
        private byte[]? sessionKey;

        public bool HasKey => sessionKey != null;
        public string? Error { get; private set; }
        public RoomChat Chat { get; } = chat;

        public async Task UpdateAsync(ApiClient api, RoomResponse room, CancellationToken token)
        {
            if (exchangeId == Guid.Empty)
            {
                if (!room.IsContactJoined)
                {
                    Error = null;
                    return;
                }

                Guid id = await api.StartKeyExchangeAsync(room.Id, token);
                token.ThrowIfCancellationRequested();
                exchangeId = id;
            }

            if (room.IsContactJoined && !published)
            {
                DiffieHellman local = dh ?? await Task.Run(() => new DiffieHellman(), token);
                token.ThrowIfCancellationRequested();
                dh = local;
                await api.PublishRoomKeyAsync(room.Id, exchangeId, local.GetPublicKey(), token);
                token.ThrowIfCancellationRequested();
                published = true;
            }

            RoomKeyExchangeResponse response = await api.GetKeyExchangeAsync(room.Id, exchangeId, token);
            token.ThrowIfCancellationRequested();
            if (response.Id != exchangeId || response.PeerPublicKey is { Length: not DiffieHellman.PublicKeySize })
                throw new JsonException();

            if (!room.IsContactJoined || response.PeerPublicKey == null)
                ClearKey();
            else if (sessionKey == null && published && dh is DiffieHellman local)
            {
                Guid id = exchangeId;
                byte[] key = await Task.Run(() => local.DeriveRoomKey(response.PeerPublicKey, id), token);
                if (token.IsCancellationRequested)
                {
                    CryptographicOperations.ZeroMemory(key);
                    token.ThrowIfCancellationRequested();
                }
                sessionKey = key;
            }
            if (sessionKey != null)
                Chat.Connect(exchangeId, sessionKey);
            Error = null;
        }

        public void SetError(string message)
        {
            ClearKey();
            Error = message;
        }

        public void ClearKey()
        {
            Chat.Pause();
            if (sessionKey != null)
                CryptographicOperations.ZeroMemory(sessionKey);
            sessionKey = null;
        }

        public void Reset()
        {
            ClearKey();
            dh = null;
            exchangeId = Guid.Empty;
            published = false;
            Error = null;
        }

        public void Close()
        {
            Reset();
            Chat.Close();
        }
    }
}
