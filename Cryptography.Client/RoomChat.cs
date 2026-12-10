using System.Collections.ObjectModel;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class RoomChat(ApiClient api, RoomResponse room, ChatHistory history, Guid userId)
{
    private const int MaxPendingMessages = 4;
    private const int MaxFragments = (RoomMessagePacket.MaxPacketBytes + CiphertextFragment.MaxBytes - 1) / CiphertextFragment.MaxBytes;

    private readonly Dictionary<Guid, IncomingMessage> incoming = [];
    private readonly HashSet<Guid> received = [];
    private readonly List<long> displayedRows = [];
    private long beforeId = long.MaxValue;
    private bool historyLoaded;
    private bool historyReadFailed;
    private bool historyWriteFailed;
    private bool closed;
    private Guid exchangeId;
    private Connection? connection;
    private ChatWindow? window;
    private Guid? receivingId;
    private CancellationTokenSource? decrypting;

    public ObservableCollection<ChatMessage> Messages { get; } = [];
    public bool IsConnected => connection != null;
    public bool IsReceiving => receivingId.HasValue;
    public double? ReceiveProgress { get; private set; }
    public string? ReceiveStatus { get; private set; }
    public bool HasEarlierMessages { get; private set; }
    public bool LoadingHistory { get; private set; }
    public string? HistoryError => historyReadFailed ? "Не удалось загрузить историю."
        : historyWriteFailed ? "Не удалось сохранить сообщение в истории." : null;
    public event EventHandler? StateChanged;

    public void Connect(Guid id, byte[] key)
    {
        if (closed || (connection != null && exchangeId == id))
            return;

        Pause();
        if (exchangeId != id)
        {
            exchangeId = id;
            incoming.Clear();
            received.Clear();
        }

        Connection current = new(id, key);
        connection = current;
        StateChanged?.Invoke(this, EventArgs.Empty);
        _ = ReceiveAsync(current);
    }

    public void Pause()
    {
        if (connection is not Connection current)
            return;

        connection = null;
        current.Lifetime.Cancel();
        current.Lifetime.Dispose();
        decrypting = null;
        receivingId = null;
        ReceiveProgress = null;
        ReceiveStatus = null;
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void Open(Window owner, string login)
    {
        if (window != null)
        {
            window.Activate();
            return;
        }

        window = new ChatWindow(this, login) { Owner = owner };
        window.Closed += (_, _) => window = null;
        window.Show();
    }

    public void Close()
    {
        closed = true;
        Pause();
        window?.Close();
        incoming.Clear();
        received.Clear();
        displayedRows.Clear();
        Messages.Clear();
    }

    public async Task LoadHistoryAsync(bool earlier = false)
    {
        if (closed || LoadingHistory || (historyLoaded && (!earlier || !HasEarlierMessages)))
            return;

        LoadingHistory = true;
        StateChanged?.Invoke(this, EventArgs.Empty);
        try
        {
            List<(long Id, ChatMessage Message)> page = await history.ReadPageAsync(userId, room.Id, beforeId);
            if (closed)
                return;

            historyLoaded = true;
            historyReadFailed = false;
            HasEarlierMessages = page.Count > ChatHistory.PageSize;
            foreach ((long id, ChatMessage message) in page.Take(ChatHistory.PageSize))
            {
                DisplayStoredMessage(id, message);
                beforeId = id;
            }
        }
        catch (Exception exception) when (ChatHistory.IsStorageError(exception))
        {
            historyReadFailed = true;
        }
        finally
        {
            LoadingHistory = false;
            if (!closed)
                StateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    private async Task RememberAsync(Guid messageId, ChatMessage message)
    {
        try
        {
            long? id = await history.AppendAsync(userId, room.Id, messageId, message);
            if (closed || id is not long rowId)
                return;

            if (message.Attachment is ChatAttachment file)
                message = message with
                {
                    Attachment = ChatAttachment.FromHistory(file.Name, file.ByteCount, file.Preview,
                        token => history.ReadFileAsync(userId, room.Id, rowId, token))
                };
            DisplayStoredMessage(rowId, message);
        }
        catch (Exception exception) when (ChatHistory.IsStorageError(exception))
        {
            if (closed)
                return;

            Messages.Add(message);
            historyWriteFailed = true;
            StateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    private void DisplayStoredMessage(long id, ChatMessage message)
    {
        int index = displayedRows.BinarySearch(id);
        if (index >= 0)
            return;

        index = ~index;
        displayedRows.Insert(index, id);
        Messages.Insert(index, message);
    }

    public Task SendAsync(string text, IProgress<double> progress, CancellationToken token) =>
        SendAsync(text, null, progress, token);

    public Task SendFileAsync(string path, IProgress<double> progress, CancellationToken token) =>
        SendAsync(string.Empty, path, progress, token);

    private async Task SendAsync(string text, string? path, IProgress<double> progress, CancellationToken cancellationToken)
    {
        Connection current = connection ?? throw new InvalidOperationException("Ключ комнаты недоступен");
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(current.Token, cancellationToken);
        CancellationToken token = linked.Token;
        Guid messageId = Guid.NewGuid();

        ChatAttachment? file = path == null ? null : await ChatAttachment.ReadAsync(path, token);
        if (file != null)
            file = await file.WithPreviewAsync(token);

        token.ThrowIfCancellationRequested();
        byte[] packet = file == null
            ? await RoomMessagePacket.EncryptAsync(text, messageId, room.Settings, current.Key, token)
            : await RoomMessagePacket.EncryptAsync(file, messageId, room.Settings, current.Key, token);
        progress.Report(0);
        int count = (packet.Length + CiphertextFragment.MaxBytes - 1) / CiphertextFragment.MaxBytes;

        for (int i = 0; i < count; i++)
        {
            token.ThrowIfCancellationRequested();
            int offset = i * CiphertextFragment.MaxBytes;
            CiphertextFragment fragment = new()
            {
                MessageId = messageId,
                Index = i,
                FragmentCount = count,
                Ciphertext = packet.AsSpan(offset, Math.Min(CiphertextFragment.MaxBytes, packet.Length - offset)).ToArray()
            };

            try
            {
                await api.SendFragmentAsync(room.Id, current.Id, fragment, token);
            }
            catch (Exception exception) when (!token.IsCancellationRequested && IsTemporarySendError(exception))
            {
                await Task.Delay(250, token);
                await api.SendFragmentAsync(room.Id, current.Id, fragment, token);
            }

            progress.Report((double)(i + 1) / count);
        }

        token.ThrowIfCancellationRequested();
        await RememberAsync(messageId, new ChatMessage(text, Outgoing: true, file));
    }

    private static bool IsTemporarySendError(Exception exception) =>
        exception is OperationCanceledException or HttpRequestException
        { StatusCode: null or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout or HttpStatusCode.RequestTimeout };

    private async Task ReceiveAsync(Connection current)
    {
        CancellationToken token = current.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    CiphertextFragment? fragment = await api.ReceiveFragmentAsync(room.Id, current.Id, token);
                    token.ThrowIfCancellationRequested();

                    SetReceiveStatus(null);
                    if (fragment == null)
                    {
                        if (receivingId is Guid id && incoming.TryGetValue(id, out IncomingMessage? message) &&
                            Environment.TickCount64 - message.LastFragmentAt >= 30_000)
                        {
                            CancelReceive();
                            SetReceiveStatus("Приём сообщения прервался.");
                        }
                        await Task.Delay(150, token);
                        continue;
                    }

                    byte[]? packet = AddFragment(fragment);
                    if (packet != null)
                        await FinishReceiveAsync(fragment.MessageId, packet, current, token);
                }
                catch (HttpRequestException exception) when (exception.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.NotFound)
                {
                    if (ReferenceEquals(connection, current))
                        Pause();

                    return;
                }
                catch (Exception exception) when (exception is ArgumentException or CryptographicException)
                {
                    token.ThrowIfCancellationRequested();
                    SetReceiveStatus("Получено повреждённое сообщение.");
                }
                catch (Exception exception) when (RequestErrors.IsExpected(exception))
                {
                    token.ThrowIfCancellationRequested();
                    SetReceiveStatus("Не удалось получить сообщения. Повторяем…");
                    await Task.Delay(1000, token);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
    }

    public void CancelReceive()
    {
        if (receivingId is not Guid id)
            return;

        incoming.Remove(id);
        received.Add(id);
        decrypting?.Cancel();
        SetReceiveProgress(null, null);
    }

    private async Task FinishReceiveAsync(Guid id, byte[] packet, Connection current, CancellationToken token)
    {
        using CancellationTokenSource operation = CancellationTokenSource.CreateLinkedTokenSource(token);
        decrypting = operation;
        SetReceiveProgress(id, null);
        try
        {
            ChatMessage message = await RoomMessagePacket.DecryptAsync(packet, id, room.Settings, current.Key, operation.Token);
            if (message.Attachment is ChatAttachment file)
                message = message with { Attachment = await file.WithPreviewAsync(operation.Token) };

            operation.Token.ThrowIfCancellationRequested();
            received.Add(id);
            await RememberAsync(id, message);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested && !token.IsCancellationRequested)
        {
        }
        finally
        {
            if (ReferenceEquals(decrypting, operation))
            {
                decrypting = null;
                SetReceiveProgress(null, null);
            }
        }
    }

    private void SetReceiveProgress(Guid? id, double? progress)
    {
        if (receivingId == id && ReceiveProgress == progress)
            return;

        receivingId = id;
        ReceiveProgress = progress;
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void SetReceiveStatus(string? status)
    {
        if (ReceiveStatus == status)
            return;

        ReceiveStatus = status;
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    private byte[]? AddFragment(CiphertextFragment fragment)
    {
        if (fragment.MessageId == Guid.Empty || fragment.FragmentCount is < 1 or > MaxFragments ||
            fragment.Index < 0 || fragment.Index >= fragment.FragmentCount ||
            fragment.Ciphertext is not { Length: > 0 and <= CiphertextFragment.MaxBytes } ||
            (fragment.Index < fragment.FragmentCount - 1 && fragment.Ciphertext.Length != CiphertextFragment.MaxBytes))
            throw new CryptographicException("Недопустимый фрагмент сообщения");

        if (received.Contains(fragment.MessageId))
            return null;

        if (!incoming.TryGetValue(fragment.MessageId, out IncomingMessage? message))
        {
            if (incoming.Count == MaxPendingMessages)
                incoming.Remove(incoming.Keys.First());

            message = new IncomingMessage(fragment.FragmentCount);
            incoming.Add(fragment.MessageId, message);
        }

        if (message.Parts.Length != fragment.FragmentCount)
            throw new CryptographicException("Разное число фрагментов одного сообщения");

        if (message.Parts[fragment.Index] != null)
            return null;

        message.Parts[fragment.Index] = fragment.Ciphertext;
        message.LastFragmentAt = Environment.TickCount64;
        if (++message.ReceivedCount != message.Parts.Length)
        {
            SetReceiveProgress(fragment.MessageId, (double)message.ReceivedCount / message.Parts.Length);
            return null;
        }

        incoming.Remove(fragment.MessageId);
        int len = message.Parts.Sum(part => part.Length);
        if (len > RoomMessagePacket.MaxPacketBytes)
        {
            SetReceiveProgress(null, null);
            throw new CryptographicException("Слишком большое сообщение");
        }

        byte[] packet = new byte[len];
        int offset = 0;
        foreach (byte[] part in message.Parts)
        {
            part.CopyTo(packet, offset);
            offset += part.Length;
        }
        return packet;
    }

    private class IncomingMessage(int count)
    {
        public byte[][] Parts { get; } = new byte[count][];
        public int ReceivedCount { get; set; }
        public long LastFragmentAt { get; set; }
    }

    private class Connection(Guid id, byte[] key)
    {
        public Guid Id { get; } = id;
        public byte[] Key { get; } = key;
        public CancellationTokenSource Lifetime { get; } = new();
        public CancellationToken Token => Lifetime.Token;
    }
}

public record ChatMessage(string Text, bool Outgoing, ChatAttachment? Attachment = null);
