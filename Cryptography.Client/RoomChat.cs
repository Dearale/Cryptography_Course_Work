using System.Collections.ObjectModel;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class RoomChat(ApiClient api, RoomResponse room, ChatHistory history, Guid userId)
{
    private const int MaxPendingMessages = 4;
    private const long IncomingTimeoutMs = 180_000;

    private readonly Dictionary<Guid, IncomingPacket> incoming = [];
    private readonly HashSet<Guid> received = [];
    private readonly List<long> displayedRows = [];

    private long beforeId = long.MaxValue;
    private bool historyLoaded;
    private bool historyReadFailed;
    private bool historyWriteFailed;
    private bool closed;
    private Task transfers = Task.CompletedTask;

    private Guid exchangeId;
    private Connection? connection;
    private ChatWindow? window;
    private Guid? receivingId;
    private CancellationTokenSource? decrypting;

    public ObservableCollection<ChatMessage> Messages { get; } = [];
    public bool IsConnected => connection != null;
    public bool IsReceiving => receivingId.HasValue;
    public bool IsDecrypting => decrypting != null;
    public double? ReceiveProgress { get; private set; }
    public string? ReceiveStatus { get; private set; }
    public bool HasEarlierMessages { get; private set; }
    public bool LoadingHistory { get; private set; }
    public string MaxFileSize
    {
        get
        {
            long bytes = api.TransferLimits.MaxFileBytes;
            long mib = 1024 * 1024;
            long gib = 1024 * mib;
            if (bytes % gib == 0)
                return $"{bytes / gib:N0} ГиБ";
            if (bytes % mib == 0)
                return $"{bytes / mib:N0} МиБ";
            return $"{bytes:N0} байт";
        }
    }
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
            received.Clear();
        }

        Connection current = new(id, key);
        connection = current;
        StateChanged?.Invoke(this, EventArgs.Empty);
        Track(ReceiveAsync(current));
    }

    public void Pause()
    {
        if (connection is not Connection current)
            return;

        connection = null;
        current.Lifetime.Cancel();
        current.Lifetime.Dispose();
        foreach (Guid id in incoming.Keys.ToArray())
            RemoveIncoming(id);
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
        received.Clear();
        displayedRows.Clear();
        Messages.Clear();
    }

    public Task WaitForTransfersAsync() => transfers;

    private void Track(Task operation) =>
        transfers = transfers.IsCompletedSuccessfully ? operation : Task.WhenAll(transfers, operation);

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

    private async Task RememberAsync(Guid messageId, ChatMessage message, TransferFile? file = null)
    {
        try
        {
            long? id = await history.AppendAsync(userId, room.Id, messageId, message, file);
            if (closed || id is not long rowId)
                return;

            DisplayStoredMessage(rowId, message);
        }
        catch (Exception exception) when (ChatHistory.IsStorageError(exception))
        {
            if (closed)
                return;

            Messages.Add(message.Attachment == null ? message : new ChatMessage(message.Attachment.Name, message.Outgoing));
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
        StartSendAsync(text, null, progress, token, null);

    public Task SendFileAsync(string path, IProgress<double> progress, CancellationToken token, IProgress<double>? encryptionProgress = null) =>
        StartSendAsync(string.Empty, path, progress, token, encryptionProgress);

    private Task StartSendAsync(string text, string? path, IProgress<double> progress, CancellationToken token,
        IProgress<double>? encryptionProgress)
    {
        Task send = SendAsync(text, path, progress, token, encryptionProgress);
        Track(ObserveSendAsync(send));
        return send;
    }

    private static async Task ObserveSendAsync(Task operation)
    {
        try
        {
            await operation;
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception) || ChatHistory.IsStorageError(exception) ||
            exception is CryptographicException or ArgumentException or InvalidOperationException)
        {
        }
    }

    private async Task SendAsync(string text, string? path, IProgress<double> progress, CancellationToken cancellationToken,
        IProgress<double>? encryptionProgress)
    {
        Connection current = connection ?? throw new InvalidOperationException("Ключ комнаты недоступен");
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(current.Token, cancellationToken);
        CancellationToken token = linked.Token;
        Guid messageId = Guid.NewGuid();

        if (path == null)
        {
            byte[] data = await RoomMessagePacket.EncryptAsync(text, messageId, room.Settings, current.Key, token);
            using MemoryStream packet = new(data, writable: false);
            await SendPacketAsync(packet, messageId, current, progress, token);
            await RememberAsync(messageId, new ChatMessage(text, Outgoing: true));
            return;
        }

        using TransferFile original = history.CreateAttachment();
        long length;
        await using (FileStream input = ChatAttachment.OpenRead(path))
        {
            length = input.Length;
            if (length > api.TransferLimits.MaxFileBytes)
                throw new ArgumentException("Недопустимый размер файла", nameof(path));

            await using FileStream snapshot = original.Open(FileAccess.Write);
            await input.CopyToAsync(snapshot, 64 * 1024, token);
        }

        string name = Path.GetFileName(path);
        ChatAttachment file = ChatAttachment.FromFile(name, length, original.Path,
            await ChatAttachment.CreatePreviewAsync(original.Path, token));

        await using (FileStream packet = TransferFile.OpenTemporary())
        {
            await using (FileStream snapshot = original.Open(FileAccess.Read))
                await RoomMessagePacket.EncryptFileAsync(snapshot, packet, name, messageId, room.Settings, current.Key,
                    api.TransferLimits, token, encryptionProgress);

            packet.Position = 0;
            await SendPacketAsync(packet, messageId, current, progress, token);
        }

        await RememberAsync(messageId, new ChatMessage(string.Empty, Outgoing: true, file), original);
    }

    private async Task SendPacketAsync(Stream packet, Guid messageId, Connection current, IProgress<double> progress, CancellationToken token)
    {
        progress.Report(0);
        long count = FileTransferLimits.FragmentCount(packet.Length);
        byte[] buf = new byte[CiphertextFragment.MaxBytes];

        for (long i = 0; i < count; i++)
        {
            int size = (int)Math.Min(CiphertextFragment.MaxBytes, packet.Length - packet.Position);
            byte[] bytes = size == buf.Length ? buf : new byte[size];
            await packet.ReadExactlyAsync(bytes, token);
            CiphertextFragment fragment = new()
            {
                MessageId = messageId,
                Index = i,
                FragmentCount = count,
                Ciphertext = bytes
            };

            await api.SendFragmentAsync(room.Id, current.Id, fragment, token);
            progress.Report((double)(i + 1) / count);
        }

        token.ThrowIfCancellationRequested();
    }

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
                    bool expired = ExpireIncoming();
                    if (fragment == null)
                    {
                        if (expired)
                            SetReceiveStatus("Приём сообщения прервался.");
                        await Task.Delay(150, token);
                        continue;
                    }

                    await AddFragmentAsync(fragment, current, token);
                }
                catch (HttpRequestException exception) when (exception.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.NotFound)
                {
                    if (ReferenceEquals(connection, current))
                        Pause();

                    return;
                }
                catch (Exception exception) when (exception is ArgumentException or CryptographicException or EndOfStreamException)
                {
                    token.ThrowIfCancellationRequested();
                    SetReceiveStatus("Получено повреждённое сообщение.");
                }
                catch (Exception exception) when (ChatHistory.IsStorageError(exception))
                {
                    token.ThrowIfCancellationRequested();
                    SetReceiveStatus("Не удалось сохранить полученный файл.");
                    await Task.Delay(1000, token);
                }
                catch (Exception exception) when (RequestErrors.IsExpected(exception))
                {
                    token.ThrowIfCancellationRequested();
                    ExpireIncoming();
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

        decrypting?.Cancel();
        RemoveIncoming(id);
    }

    private async Task FinishReceiveAsync(Guid id, IncomingPacket packet, Connection current, CancellationToken token)
    {
        using CancellationTokenSource operation = CancellationTokenSource.CreateLinkedTokenSource(token);
        decrypting = operation;
        SetReceiveProgress(id, null);
        Progress<double> progress = new(value =>
        {
            if (ReferenceEquals(decrypting, operation) && !operation.IsCancellationRequested)
                SetReceiveProgress(id, value);
        });
        TransferFile? original = null;
        try
        {
            await using FileStream input = packet.OpenRead();
            (string text, string? name, long len) = await RoomMessagePacket.DecryptAsync(input, id, room.Settings,
                current.Key, api.TransferLimits, () =>
                {
                    original = history.CreateAttachment();
                    return original.Open(FileAccess.Write);
                }, operation.Token, progress);

            ChatAttachment? file = original == null ? null : ChatAttachment.FromFile(name!, len, original.Path,
                await ChatAttachment.CreatePreviewAsync(original.Path, operation.Token));

            operation.Token.ThrowIfCancellationRequested();
            received.Add(id);
            await RememberAsync(id, new ChatMessage(text, Outgoing: false, file), original);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested && !token.IsCancellationRequested)
        {
        }
        finally
        {
            original?.Dispose();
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

    private async Task AddFragmentAsync(CiphertextFragment fragment, Connection current, CancellationToken token)
    {
        Guid id = fragment.MessageId;
        if (received.Contains(id))
            return;

        try
        {
            if (!api.TransferLimits.Allows(fragment))
                throw new CryptographicException("Недопустимый фрагмент сообщения");

            if (!incoming.TryGetValue(id, out IncomingPacket? packet))
            {
                if (incoming.Count == MaxPendingMessages)
                    RemoveIncoming(incoming.MinBy(entry => entry.Value.LastFragmentAt).Key);

                packet = new IncomingPacket(fragment.FragmentCount);
                incoming.Add(id, packet);
            }

            await packet.AddAsync(fragment, token);
            token.ThrowIfCancellationRequested();
            if (received.Contains(id))
                return;

            if (packet.ReceivedCount < packet.Count)
            {
                SetReceiveProgress(id, (double)packet.ReceivedCount / packet.Count);
                return;
            }

            incoming.Remove(id);
            using (packet)
                await FinishReceiveAsync(id, packet, current, token);
        }
        catch
        {
            if (!token.IsCancellationRequested)
                RemoveIncoming(id);
            throw;
        }
    }

    private void RemoveIncoming(Guid id)
    {
        if (incoming.Remove(id, out IncomingPacket? packet))
            packet.Dispose();
        received.Add(id);
        if (receivingId == id)
            SetReceiveProgress(null, null);
    }

    private bool ExpireIncoming()
    {
        long now = Environment.TickCount64;
        Guid[] expired = incoming.Where(entry => now - entry.Value.LastFragmentAt >= IncomingTimeoutMs)
            .Select(entry => entry.Key).ToArray();
        foreach (Guid id in expired)
            RemoveIncoming(id);
        return expired.Length != 0;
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
