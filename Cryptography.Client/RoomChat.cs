using System.Collections.ObjectModel;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Windows;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class RoomChat(ApiClient api, RoomResponse room)
{
    private const int MaxPendingMessages = 16;
    private const int MaxTextFragments = (RoomTextMessage.MaxPacketBytes + CiphertextFragment.MaxBytes - 1) / CiphertextFragment.MaxBytes;

    private readonly Dictionary<Guid, IncomingMessage> incoming = [];
    private readonly HashSet<Guid> received = [];
    private Guid exchangeId;
    private Connection? connection;
    private ChatWindow? window;

    public ObservableCollection<ChatMessage> Messages { get; } = [];
    public bool IsConnected => connection != null;
    public string? ReceiveStatus { get; private set; }
    public event EventHandler? StateChanged;

    public void Connect(Guid id, byte[] key)
    {
        if (connection != null && exchangeId == id)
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
        Pause();
        window?.Close();
        incoming.Clear();
        received.Clear();
        Messages.Clear();
    }

    public async Task SendAsync(string text, IProgress<double> progress, CancellationToken cancellationToken)
    {
        Connection current = connection ?? throw new InvalidOperationException("Ключ комнаты недоступен");
        using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(current.Token, cancellationToken);
        CancellationToken token = linked.Token;
        Guid messageId = Guid.NewGuid();
        byte[] packet = await RoomTextMessage.EncryptAsync(text, messageId, room.Settings, current.Key, token);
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
        Messages.Add(new ChatMessage(text, Outgoing: true));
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
                        await Task.Delay(150, token);
                        continue;
                    }

                    byte[]? packet = AddFragment(fragment);
                    if (packet != null)
                    {
                        string text = await RoomTextMessage.DecryptAsync(packet, fragment.MessageId, room.Settings, current.Key, token);
                        token.ThrowIfCancellationRequested();
                        received.Add(fragment.MessageId);
                        Messages.Add(new ChatMessage(text, Outgoing: false));
                    }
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

    private void SetReceiveStatus(string? status)
    {
        if (ReceiveStatus == status)
            return;
        ReceiveStatus = status;
        StateChanged?.Invoke(this, EventArgs.Empty);
    }

    private byte[]? AddFragment(CiphertextFragment fragment)
    {
        if (fragment.MessageId == Guid.Empty || fragment.FragmentCount is < 1 or > MaxTextFragments ||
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
        if (++message.ReceivedCount != message.Parts.Length)
            return null;

        incoming.Remove(fragment.MessageId);
        int len = message.Parts.Sum(part => part.Length);
        if (len > RoomTextMessage.MaxPacketBytes)
            throw new CryptographicException("Слишком большое сообщение");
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
    }

    private class Connection(Guid id, byte[] key)
    {
        public Guid Id { get; } = id;
        public byte[] Key { get; } = key;
        public CancellationTokenSource Lifetime { get; } = new();
        public CancellationToken Token => Lifetime.Token;
    }
}

public record ChatMessage(string Text, bool Outgoing);
