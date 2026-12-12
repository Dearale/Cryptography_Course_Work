using System.Text.Json;
using Cryptography.Contracts;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;

namespace Cryptography.Server.Messaging;

public class CiphertextBroker : IAsyncDisposable
{
    private const string StreamName = "COURSE_CIPHERTEXT";
    private const string SubjectPrefix = "course.ciphertext";
    private readonly NatsConnection connection;
    private readonly NatsJSContext jetStream;

    public CiphertextBroker(IConfiguration configuration)
    {
        connection = new NatsConnection(NatsOpts.Default with
        {
            Url = configuration["Broker:Url"] ?? "nats://127.0.0.1:4222",
            ConnectTimeout = TimeSpan.FromSeconds(3),
            RequestTimeout = TimeSpan.FromSeconds(5)
        });
        jetStream = new NatsJSContext(connection);
    }

    public async Task<bool> PublishAsync(Guid exchangeId, bool toFirst, CiphertextFragment fragment, CancellationToken cancellationToken)
    {
        await EnsureStreamAsync(cancellationToken);
        string subject = Subject(exchangeId, toFirst);
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(fragment, JsonSerializerOptions.Web);
        NatsJSPubOpts options = new() { MsgId = $"{subject}.{fragment.MessageId:N}.{fragment.Index}", ExpectedStream = StreamName };
        PubAckResponse ack = await jetStream.PublishAsync(subject, body, NatsRawSerializer<byte[]>.Default, opts: options,
            cancellationToken: cancellationToken);

        if (ack.Error is { ErrCode: 10077, Description: "maximum messages per subject exceeded" or "maximum bytes exceeded" })
            return false;

        if (!ack.Duplicate || ack.Error != null)
            ack.EnsureSuccess();
        return true;
    }

    public async Task<bool> DeliverAsync(Guid exchangeId, bool toFirst, Func<byte[], Task> deliver, CancellationToken cancellationToken)
    {
        await EnsureStreamAsync(cancellationToken);
        ConsumerConfig config = new($"{exchangeId:N}_{(toFirst ? 1 : 2)}")
        {
            FilterSubject = Subject(exchangeId, toFirst),
            AckPolicy = ConsumerConfigAckPolicy.Explicit,
            AckWait = TimeSpan.FromSeconds(30),
            MaxAckPending = 1,
            InactiveThreshold = TimeSpan.FromMinutes(6)
        };
        INatsJSConsumer consumer = await jetStream.CreateOrUpdateConsumerAsync(StreamName, config, cancellationToken);
        INatsJSMsg<byte[]>? message = await consumer.NextAsync(NatsRawSerializer<byte[]>.Default,
            new NatsJSNextOpts { Expires = TimeSpan.FromSeconds(1) }, cancellationToken);
        if (message == null)
            return false;

        message.EnsureSuccess();
        await deliver(message.Data!);
        await message.AckAsync(new AckOpts { DoubleAck = true });
        return true;
    }

    private async Task EnsureStreamAsync(CancellationToken cancellationToken)
    {
        StreamConfig config = new(StreamName, [$"{SubjectPrefix}.>"])
        {
            Retention = StreamConfigRetention.Workqueue,
            Storage = StreamConfigStorage.Memory,
            MaxAge = TimeSpan.FromMinutes(5),
            MaxBytes = 64 * 1024 * 1024,
            MaxMsgSize = 96 * 1024,
            MaxMsgsPerSubject = 128,
            Discard = StreamConfigDiscard.New,
            DiscardNewPerSubject = true,
            DuplicateWindow = TimeSpan.FromMinutes(2)
        };
        await jetStream.CreateStreamAsync(config, cancellationToken);
    }

    private static string Subject(Guid exchangeId, bool toFirst) => $"{SubjectPrefix}.{exchangeId:N}.{(toFirst ? 1 : 2)}";

    public ValueTask DisposeAsync() => connection.DisposeAsync();
}
