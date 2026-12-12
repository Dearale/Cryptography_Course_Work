using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using Cryptography.Contracts;
using Cryptography.Core;

namespace Cryptography.Client.Tests;

public class FragmentBackpressureTests
{
    [Test]
    public async Task RetriesTheSameFragmentWhenQueueFreesUp()
    {
        FragmentHandler handler = new(HttpStatusCode.TooManyRequests, HttpStatusCode.Accepted);
        using ApiClient api = await LoginAsync(handler);
        CiphertextFragment fragment = NewFragment();
        await api.SendFragmentAsync(Guid.NewGuid(), Guid.NewGuid(), fragment, CancellationToken.None);
        Assert.That(handler.Submissions, Has.Count.EqualTo(2));
        foreach (CiphertextFragment posted in handler.Submissions)
        {
            Assert.That(posted.MessageId, Is.EqualTo(fragment.MessageId));
            Assert.That(posted.Index, Is.EqualTo(fragment.Index));
            Assert.That(posted.Ciphertext, Is.EqualTo(fragment.Ciphertext));
        }
    }

    [Test]
    public async Task WaitingForQueueSupportsCancellation()
    {
        FragmentHandler handler = new(HttpStatusCode.TooManyRequests);
        using ApiClient api = await LoginAsync(handler);
        using CancellationTokenSource cancel = new();
        Task sending = api.SendFragmentAsync(Guid.NewGuid(), Guid.NewGuid(), NewFragment(), cancel.Token);
        await handler.FirstFragment.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancel.Cancel();
        Assert.CatchAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.That(handler.Submissions, Has.Count.EqualTo(1));
    }

    [Test]
    public async Task CancellingAnAttachmentWhileQueueIsFullDeletesThePendingOriginal()
    {
        FragmentHandler handler = new(HttpStatusCode.TooManyRequests);
        using ApiClient api = await LoginAsync(handler);
        using CancellationTokenSource cancel = new();
        string directory = Directory.CreateTempSubdirectory("CourseSendTests-").FullName;
        string source = Path.Combine(directory, "source.bin");
        string attachments = Path.Combine(directory, "history-attachments");
        RoomCipherSettings settings = new() { Algorithm = CipherAlgorithm.Rc6, Mode = CipherMode.CTR, Padding = PaddingMode.PKCS7 };
        RoomResponse room = new(Guid.NewGuid(), Guid.NewGuid(), settings, true, true);
        RoomChat chat = new(api, room, new ChatHistory(Path.Combine(directory, "history.db")), Guid.NewGuid());
        try
        {
            await File.WriteAllBytesAsync(source, [1, 2, 3]);
            chat.Connect(Guid.NewGuid(), new byte[32]);
            Task sending = chat.SendFileAsync(source, new Progress<double>(), cancel.Token);
            await handler.FirstFragment.Task.WaitAsync(TimeSpan.FromSeconds(5));
            cancel.Cancel();
            Assert.CatchAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.That(chat.Messages, Is.Empty);
            Assert.That(Directory.GetFiles(attachments), Is.Empty);
            Assert.That(await File.ReadAllBytesAsync(source), Is.EqualTo(new byte[] { 1, 2, 3 }));
        }
        finally
        {
            chat.Close();
            await chat.WaitForTransfersAsync();
            File.Delete(source);
            if (Directory.Exists(attachments))
                Directory.Delete(attachments);
            Directory.Delete(directory);
        }
    }

    private static CiphertextFragment NewFragment() =>
        new() { MessageId = Guid.NewGuid(), Index = 0, FragmentCount = 1, Ciphertext = [1, 2, 3] };

    private static async Task<ApiClient> LoginAsync(FragmentHandler handler)
    {
        ApiClient api = new(new HttpClient(handler) { BaseAddress = new Uri("https://localhost/") });
        await api.LoginAsync(new LoginRequest { Login = "Alice", Password = "password" }, CancellationToken.None);
        return api;
    }

    private class FragmentHandler(params HttpStatusCode[] replies) : HttpMessageHandler
    {
        public TaskCompletionSource FirstFragment { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public List<CiphertextFragment> Submissions { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri!.AbsolutePath == "/api/auth/login")
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = JsonContent.Create(new LoginResponse("token", DateTimeOffset.MaxValue, new UserResponse(Guid.NewGuid(), "Alice")))
                };
            if (request.RequestUri.AbsolutePath.EndsWith("/receive", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.NoContent);

            CiphertextFragment? fragment = await request.Content!.ReadFromJsonAsync<CiphertextFragment>(cancellationToken);
            Submissions.Add(fragment!);
            FirstFragment.TrySetResult();
            return new HttpResponseMessage(replies[Math.Min(Submissions.Count - 1, replies.Length - 1)]);
        }
    }
}
