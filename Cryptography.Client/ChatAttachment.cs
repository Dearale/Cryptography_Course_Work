using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Media.Imaging;

namespace Cryptography.Client;

public record ChatAttachment(string Name, byte[]? Data, BitmapSource? Preview = null)
{
    public int ByteCount { get; private init; } = Data?.Length ?? 0;
    private Func<CancellationToken, Task<byte[]>>? ReadStoredData { get; init; }

    public string Size => $"{ByteCount:N0} байт";

    public static ChatAttachment FromHistory(string name, int length, BitmapSource? preview, Func<CancellationToken, Task<byte[]>> read) =>
        new(name, null, preview) { ByteCount = length, ReadStoredData = read };

    public Task<byte[]> LoadDataAsync(CancellationToken token) =>
        ReadStoredData?.Invoke(token) ?? Task.FromResult(Data ?? throw new InvalidOperationException("Данные файла недоступны"));

    public static async Task<ChatAttachment> ReadAsync(string path, CancellationToken token)
    {
        await using FileStream input = new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        if (input.Length > RoomMessagePacket.MaxFileBytes)
            throw new ArgumentException($"Максимальный размер файла — {RoomMessagePacket.MaxFileBytes / (1024 * 1024)} МиБ.", nameof(path));

        byte[] data = new byte[(int)input.Length];
        await input.ReadExactlyAsync(data, token);
        return new ChatAttachment(Path.GetFileName(path), data);
    }

    public Task<ChatAttachment> WithPreviewAsync(CancellationToken token) =>
        Task.Run(() => this with { Preview = ReadPreview(Data) }, token);

    public async Task SaveAsync(string path, CancellationToken token)
    {
        byte[] data = await LoadDataAsync(token);
        string temp = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
        FileStream output = new(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.Asynchronous);
        try
        {
            await using (output)
                await output.WriteAsync(data, token);

            token.ThrowIfCancellationRequested();
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }

    public static BitmapSource? ReadPreview(byte[]? data)
    {
        if (data == null)
            return null;

        try
        {
            using MemoryStream stream = new(data, writable: false);
            BitmapDecoder decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.DelayCreation, BitmapCacheOption.None);
            BitmapFrame frame = decoder.Frames[0];
            if ((long)frame.PixelWidth * frame.PixelHeight > 20_000_000)
                return null;

            stream.Position = 0;
            BitmapImage preview = new();
            preview.BeginInit();
            preview.StreamSource = stream;
            preview.CacheOption = BitmapCacheOption.OnLoad;

            if (frame.PixelWidth >= frame.PixelHeight)
                preview.DecodePixelWidth = Math.Min(360, frame.PixelWidth);
            else
                preview.DecodePixelHeight = Math.Min(360, frame.PixelHeight);

            preview.EndInit();
            preview.Freeze();
            return preview;
        }
        catch (Exception exception) when (exception is IOException or FormatException or NotSupportedException or
            ArgumentException or InvalidOperationException or COMException)
        {
            return null;
        }
    }
}
