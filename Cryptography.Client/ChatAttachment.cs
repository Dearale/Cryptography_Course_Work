using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Media.Imaging;

namespace Cryptography.Client;

public record ChatAttachment(string Name, long ByteCount, BitmapSource? Preview = null)
{
    private Func<Stream, CancellationToken, Task>? CopyContentAsync { get; init; }

    public string Size => $"{ByteCount:N0} байт";

    public static ChatAttachment FromFile(string name, long length, string path, BitmapSource? preview = null) =>
        FromHistory(name, length, preview, async (output, token) =>
        {
            await using FileStream input = OpenRead(path);
            await input.CopyToAsync(output, 64 * 1024, token);
        });

    public static ChatAttachment FromHistory(string name, long length, BitmapSource? preview,
        Func<Stream, CancellationToken, Task> copy) =>
        new(name, length, preview) { CopyContentAsync = copy };

    public static Task<BitmapSource?> CreatePreviewAsync(string path, CancellationToken token) =>
        Task.Run(() =>
        {
            try
            {
                using FileStream input = OpenRead(path);
                return ReadPreview(input);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }, token);

    public async Task SaveAsync(string path, CancellationToken token)
    {
        using TransferFile temp = new(Path.GetDirectoryName(Path.GetFullPath(path))!);
        await using (FileStream output = temp.Open(FileAccess.Write))
            await (CopyContentAsync ?? throw new InvalidOperationException("Данные файла недоступны"))(output, token);

        token.ThrowIfCancellationRequested();
        File.Move(temp.Path, path, overwrite: true);
    }

    public static BitmapSource? ReadPreview(byte[]? data)
    {
        if (data == null)
            return null;

        using MemoryStream stream = new(data, writable: false);
        return ReadPreview(stream);
    }

    private static BitmapSource? ReadPreview(Stream stream)
    {
        try
        {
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

    public static FileStream OpenRead(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.Read,
        64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
}
