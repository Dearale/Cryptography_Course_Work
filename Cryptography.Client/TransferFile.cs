using System.IO;

namespace Cryptography.Client;

public class TransferFile : IDisposable
{
    private bool keep;

    public TransferFile(string directory)
    {
        Directory.CreateDirectory(directory);
        Path = System.IO.Path.Combine(directory, Guid.NewGuid().ToString("N") + ".bin");
        using FileStream file = new(Path, FileMode.CreateNew);
    }

    public string Path { get; }

    public FileStream Open(FileAccess access, FileOptions options = FileOptions.SequentialScan) =>
        new(Path, FileMode.Open, access, FileShare.Read | FileShare.Delete, 64 * 1024, FileOptions.Asynchronous | options);

    public static FileStream OpenTemporary(FileOptions options = FileOptions.SequentialScan) =>
        new(System.IO.Path.Combine(System.IO.Path.GetTempPath(), System.IO.Path.GetRandomFileName()), FileMode.CreateNew,
            FileAccess.ReadWrite, FileShare.None, 64 * 1024, FileOptions.Asynchronous | FileOptions.DeleteOnClose | options);

    public void Keep() => keep = true;

    public void Dispose()
    {
        if (!keep)
            File.Delete(Path);
    }
}
