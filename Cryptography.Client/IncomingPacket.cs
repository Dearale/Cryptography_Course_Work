using System.IO;
using System.Security.Cryptography;
using Cryptography.Contracts;

namespace Cryptography.Client;

public class IncomingPacket : IDisposable
{
    private readonly FileStream file = TransferFile.OpenTemporary(FileOptions.RandomAccess);
    private readonly HashSet<long> outOfOrder = [];
    private long nextIndex;

    public IncomingPacket(long count)
    {
        Count = count;
    }

    public long Count { get; }
    public long ReceivedCount => nextIndex + outOfOrder.Count;
    public long LastFragmentAt { get; private set; } = Environment.TickCount64;

    public async Task AddAsync(CiphertextFragment fragment, CancellationToken token)
    {
        if (fragment.FragmentCount != Count)
            throw new CryptographicException("Разное число фрагментов одного сообщения");
        if (fragment.Index < nextIndex || outOfOrder.Contains(fragment.Index))
            return;

        await RandomAccess.WriteAsync(file.SafeFileHandle, fragment.Ciphertext, fragment.Index * CiphertextFragment.MaxBytes, token);
        LastFragmentAt = Environment.TickCount64;

        if (fragment.Index == nextIndex)
        {
            nextIndex++;
            while (outOfOrder.Remove(nextIndex))
                nextIndex++;
        }
        else
            outOfOrder.Add(fragment.Index);
    }

    public FileStream OpenRead()
    {
        file.Position = 0;
        return file;
    }

    public void Dispose() => file.Dispose();
}
