using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Cryptography.Contracts;
using CipherMode = Cryptography.Core.CipherMode;
using PaddingMode = Cryptography.Core.PaddingMode;

namespace Cryptography.Client.Tests;

public class AttachmentTransferTests
{
    private static readonly RoomCipherSettings settings = new()
    {
        Algorithm = CipherAlgorithm.Rc6,
        Mode = CipherMode.CTR,
        Padding = PaddingMode.PKCS7
    };
    private static readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    [TestCase(9L * 1024 * 1024 + 17)]
    [TestCase(FileTransferLimits.DefaultMaxFileBytes, Explicit = true, TestName = "OneGiBAttachmentCanRoundTripOnDisk")]
    public async Task FileLargerThanQueueIsEncryptedAssembledAndAuthenticatedOnDisk(long length)
    {
        Guid id = Guid.NewGuid();
        FileTransferLimits limits = new();
        await using FileStream input = TransferFile.OpenTemporary();
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[CiphertextFragment.MaxBytes];
        for (long offset = 0; offset < length; offset += buf.Length)
        {
            RandomNumberGenerator.Fill(buf);
            int size = (int)Math.Min(buf.Length, length - offset);
            hash.AppendData(buf.AsSpan(0, size));
            await input.WriteAsync(buf.AsMemory(0, size));
        }
        byte[] expected = hash.GetHashAndReset();
        input.Position = 0;

        await using FileStream sent = TransferFile.OpenTemporary();
        const string fileName = "секретный файл.bin";
        await RoomMessagePacket.EncryptFileAsync(input, sent, fileName, id, settings, key, limits, CancellationToken.None);
        sent.Position = 0;
        long count = FileTransferLimits.FragmentCount(sent.Length);
        Assert.That(count, Is.GreaterThan(128));

        string path;
        using (IncomingPacket incoming = new(count))
        {
            CiphertextFragment first = await ReadFragmentAsync(sent, id, 0, count);
            CiphertextFragment second = await ReadFragmentAsync(sent, id, 1, count);
            Assert.That(first.Ciphertext.AsSpan().IndexOf(Encoding.UTF8.GetBytes(fileName)), Is.EqualTo(-1));
            await incoming.AddAsync(second, CancellationToken.None);
            await incoming.AddAsync(first, CancellationToken.None);
            await incoming.AddAsync(first, CancellationToken.None);
            for (long i = 2; i < count; i++)
                await incoming.AddAsync(await ReadFragmentAsync(sent, id, i, count), CancellationToken.None);
            Assert.That(incoming.ReceivedCount, Is.EqualTo(count));

            FileStream packet = incoming.OpenRead();
            path = packet.Name;
            using TransferFile output = new(Path.GetTempPath());
            (string text, string? name, long size) = await RoomMessagePacket.DecryptAsync(packet, id, settings, key,
                limits, () => output.Open(FileAccess.Write), CancellationToken.None);
            Assert.That(text, Is.Empty);
            Assert.That(name, Is.EqualTo(fileName));
            Assert.That(size, Is.EqualTo(length));
            await using FileStream received = output.Open(FileAccess.Read);
            Assert.That(await SHA256.HashDataAsync(received), Is.EqualTo(expected));
        }
        Assert.That(File.Exists(path), Is.False);
    }

    [TestCase(0)]
    [TestCase(65529)]
    public async Task DecryptsOldAttachmentFormatWithEmptyFileAndBlockBoundaries(int count)
    {
        Guid id = Guid.NewGuid();
        const string name = "a.bin";
        byte[] plain = new byte[2 + name.Length + count];
        BinaryPrimitives.WriteUInt16LittleEndian(plain, (ushort)name.Length);
        Encoding.UTF8.GetBytes(name, plain.AsSpan(2));
        RandomNumberGenerator.Fill(plain.AsSpan(2 + name.Length));
        byte[] keys = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 64, info: "Cryptography.CourseWork.File.v1"u8.ToArray());
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        Cryptography.Core.SymmetricCipherContext cipher = new(new Cryptography.Core.Rc6(), keys[..32],
            settings.Mode, settings.Padding, iv);
        byte[] ciphertext = await cipher.EncryptAsync(plain);
        byte[] legacy = new byte[20 + iv.Length + ciphertext.Length + 32];
        id.TryWriteBytes(legacy);
        BinaryPrimitives.WriteInt32LittleEndian(legacy.AsSpan(16), -plain.Length);
        iv.CopyTo(legacy, 20);
        ciphertext.CopyTo(legacy, 20 + iv.Length);
        HMACSHA256.HashData(keys.AsSpan(32), legacy.AsSpan(0, legacy.Length - 32), legacy.AsSpan(legacy.Length - 32));

        using MemoryStream input = new(legacy);
        using TransferFile file = new(Path.GetTempPath());
        (string _, string? receivedName, long size) = await RoomMessagePacket.DecryptAsync(input, id, settings, key,
            new FileTransferLimits(), () => file.Open(FileAccess.Write), CancellationToken.None);
        Assert.That(receivedName, Is.EqualTo(name));
        Assert.That(size, Is.EqualTo(count));
        Assert.That(await File.ReadAllBytesAsync(file.Path), Is.EqualTo(plain[(2 + name.Length)..]));
    }

    [Test]
    public async Task RejectsAlteredCiphertextBeforeOpeningAttachment()
    {
        Guid id = Guid.NewGuid();
        using MemoryStream source = new([1, 2, 3]);
        using MemoryStream packet = new();
        FileTransferLimits limits = new();
        await RoomMessagePacket.EncryptFileAsync(source, packet, "test.bin", id, settings, key, limits, CancellationToken.None);
        packet.GetBuffer()[36] ^= 1;
        packet.Position = 0;
        Assert.ThrowsAsync<CryptographicException>(() => RoomMessagePacket.DecryptAsync(packet, id, settings, key, limits,
            () => throw new InvalidOperationException("Файл открыт до проверки HMAC"), CancellationToken.None));
    }

    [Test]
    public async Task SmallFileLimitDoesNotChangeTextPackets()
    {
        Guid id = Guid.NewGuid();
        string text = new('x', 80_000);
        FileTransferLimits limits = new(1);
        using MemoryStream packet = new(await RoomMessagePacket.EncryptAsync(text, id, settings, key, CancellationToken.None));
        (string decrypted, string? name, long len) = await RoomMessagePacket.DecryptAsync(packet, id, settings, key, limits,
            () => throw new InvalidOperationException(), CancellationToken.None);
        Assert.That(decrypted, Is.EqualTo(text));
        Assert.That(name, Is.Null);
        Assert.That(len, Is.Zero);
        Assert.That(FileTransferLimits.FragmentCount(packet.Length), Is.LessThanOrEqualTo(limits.MaxFragments));
    }

    [Test]
    public void LimitsAccountForPacketOverheadAndEncodeLengthsAboveTwoGiB()
    {
        FileTransferLimits limits = new();
        Assert.That(limits.MaxFileBytes, Is.EqualTo(1L << 30));
        Assert.That(limits.MaxFragments, Is.EqualTo(16385));
        long len = 3L << 30;
        FileTransferLimits larger = new(len);
        CiphertextFragment tail = new()
        {
            MessageId = Guid.NewGuid(), Index = larger.MaxFragments - 1, FragmentCount = larger.MaxFragments, Ciphertext = [1]
        };
        Assert.That(limits.Allows(tail), Is.False);
        Assert.That(larger.Allows(tail), Is.True);
        FileTransferLimits biggest = new(FileTransferLimits.MaxSupportedFileBytes);
        Assert.That(biggest.MaxPacketBytes, Is.EqualTo(long.MaxValue));
        CiphertextFragment oversizedTail = new()
        {
            MessageId = Guid.NewGuid(), Index = biggest.MaxFragments - 1, FragmentCount = biggest.MaxFragments,
            Ciphertext = new byte[CiphertextFragment.MaxBytes]
        };
        Assert.That(biggest.Allows(oversizedTail), Is.False);
        byte[] header = RoomMessagePacket.CreateFileHeader(tail.MessageId, len);
        Assert.That(BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(16)), Is.Zero);
        Assert.That(BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(20)), Is.EqualTo(len));
    }

    private static async Task<CiphertextFragment> ReadFragmentAsync(Stream stream, Guid id, long index, long count)
    {
        byte[] buf = new byte[(int)Math.Min(CiphertextFragment.MaxBytes, stream.Length - stream.Position)];
        await stream.ReadExactlyAsync(buf);
        return new CiphertextFragment { MessageId = id, Index = index, FragmentCount = count, Ciphertext = buf };
    }
}
