using System.Buffers.Binary;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Cryptography.Contracts;
using Cryptography.Core;
using CipherMode = Cryptography.Core.CipherMode;

namespace Cryptography.Client;

public static class RoomMessagePacket
{
    public const int MaxTextBytes = FileTransferLimits.MaxTextBytes;

    private const int BlockSize = 16;
    private const int MessageIdSize = 16;
    private const int HeaderSize = MessageIdSize + sizeof(int);
    private const int TagSize = 32;

    private static readonly Encoding utf8 = new UTF8Encoding(false, true);
    private static readonly char[] invalidFileNameChars = Path.GetInvalidFileNameChars();

    public static async Task<byte[]> EncryptAsync(string text, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        if (utf8.GetByteCount(text) is < 1 or > MaxTextBytes)
            throw new ArgumentException("Недопустимый размер текста", nameof(text));

        byte[] plain = utf8.GetBytes(text);
        byte[] keys = DeriveKeys(sessionKey, false);
        try
        {
            byte[] parameters = CreateParameters(settings.Mode);
            SymmetricCipherContext cipher = CreateCipher(settings, parameters, keys);
            byte[] ciphertext = await cipher.EncryptAsync(plain, token);
            int tagOffset = HeaderSize + parameters.Length + ciphertext.Length;
            byte[] packet = new byte[tagOffset + TagSize];

            messageId.TryWriteBytes(packet);
            BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(MessageIdSize), plain.Length);
            parameters.CopyTo(packet, HeaderSize);
            ciphertext.CopyTo(packet, HeaderSize + parameters.Length);
            HMACSHA256.HashData(keys.AsSpan(32), packet.AsSpan(0, tagOffset), packet.AsSpan(tagOffset));
            return packet;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    public static async Task EncryptFileAsync(Stream input, Stream packet, string name, Guid messageId,
        RoomCipherSettings settings, byte[] sessionKey, FileTransferLimits limits, CancellationToken token,
        IProgress<double>? progress = null)
    {
        long len = input.Length - input.Position;
        if (len < 0 || len > limits.MaxFileBytes || !IsFileNameValid(name))
            throw new ArgumentException("Недопустимое имя или размер файла", nameof(name));

        int nameLen = utf8.GetByteCount(name);
        byte[] prefix = new byte[sizeof(ushort) + nameLen];
        BinaryPrimitives.WriteUInt16LittleEndian(prefix, (ushort)nameLen);
        utf8.GetBytes(name, prefix.AsSpan(sizeof(ushort)));

        long plainLength = len + prefix.Length;
        byte[] header = CreateFileHeader(messageId, plainLength);
        byte[] keys = DeriveKeys(sessionKey, true);
        try
        {
            byte[] parameters = CreateParameters(settings.Mode);
            await packet.WriteAsync(header, token);
            await packet.WriteAsync(parameters, token);
            SymmetricCipherContext cipher = CreateCipher(settings, parameters, keys);
            await cipher.EncryptAsync(input, packet, prefix, token, progress);
            byte[] tag = await HashPacketAsync(packet, packet.Position, keys, token);
            await packet.WriteAsync(tag, token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    public static byte[] CreateFileHeader(Guid messageId, long plainLength)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(plainLength, 3L);
        bool extended = plainLength > int.MaxValue;
        byte[] header = new byte[extended ? HeaderSize + sizeof(long) : HeaderSize];
        messageId.TryWriteBytes(header);
        if (extended)
            BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(HeaderSize), plainLength);
        else
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(MessageIdSize), -(int)plainLength);
        return header;
    }

    public static async Task<(string Text, string? FileName, long FileLength)> DecryptAsync(Stream packet, Guid messageId,
        RoomCipherSettings settings, byte[] sessionKey, FileTransferLimits limits, Func<Stream> openAttachment,
        CancellationToken token, IProgress<double>? progress = null)
    {
        int parametersSize = settings.Mode == CipherMode.RandomDelta ? 2 * BlockSize
            : settings.Mode == CipherMode.ECB ? 0 : BlockSize;
        long packetLength = packet.Length;
        if (packetLength < HeaderSize + parametersSize + BlockSize + TagSize || packetLength > limits.MaxPacketBytes)
            throw new CryptographicException("Неверный формат сообщения");

        byte[] header = new byte[HeaderSize];
        await packet.ReadExactlyAsync(header, token);
        if (new Guid(header.AsSpan(0, MessageIdSize)) != messageId)
            throw new CryptographicException("Неверный идентификатор сообщения");

        int lengthField = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(MessageIdSize));
        bool isFile = lengthField <= 0;
        long len = Math.Abs((long)lengthField);
        if (lengthField == 0)
        {
            byte[] extendedLength = new byte[sizeof(long)];
            await packet.ReadExactlyAsync(extendedLength, token);
            len = BinaryPrimitives.ReadInt64LittleEndian(extendedLength);
            if (len <= int.MaxValue)
                throw new CryptographicException("Недопустимая длина файла");
        }

        long maxPlainLength = isFile ? limits.MaxFileBytes + sizeof(ushort) + FileTransferLimits.MaxFileNameBytes : MaxTextBytes;
        if (len < (isFile ? 3 : 1) || len > maxPlainLength)
            throw new CryptographicException("Недопустимый размер сообщения");

        byte[] parameters = new byte[parametersSize];
        await packet.ReadExactlyAsync(parameters, token);
        long ciphertextOffset = packet.Position;
        long tagOffset = packetLength - TagSize;
        long ciphertextLength = tagOffset - ciphertextOffset;
        if (ciphertextLength < BlockSize)
            throw new CryptographicException("Неверный размер шифротекста");

        byte[] keys = DeriveKeys(sessionKey, isFile);
        try
        {
            byte[] actualTag = await HashPacketAsync(packet, tagOffset, keys, token);
            byte[] expectedTag = new byte[TagSize];
            await packet.ReadExactlyAsync(expectedTag, token);
            if (!CryptographicOperations.FixedTimeEquals(actualTag, expectedTag))
                throw new CryptographicException("Неверный код аутентификации сообщения");

            SymmetricCipherContext cipher = CreateCipher(settings, parameters, keys);
            packet.Position = ciphertextOffset;
            if (isFile)
                return await DecryptFileAsync(cipher, packet, ciphertextLength, len, limits, openAttachment, token, progress);

            using MemoryStream plain = new((int)len);
            try
            {
                await cipher.DecryptAsync(packet, plain, ciphertextLength, len, token, progress);
                return (utf8.GetString(plain.GetBuffer(), 0, (int)len), null, 0);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain.GetBuffer());
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    private static async Task<(string Text, string? FileName, long FileLength)> DecryptFileAsync(SymmetricCipherContext cipher,
        Stream packet, long ciphertextLength, long len, FileTransferLimits limits, Func<Stream> openAttachment,
        CancellationToken token, IProgress<double>? progress)
    {
        await using AttachmentOutput output = new(len, limits.MaxFileBytes, openAttachment);
        await cipher.DecryptAsync(packet, output, ciphertextLength, len, token, progress);
        return (string.Empty, output.Name ?? throw new CryptographicException("Отсутствует имя файла"), output.FileLength);
    }

    private class AttachmentOutput(long plainLength, long maxFileBytes, Func<Stream> open) : Stream
    {
        private readonly byte[] prefix = new byte[sizeof(ushort) + FileTransferLimits.MaxFileNameBytes];
        private int prefixLength;
        private Stream? output;

        public string? Name { get; private set; }
        public long FileLength { get; private set; }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() => output?.Flush();

        private int ConsumePrefix(ReadOnlySpan<byte> data)
        {
            if (output != null)
                return 0;

            int copied = Math.Min(data.Length, prefix.Length - prefixLength);
            data[..copied].CopyTo(prefix.AsSpan(prefixLength));
            int previousLength = prefixLength;
            prefixLength += copied;
            if (prefixLength < sizeof(ushort))
                return copied;

            int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(prefix);
            int total = sizeof(ushort) + nameLen;
            FileLength = plainLength - total;
            if (nameLen is < 1 or > FileTransferLimits.MaxFileNameBytes || FileLength < 0 || FileLength > maxFileBytes)
                throw new CryptographicException("Недопустимое имя или размер файла");
            if (prefixLength < total)
                return copied;

            Name = utf8.GetString(prefix.AsSpan(sizeof(ushort), nameLen));
            if (!IsFileNameValid(Name))
                throw new CryptographicException("Недопустимое имя файла");

            output = open();
            return total - previousLength;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int offset = ConsumePrefix(buffer.Span);
            return output?.WriteAsync(buffer[offset..], cancellationToken) ?? ValueTask.CompletedTask;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            ReadOnlySpan<byte> data = buffer.AsSpan(offset, count);
            int skip = ConsumePrefix(data);
            output?.Write(data[skip..]);
        }

        public override ValueTask DisposeAsync() => output?.DisposeAsync() ?? ValueTask.CompletedTask;

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                output?.Dispose();
            base.Dispose(disposing);
        }
    }

    private static async Task<byte[]> HashPacketAsync(Stream packet, long length, byte[] keys, CancellationToken token)
    {
        packet.Position = 0;
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, keys.AsSpan(32));
        byte[] buf = new byte[64 * 1024];
        while (length > 0)
        {
            int size = (int)Math.Min(length, buf.Length);
            await packet.ReadExactlyAsync(buf.AsMemory(0, size), token);
            hmac.AppendData(buf, 0, size);
            length -= size;
        }
        return hmac.GetHashAndReset();
    }

    private static bool IsFileNameValid(string name) =>
        name is not ("." or "..") && !string.IsNullOrWhiteSpace(name) &&
        name.IndexOfAny(invalidFileNameChars) < 0 && utf8.GetByteCount(name) <= FileTransferLimits.MaxFileNameBytes;

    private static byte[] CreateParameters(CipherMode mode)
    {
        if (mode == CipherMode.ECB)
            return [];

        byte[] parameters = SymmetricCipherContext.GenerateIV(mode == CipherMode.RandomDelta ? 2 * BlockSize : BlockSize);
        if (mode == CipherMode.RandomDelta)
            parameters[^1] |= 1;
        return parameters;
    }

    private static byte[] DeriveKeys(byte[] sessionKey, bool isFile)
    {
        byte[] keys = new byte[64];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, sessionKey, keys, salt: default,
            info: isFile ? "Cryptography.CourseWork.File.v1"u8 : "Cryptography.CourseWork.Text.v1"u8);
        return keys;
    }

    private static SymmetricCipherContext CreateCipher(RoomCipherSettings settings, ReadOnlySpan<byte> parameters, byte[] keys)
    {
        ISymmetricCipher cipher = settings.Algorithm == CipherAlgorithm.Magenta ? new Magenta() : new Rc6();
        byte[]? iv = parameters.IsEmpty ? null : parameters[..BlockSize].ToArray();
        object[] modeArgs = settings.Mode == CipherMode.RandomDelta
            ? [new BigInteger(parameters[BlockSize..], isUnsigned: true, isBigEndian: true)] : [];
        byte[] key = keys[..32];

        try
        {
            return new SymmetricCipherContext(cipher, key, settings.Mode, settings.Padding, iv, modeArgs);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
