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
    public const int MaxTextBytes = 256 * 1024;

    public const int MaxFileBytes = 7 * 1024 * 1024;

    private const int MaxFileNameBytes = 1024;

    private const int BlockSize = 16;

    private const int MessageIdSize = 16;

    private const int HeaderSize = MessageIdSize + sizeof(int);

    private const int TagSize = 32;

    private const int MaxFilePayloadBytes = sizeof(ushort) + MaxFileNameBytes + MaxFileBytes;

    public const int MaxPacketBytes = HeaderSize + 3 * BlockSize + MaxFilePayloadBytes + TagSize;

    private static readonly Encoding utf8 = new UTF8Encoding(false, true);
    private static readonly char[] invalidFileNameChars = Path.GetInvalidFileNameChars();

    public static Task<byte[]> EncryptAsync(string text, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        if (utf8.GetByteCount(text) is < 1 or > MaxTextBytes)
            throw new ArgumentException("Недопустимый размер текста", nameof(text));

        return EncryptAsync(utf8.GetBytes(text), isFile: false, messageId, settings, sessionKey, token);
    }

    public static async Task<byte[]> EncryptAsync(ChatAttachment file, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        byte[] data = await file.LoadDataAsync(token);
        if (data.Length > MaxFileBytes || !IsFileNameValid(file.Name))
            throw new ArgumentException("Недопустимое имя или размер файла", nameof(file));

        int nameLen = utf8.GetByteCount(file.Name);
        byte[] plain = new byte[sizeof(ushort) + nameLen + data.Length];
        BinaryPrimitives.WriteUInt16LittleEndian(plain, (ushort)nameLen);
        utf8.GetBytes(file.Name, plain.AsSpan(sizeof(ushort), nameLen));
        data.CopyTo(plain, sizeof(ushort) + nameLen);
        return await EncryptAsync(plain, isFile: true, messageId, settings, sessionKey, token);
    }

    private static async Task<byte[]> EncryptAsync(byte[] plain, bool isFile, Guid messageId,
        RoomCipherSettings settings, byte[] sessionKey, CancellationToken token)
    {
        byte[] keys = DeriveKeys(sessionKey, isFile);
        try
        {
            byte[] parameters = settings.Mode == CipherMode.ECB ? [] : SymmetricCipherContext.GenerateIV(BlockSize);
            if (settings.Mode == CipherMode.RandomDelta)
            {
                byte[] delta = RandomNumberGenerator.GetBytes(BlockSize);
                delta[^1] |= 1;
                parameters = [.. parameters, .. delta];
            }

            SymmetricCipherContext cipher = CreateCipher(settings, parameters, keys);
            byte[] ciphertext = await cipher.EncryptAsync(plain, token);
            int tagOffset = HeaderSize + parameters.Length + ciphertext.Length;
            byte[] packet = new byte[tagOffset + TagSize];

            messageId.TryWriteBytes(packet);
            BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(MessageIdSize), isFile ? -plain.Length : plain.Length);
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

    public static async Task<ChatMessage> DecryptAsync(byte[] packet, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        int parametersSize = settings.Mode == CipherMode.RandomDelta ? 2 * BlockSize
            : settings.Mode == CipherMode.ECB ? 0 : BlockSize;
        int ciphertextOffset = HeaderSize + parametersSize;

        if (packet.Length < ciphertextOffset + BlockSize + TagSize || packet.Length > MaxPacketBytes ||
            new Guid(packet.AsSpan(0, MessageIdSize)) != messageId)
            throw new CryptographicException("Неверный формат сообщения");

        int payloadLength = BinaryPrimitives.ReadInt32LittleEndian(packet.AsSpan(MessageIdSize));
        if (payloadLength is < -MaxFilePayloadBytes or 0 or > MaxTextBytes)
            throw new CryptographicException("Недопустимый размер сообщения");

        bool isFile = payloadLength < 0;
        int len = Math.Abs(payloadLength);
        byte[] keys = DeriveKeys(sessionKey, isFile);
        try
        {
            int tagOffset = packet.Length - TagSize;
            Span<byte> tag = stackalloc byte[TagSize];
            HMACSHA256.HashData(keys.AsSpan(32), packet.AsSpan(0, tagOffset), tag);

            if (!CryptographicOperations.FixedTimeEquals(tag, packet.AsSpan(tagOffset)))
                throw new CryptographicException("Неверный код аутентификации сообщения");

            SymmetricCipherContext cipher = CreateCipher(settings, packet.AsSpan(HeaderSize, parametersSize), keys);
            byte[] plain = await cipher.DecryptAsync(packet[ciphertextOffset..tagOffset], len, token);
            try
            {
                return isFile
                    ? new ChatMessage(string.Empty, Outgoing: false, ReadAttachment(plain))
                    : new ChatMessage(utf8.GetString(plain), Outgoing: false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keys);
        }
    }

    private static ChatAttachment ReadAttachment(byte[] plain)
    {
        if (plain.Length <= sizeof(ushort))
            throw new CryptographicException("Некорректный заголовок файла");

        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(plain);
        int offset = sizeof(ushort) + nameLen;
        if (nameLen is < 1 or > MaxFileNameBytes || offset > plain.Length || plain.Length - offset > MaxFileBytes)
            throw new CryptographicException("Недопустимое имя или размер файла");

        string name = utf8.GetString(plain.AsSpan(sizeof(ushort), nameLen));
        if (!IsFileNameValid(name))
            throw new CryptographicException("Недопустимое имя файла");

        return new ChatAttachment(name, plain[offset..]);
    }

    private static bool IsFileNameValid(string name) =>
        name is not ("." or "..") && !string.IsNullOrWhiteSpace(name) &&
        name.IndexOfAny(invalidFileNameChars) < 0 && utf8.GetByteCount(name) <= MaxFileNameBytes;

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
