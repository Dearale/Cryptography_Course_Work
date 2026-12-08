using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Cryptography.Contracts;
using Cryptography.Core;
using CipherMode = Cryptography.Core.CipherMode;

namespace Cryptography.Client;

public static class RoomTextMessage
{
    public const int MaxTextBytes = 256 * 1024;
    private const int BlockSize = 16;
    private const int HeaderSize = 1 + 16 + sizeof(int);
    private const int TagSize = 32;
    public const int MaxPacketBytes = HeaderSize + 3 * BlockSize + MaxTextBytes + TagSize;
    private static readonly Encoding utf8 = new UTF8Encoding(false, true);

    public static async Task<byte[]> EncryptAsync(string text, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        if (utf8.GetByteCount(text) is < 1 or > MaxTextBytes)
            throw new ArgumentException("Недопустимый размер текста", nameof(text));

        byte[] plain = utf8.GetBytes(text);
        byte[] keys = DeriveKeys(sessionKey);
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
            packet[0] = 1;
            messageId.TryWriteBytes(packet.AsSpan(1, 16));
            BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(17), plain.Length);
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

    public static async Task<string> DecryptAsync(byte[] packet, Guid messageId, RoomCipherSettings settings,
        byte[] sessionKey, CancellationToken token)
    {
        int parametersSize = settings.Mode == CipherMode.RandomDelta ? 2 * BlockSize
            : settings.Mode == CipherMode.ECB ? 0 : BlockSize;
        int ciphertextOffset = HeaderSize + parametersSize;
        if (packet.Length < ciphertextOffset + BlockSize + TagSize || packet.Length > MaxPacketBytes ||
            packet[0] != 1 || new Guid(packet.AsSpan(1, 16)) != messageId)
            throw new CryptographicException("Неверный формат текстового сообщения");

        int len = BinaryPrimitives.ReadInt32LittleEndian(packet.AsSpan(17));
        if (len is < 1 or > MaxTextBytes)
            throw new CryptographicException("Недопустимый размер текста");

        byte[] keys = DeriveKeys(sessionKey);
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
                return utf8.GetString(plain);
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

    private static byte[] DeriveKeys(byte[] sessionKey)
    {
        byte[] keys = new byte[64];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, sessionKey, keys, salt: default, info: "Cryptography.CourseWork.Text.v1"u8);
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
