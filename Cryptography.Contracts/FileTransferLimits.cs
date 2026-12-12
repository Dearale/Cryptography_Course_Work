using System.Globalization;

namespace Cryptography.Contracts;

public class FileTransferLimits
{
    public const string EnvironmentVariable = "CRYPTOGRAPHY_MAX_FILE_BYTES";
    public const long DefaultMaxFileBytes = 1024L * 1024 * 1024;
    public const int MaxFileNameBytes = 1024;
    public const int MaxTextBytes = 256 * 1024;
    private const int PacketOverhead = 16 + sizeof(int) + sizeof(long) + 5 * 16 + sizeof(ushort) + MaxFileNameBytes;
    public const long MaxSupportedFileBytes = long.MaxValue - PacketOverhead;

    public long MaxFileBytes { get; }
    public long MaxPacketBytes => Math.Max(MaxFileBytes, MaxTextBytes) + PacketOverhead;
    public long MaxFragments => FragmentCount(MaxPacketBytes);

    public FileTransferLimits(long maxFileBytes = DefaultMaxFileBytes)
    {
        if (maxFileBytes is < 1 or > MaxSupportedFileBytes)
            throw new ArgumentOutOfRangeException(nameof(maxFileBytes));
        MaxFileBytes = maxFileBytes;
    }

    public static FileTransferLimits FromEnvironment()
    {
        string? setting = Environment.GetEnvironmentVariable(EnvironmentVariable);
        if (string.IsNullOrWhiteSpace(setting))
            return new FileTransferLimits();

        if (!long.TryParse(setting, NumberStyles.None, CultureInfo.InvariantCulture, out long bytes) ||
            bytes is < 1 or > MaxSupportedFileBytes)
            throw new InvalidOperationException($"Укажите размер файла в байтах в {EnvironmentVariable} (от 1 до {MaxSupportedFileBytes}).");

        return new FileTransferLimits(bytes);
    }

    public static long FragmentCount(long packetLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(packetLength);
        return (packetLength - 1) / CiphertextFragment.MaxBytes + 1;
    }

    public bool Allows(CiphertextFragment fragment) =>
        fragment.MessageId != Guid.Empty && fragment.FragmentCount >= 1 && fragment.FragmentCount <= MaxFragments &&
        fragment.Index >= 0 && fragment.Index < fragment.FragmentCount &&
        fragment.Ciphertext is { Length: > 0 and <= CiphertextFragment.MaxBytes } &&
        (fragment.Index == fragment.FragmentCount - 1
            ? fragment.Index * CiphertextFragment.MaxBytes <= MaxPacketBytes - fragment.Ciphertext.Length
            : fragment.Ciphertext.Length == CiphertextFragment.MaxBytes);
}
