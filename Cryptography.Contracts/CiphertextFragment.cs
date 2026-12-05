using System.ComponentModel.DataAnnotations;

namespace Cryptography.Contracts;

public class CiphertextFragment
{
    public const int MaxBytes = 64 * 1024;
    public const int MaxFragments = 16384;

    public required Guid MessageId { get; init; }

    [Range(0, MaxFragments - 1)]
    public required int Index { get; init; }

    [Range(1, MaxFragments)]
    public required int FragmentCount { get; init; }

    [Required]
    [Length(1, MaxBytes)]
    public required byte[] Ciphertext { get; init; }
}
