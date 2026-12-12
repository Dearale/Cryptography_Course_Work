using System.ComponentModel.DataAnnotations;

namespace Cryptography.Contracts;

public class CiphertextFragment
{
    public const int MaxBytes = 64 * 1024;

    public required Guid MessageId { get; init; }

    public required long Index { get; init; }

    public required long FragmentCount { get; init; }

    [Required]
    [Length(1, MaxBytes)]
    public required byte[] Ciphertext { get; init; }
}
