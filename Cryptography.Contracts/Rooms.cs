using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;
using Cryptography.Core;

namespace Cryptography.Contracts;

public enum CipherAlgorithm
{
    Magenta, Rc6
}

public record RoomCipherSettings
{
    [EnumDataType(typeof(CipherAlgorithm))]
    [JsonConverter(typeof(JsonStringEnumConverter<CipherAlgorithm>))]
    public required CipherAlgorithm Algorithm { get; init; }

    [EnumDataType(typeof(CipherMode))]
    [JsonConverter(typeof(JsonStringEnumConverter<CipherMode>))]
    public required CipherMode Mode { get; init; }

    [EnumDataType(typeof(PaddingMode))]
    [JsonConverter(typeof(JsonStringEnumConverter<PaddingMode>))]
    public required PaddingMode Padding { get; init; }
}

public class CreateRoomRequest
{
    public required Guid ContactId { get; init; }

    [Required]
    public required RoomCipherSettings Settings { get; init; }
}

public record RoomResponse(Guid Id, Guid ContactId, RoomCipherSettings Settings, bool IsJoined, bool IsContactJoined);

public class PublishRoomKeyRequest
{
    [Required]
    [Length(DiffieHellman.PublicKeySize, DiffieHellman.PublicKeySize)]
    public required byte[] PublicKey { get; init; }
}

public record RoomKeyExchangeResponse(Guid Id, byte[]? PeerPublicKey);
