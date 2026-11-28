using System.ComponentModel.DataAnnotations;

namespace Cryptography.Contracts;

public class ContactTarget
{
    [Required]
    [StringLength(32, MinimumLength = 3)]
    public string Login { get; set; } = string.Empty;
}

public record ContactRequestResponse(Guid Id, UserResponse User);

public record ContactsResponse(
    List<UserResponse> Contacts,
    List<ContactRequestResponse> IncomingRequests,
    List<ContactRequestResponse> OutgoingRequests);
