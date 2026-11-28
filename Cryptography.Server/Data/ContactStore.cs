using Cryptography.Contracts;
using Microsoft.Data.Sqlite;

namespace Cryptography.Server.Data;

public class ContactStore(UserStore users)
{
    public async Task<UserResponse?> FindUserAsync(string login, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Login FROM Users WHERE NormalizedLogin = $login;";
        command.Parameters.AddWithValue("$login", login.ToUpperInvariant());

        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken)
            ? new UserResponse(Guid.Parse(reader.GetString(0)), reader.GetString(1)) : null;
    }

    public async Task<ContactsResponse> ListAsync(Guid userId, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Users.Id, Users.Login, Contacts.Id, Contacts.Accepted, Contacts.SenderId = $userId
            FROM Contacts
            JOIN Users ON Users.Id = CASE WHEN Contacts.SenderId = $userId THEN Contacts.RecipientId ELSE Contacts.SenderId END
            WHERE Contacts.SenderId = $userId OR Contacts.RecipientId = $userId
            ORDER BY Users.NormalizedLogin;
            """;
        command.Parameters.AddWithValue("$userId", userId.ToString());

        ContactsResponse res = new([], [], []);
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            UserResponse user = new(Guid.Parse(reader.GetString(0)), reader.GetString(1));
            if (reader.GetBoolean(3))
            {
                res.Contacts.Add(user);
                continue;
            }

            List<ContactRequestResponse> requests = reader.GetBoolean(4) ? res.OutgoingRequests : res.IncomingRequests;
            requests.Add(new ContactRequestResponse(Guid.Parse(reader.GetString(2)), user));
        }

        return res;
    }

    public Task<bool> CreateRequestAsync(Guid requestId, Guid senderId, Guid recipientId, CancellationToken cancellationToken) =>
        ChangeContactAsync("""
            INSERT INTO Contacts (Id, SenderId, RecipientId) VALUES ($id, $senderId, $recipientId)
            ON CONFLICT DO NOTHING;
            """, cancellationToken, ("$id", requestId), ("$senderId", senderId), ("$recipientId", recipientId));

    public Task<bool> AcceptRequestAsync(Guid requestId, Guid recipientId, CancellationToken cancellationToken) =>
        ChangeContactAsync("UPDATE Contacts SET Accepted = 1 WHERE Id = $id AND RecipientId = $recipientId AND Accepted = 0;",
            cancellationToken, ("$id", requestId), ("$recipientId", recipientId));

    public Task<bool> RejectRequestAsync(Guid requestId, Guid recipientId, CancellationToken cancellationToken) =>
        ChangeContactAsync("DELETE FROM Contacts WHERE Id = $id AND RecipientId = $recipientId AND Accepted = 0;",
            cancellationToken, ("$id", requestId), ("$recipientId", recipientId));

    public Task<bool> RemoveContactAsync(Guid userId, Guid contactId, CancellationToken cancellationToken) =>
        ChangeContactAsync("""
            DELETE FROM Contacts WHERE Accepted = 1 AND (
                (SenderId = $userId AND RecipientId = $contactId) OR
                (SenderId = $contactId AND RecipientId = $userId)
            );
            """, cancellationToken, ("$userId", userId), ("$contactId", contactId));

    private async Task<bool> ChangeContactAsync(string sql, CancellationToken cancellationToken, params (string Name, Guid Value)[] parameters)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        foreach ((string name, Guid value) in parameters)
            command.Parameters.AddWithValue(name, value.ToString());

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }
}
