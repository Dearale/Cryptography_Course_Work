using Cryptography.Contracts;
using Cryptography.Core;
using Microsoft.Data.Sqlite;

namespace Cryptography.Server.Data;

public class RoomStore(UserStore users)
{
    private const string MemberRoom = """
        SELECT Rooms.Id FROM Rooms JOIN Contacts ON Contacts.Id = Rooms.ContactLinkId
        WHERE Rooms.Id = $roomId AND $userId IN (Contacts.SenderId, Contacts.RecipientId)
        """;

    public async Task<RoomResponse?> CreateAsync(Guid userId, CreateRoomRequest request, CancellationToken cancellationToken)
    {
        Guid roomId = Guid.NewGuid();
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO Rooms (Id, ContactLinkId, Algorithm, Mode, Padding)
            SELECT $roomId, Id, $algorithm, $mode, $padding FROM Contacts
            WHERE Accepted = 1 AND min(SenderId, RecipientId) = min($userId, $contactId)
                AND max(SenderId, RecipientId) = max($userId, $contactId);
            """;
        command.Parameters.AddWithValue("$roomId", roomId.ToString());
        command.Parameters.AddWithValue("$userId", userId.ToString());
        command.Parameters.AddWithValue("$contactId", request.ContactId.ToString());
        command.Parameters.AddWithValue("$algorithm", request.Settings.Algorithm.ToString());
        command.Parameters.AddWithValue("$mode", request.Settings.Mode.ToString());
        command.Parameters.AddWithValue("$padding", request.Settings.Padding.ToString());

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1
            ? new RoomResponse(roomId, request.ContactId, request.Settings, false, false) : null;
    }

    public async Task<List<RoomResponse>> ListAsync(Guid userId, string tokenHash, long now, CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT Rooms.Id,
                CASE WHEN Contacts.SenderId = $userId THEN Contacts.RecipientId ELSE Contacts.SenderId END AS ContactId,
                Rooms.Algorithm, Rooms.Mode, Rooms.Padding,
                EXISTS (SELECT 1 FROM RoomConnections WHERE RoomId = Rooms.Id AND TokenHash = $tokenHash),
                EXISTS (
                    SELECT 1 FROM RoomConnections JOIN Sessions ON Sessions.TokenHash = RoomConnections.TokenHash
                    WHERE RoomId = Rooms.Id AND Sessions.UserId <> $userId AND Sessions.ExpiresAt > $now
                )
            FROM Rooms JOIN Contacts ON Contacts.Id = Rooms.ContactLinkId
            WHERE $userId IN (Contacts.SenderId, Contacts.RecipientId)
            ORDER BY ContactId, Rooms.Id;
            """;
        command.Parameters.AddWithValue("$userId", userId.ToString());
        command.Parameters.AddWithValue("$tokenHash", tokenHash);
        command.Parameters.AddWithValue("$now", now);

        List<RoomResponse> rooms = [];
        await using SqliteDataReader reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            RoomCipherSettings settings = new()
            {
                Algorithm = Enum.Parse<CipherAlgorithm>(reader.GetString(2)),
                Mode = Enum.Parse<CipherMode>(reader.GetString(3)),
                Padding = Enum.Parse<PaddingMode>(reader.GetString(4))
            };
            rooms.Add(new RoomResponse(Guid.Parse(reader.GetString(0)), Guid.Parse(reader.GetString(1)),
                settings, reader.GetBoolean(5), reader.GetBoolean(6)));
        }

        return rooms;
    }

    public Task<bool> JoinAsync(Guid roomId, Guid userId, string tokenHash, long now, CancellationToken cancellationToken) =>
        ChangeRoomAsync($"""
            INSERT INTO RoomConnections (RoomId, TokenHash)
            SELECT Id, $tokenHash FROM ({MemberRoom})
            WHERE EXISTS (SELECT 1 FROM Sessions WHERE TokenHash = $tokenHash AND UserId = $userId AND ExpiresAt > $now)
            ON CONFLICT (RoomId, TokenHash) DO UPDATE SET TokenHash = excluded.TokenHash;
            """, roomId, userId, cancellationToken, ("$tokenHash", tokenHash), ("$now", now));

    public Task<bool> LeaveAsync(Guid roomId, Guid userId, string tokenHash, CancellationToken cancellationToken) =>
        ChangeRoomAsync($"DELETE FROM RoomConnections WHERE RoomId IN ({MemberRoom}) AND TokenHash = $tokenHash;",
            roomId, userId, cancellationToken, ("$tokenHash", tokenHash));

    public Task<bool> CloseAsync(Guid roomId, Guid userId, CancellationToken cancellationToken) =>
        ChangeRoomAsync($"DELETE FROM Rooms WHERE Id IN ({MemberRoom});", roomId, userId, cancellationToken);

    private async Task<bool> ChangeRoomAsync(string sql, Guid roomId, Guid userId, CancellationToken cancellationToken,
        params (string Name, object Value)[] parameters)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.Parameters.AddWithValue("$roomId", roomId.ToString());
        command.Parameters.AddWithValue("$userId", userId.ToString());
        foreach ((string name, object value) in parameters)
            command.Parameters.AddWithValue(name, value);

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }
}
