using Cryptography.Contracts;
using Microsoft.Data.Sqlite;

namespace Cryptography.Server.Data;

public class RoomKeyStore(UserStore users)
{
    private const string Expired = """
        EXISTS (SELECT 1 FROM Sessions WHERE TokenHash IN (FirstTokenHash, SecondTokenHash) AND ExpiresAt <= $now)
        """;

    private const string ActiveExchange = $"""
        RoomId = $roomId AND Id = $exchangeId AND $tokenHash IN (FirstTokenHash, SecondTokenHash) AND NOT {Expired}
        """;

    public async Task<(bool IsConnected, Guid? ExchangeId)> StartAsync(Guid roomId, string tokenHash, long now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        using SqliteTransaction transaction = connection.BeginTransaction(deferred: false);
        await using SqliteCommand command = CreateCommand(connection, roomId, tokenHash, now);
        command.Transaction = transaction;
        command.CommandText = """
            SELECT Sessions.UserId FROM RoomConnections
            JOIN Sessions ON Sessions.TokenHash = RoomConnections.TokenHash
            WHERE RoomId = $roomId AND RoomConnections.TokenHash = $tokenHash AND ExpiresAt > $now;
            """;
        if (await command.ExecuteScalarAsync(cancellationToken) is not string userId)
            return (false, null);

        command.CommandText = $"DELETE FROM RoomKeyExchanges WHERE RoomId = $roomId AND {Expired};";
        await command.ExecuteNonQueryAsync(cancellationToken);

        command.CommandText = """
            INSERT INTO RoomKeyExchanges (Id, RoomId, FirstTokenHash) VALUES ($id, $roomId, $tokenHash)
            ON CONFLICT (RoomId) DO UPDATE SET SecondTokenHash = CASE
                WHEN FirstTokenHash = $tokenHash THEN SecondTokenHash ELSE $tokenHash END
            WHERE $tokenHash IN (FirstTokenHash, SecondTokenHash) OR (
                SecondTokenHash IS NULL AND (SELECT UserId FROM Sessions WHERE TokenHash = FirstTokenHash) <> $userId
            )
            RETURNING Id;
            """;
        command.Parameters.AddWithValue("$id", Guid.NewGuid().ToString());
        command.Parameters.AddWithValue("$userId", userId);
        string? id = (string?)await command.ExecuteScalarAsync(cancellationToken);
        transaction.Commit();

        return (true, id == null ? null : Guid.Parse(id));
    }

    public async Task<RoomKeyExchangeResponse?> FindAsync(Guid roomId, Guid exchangeId, string tokenHash, long now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using SqliteCommand command = CreateCommand(connection, roomId, tokenHash, now);
        command.CommandText = $"""
            SELECT CASE WHEN FirstTokenHash = $tokenHash THEN SecondPublicKey ELSE FirstPublicKey END
            FROM RoomKeyExchanges WHERE {ActiveExchange};
            """;
        command.Parameters.AddWithValue("$exchangeId", exchangeId.ToString());

        object? publicKey = await command.ExecuteScalarAsync(cancellationToken);
        return publicKey == null ? null : new RoomKeyExchangeResponse(exchangeId, publicKey is DBNull ? null : (byte[])publicKey);
    }

    public async Task<bool> PublishAsync(Guid roomId, Guid exchangeId, string tokenHash, byte[] publicKey, long now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);
        await using SqliteCommand command = CreateCommand(connection, roomId, tokenHash, now);
        command.CommandText = $"""
            UPDATE RoomKeyExchanges SET
                FirstPublicKey = CASE WHEN FirstTokenHash = $tokenHash THEN $publicKey ELSE FirstPublicKey END,
                SecondPublicKey = CASE WHEN SecondTokenHash = $tokenHash THEN $publicKey ELSE SecondPublicKey END
            WHERE {ActiveExchange} AND (
                (FirstTokenHash = $tokenHash AND (FirstPublicKey IS NULL OR FirstPublicKey = $publicKey) AND SecondPublicKey IS NOT $publicKey)
                OR (SecondTokenHash = $tokenHash AND (SecondPublicKey IS NULL OR SecondPublicKey = $publicKey) AND FirstPublicKey IS NOT $publicKey)
            );
            """;
        command.Parameters.AddWithValue("$exchangeId", exchangeId.ToString());
        command.Parameters.Add("$publicKey", SqliteType.Blob).Value = publicKey;

        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }

    public async Task<bool?> FindReadySlotAsync(Guid roomId, Guid exchangeId, string tokenHash, long now,
        CancellationToken cancellationToken)
    {
        await using SqliteConnection connection = users.CreateConnection();
        await connection.OpenAsync(cancellationToken);

        await using SqliteCommand command = CreateCommand(connection, roomId, tokenHash, now);
        command.CommandText = $"""
            SELECT FirstTokenHash = $tokenHash FROM RoomKeyExchanges
            WHERE {ActiveExchange} AND FirstPublicKey IS NOT NULL AND SecondPublicKey IS NOT NULL;
            """;
        command.Parameters.AddWithValue("$exchangeId", exchangeId.ToString());

        return await command.ExecuteScalarAsync(cancellationToken) is long isFirst ? isFirst != 0 : null;
    }

    private static SqliteCommand CreateCommand(SqliteConnection connection, Guid roomId, string tokenHash, long now)
    {
        SqliteCommand command = connection.CreateCommand();
        command.Parameters.AddWithValue("$roomId", roomId.ToString());
        command.Parameters.AddWithValue("$tokenHash", tokenHash);
        command.Parameters.AddWithValue("$now", now);
        return command;
    }
}
