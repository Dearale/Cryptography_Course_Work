using System.IO;
using System.Windows.Media.Imaging;
using Microsoft.Data.Sqlite;

namespace Cryptography.Client;

public class ChatHistory(string path)
{
    public const int PageSize = 30;

    private readonly string databasePath = Path.GetFullPath(path);
    private readonly object schemaLock = new();
    private readonly object writeLock = new();
    private bool initialized;
    private Task writes = Task.CompletedTask;

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Cryptography.CourseWork", "history.db");

    public Task<List<(long Id, ChatMessage Message)>> ReadPageAsync(Guid userId, Guid roomId, long beforeId) =>
        Task.Run(() => WithDatabase(database =>
        {
            using SqliteCommand command = RoomCommand(database, userId, roomId, """
                SELECT Id, Text, Outgoing, FileName, length(FileData), Preview
                FROM ChatMessages WHERE UserId = $user AND RoomId = $room AND Id < $before
                ORDER BY Id DESC LIMIT $limit;
                """);
            command.Parameters.AddWithValue("$before", beforeId);
            command.Parameters.AddWithValue("$limit", PageSize + 1);
            using SqliteDataReader reader = command.ExecuteReader();
            List<(long Id, ChatMessage Message)> page = [];
            while (reader.Read())
            {
                long id = reader.GetInt64(0);
                ChatAttachment? attachment = null;
                if (!reader.IsDBNull(3))
                {
                    byte[]? preview = reader.IsDBNull(5) ? null : reader.GetFieldValue<byte[]>(5);
                    attachment = ChatAttachment.FromHistory(reader.GetString(3), reader.GetInt32(4),
                        ChatAttachment.ReadPreview(preview), token => ReadFileAsync(userId, roomId, id, token));
                }
                page.Add((id, new ChatMessage(reader.GetString(1), reader.GetBoolean(2), attachment)));
            }
            return page;
        }));

    public Task<long?> AppendAsync(Guid userId, Guid roomId, Guid messageId, ChatMessage message)
    {
        lock (writeLock)
        {
            Task previous = writes;
            Task<long?> operation = Task.Run(async () =>
            {
                await previous;
                byte[]? data = message.Attachment == null ? null : await message.Attachment.LoadDataAsync(CancellationToken.None);
                byte[]? preview = EncodePreview(message.Attachment?.Preview);
                return WithDatabase<long?>(database =>
                {
                    using SqliteCommand command = RoomCommand(database, userId, roomId, """
                        INSERT INTO ChatMessages (UserId, RoomId, MessageId, Outgoing, Text, FileName, FileData, Preview)
                        VALUES ($user, $room, $message, $outgoing, $text, $name, $data, $preview)
                        ON CONFLICT (UserId, RoomId, MessageId, Outgoing) DO NOTHING RETURNING Id;
                        """);
                    command.Parameters.AddWithValue("$message", messageId.ToString("N"));
                    command.Parameters.AddWithValue("$outgoing", message.Outgoing);
                    command.Parameters.AddWithValue("$text", message.Text);
                    command.Parameters.AddWithValue("$name", (object?)message.Attachment?.Name ?? DBNull.Value);
                    command.Parameters.Add("$data", SqliteType.Blob).Value = (object?)data ?? DBNull.Value;
                    command.Parameters.Add("$preview", SqliteType.Blob).Value = (object?)preview ?? DBNull.Value;
                    return command.ExecuteScalar() is long id ? id : null;
                });
            });
            writes = ObserveWriteAsync(operation);
            return operation;
        }
    }

    public Task<byte[]> ReadFileAsync(Guid userId, Guid roomId, long id, CancellationToken token) =>
        Task.Run(() => WithDatabase(database =>
        {
            using SqliteCommand command = RoomCommand(database, userId, roomId, """
                SELECT FileData FROM ChatMessages WHERE UserId = $user AND RoomId = $room AND Id = $id;
                """);
            command.Parameters.AddWithValue("$id", id);
            token.ThrowIfCancellationRequested();
            return command.ExecuteScalar() as byte[] ?? throw new IOException("Файл отсутствует в истории");
        }), token);

    public Task FlushAsync()
    {
        lock (writeLock)
            return writes;
    }

    public static bool IsStorageError(Exception exception) =>
        exception is SqliteException or IOException or UnauthorizedAccessException;

    private static async Task ObserveWriteAsync(Task write)
    {
        try
        {
            await write.ConfigureAwait(false);
        }
        catch (Exception exception) when (IsStorageError(exception))
        {
        }
    }

    private T WithDatabase<T>(Func<SqliteConnection, T> action)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
        using SqliteConnection database = new(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            DefaultTimeout = 5
        }.ToString());
        database.Open();

        lock (schemaLock)
        {
            if (!initialized)
            {
                using SqliteCommand command = database.CreateCommand();
                command.CommandText = """
                    PRAGMA journal_mode = WAL;
                    CREATE TABLE IF NOT EXISTS ChatMessages (
                        Id INTEGER PRIMARY KEY,
                        UserId TEXT NOT NULL,
                        RoomId TEXT NOT NULL,
                        MessageId TEXT NOT NULL,
                        Outgoing INTEGER NOT NULL,
                        Text TEXT NOT NULL,
                        FileName TEXT,
                        FileData BLOB,
                        Preview BLOB,
                        UNIQUE (UserId, RoomId, MessageId, Outgoing)
                    );
                    CREATE INDEX IF NOT EXISTS IX_ChatMessages_Room ON ChatMessages (UserId, RoomId, Id);
                    """;
                command.ExecuteNonQuery();
                initialized = true;
            }
        }

        return action(database);
    }

    private static SqliteCommand RoomCommand(SqliteConnection database, Guid userId, Guid roomId, string sql)
    {
        SqliteCommand command = database.CreateCommand();
        command.CommandText = sql;
        command.Parameters.AddWithValue("$user", userId.ToString("N"));
        command.Parameters.AddWithValue("$room", roomId.ToString("N"));
        return command;
    }

    private static byte[]? EncodePreview(BitmapSource? preview)
    {
        if (preview == null)
            return null;

        using MemoryStream stream = new();
        PngBitmapEncoder encoder = new();
        encoder.Frames.Add(BitmapFrame.Create(preview));
        encoder.Save(stream);
        return stream.ToArray();
    }
}
