using System.IO;
using System.Windows.Media.Imaging;
using Microsoft.Data.Sqlite;

namespace Cryptography.Client;

public class ChatHistory(string path)
{
    public const int PageSize = 30;

    private readonly string databasePath = Path.GetFullPath(path);
    private readonly string attachmentsPath = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!,
        Path.GetFileNameWithoutExtension(path) + "-attachments");
    private readonly object schemaLock = new();
    private readonly object writeLock = new();
    private bool initialized;
    private Task writes = Task.CompletedTask;

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Cryptography.CourseWork", "history.db");

    public TransferFile CreateAttachment() => new(attachmentsPath);

    public Task<List<(long Id, ChatMessage Message)>> ReadPageAsync(Guid userId, Guid roomId, long beforeId) =>
        Task.Run(() =>
        {
            using SqliteConnection database = OpenDatabase();
            using SqliteCommand command = RoomCommand(database, userId, roomId, """
                SELECT Id, Text, Outgoing, FileName, COALESCE(FileSize, length(FileData)), Preview, FilePath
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
                if (!reader.IsDBNull(3) && !reader.IsDBNull(4))
                {
                    string name = reader.GetString(3);
                    long length = reader.GetInt64(4);
                    byte[]? previewBytes = reader.IsDBNull(5) ? null : reader.GetFieldValue<byte[]>(5);
                    BitmapSource? preview = ChatAttachment.ReadPreview(previewBytes);
                    attachment = reader.IsDBNull(6)
                        ? ChatAttachment.FromHistory(name, length, preview, (output, token) => CopyLegacyFileAsync(userId, roomId, id, output, token))
                        : ChatAttachment.FromFile(name, length, AttachmentPath(reader.GetString(6)), preview);
                }
                page.Add((id, new ChatMessage(reader.GetString(1), reader.GetBoolean(2), attachment)));
            }
            return page;
        });

    public Task<long?> AppendAsync(Guid userId, Guid roomId, Guid messageId, ChatMessage message, TransferFile? file = null)
    {
        if ((message.Attachment == null) != (file == null))
            throw new ArgumentException("Для вложения нужен файл", nameof(file));

        lock (writeLock)
        {
            Task previous = writes;
            Task<long?> operation = Task.Run(async () =>
            {
                await previous;
                ChatAttachment? attachment = message.Attachment;
                byte[]? preview = EncodePreview(attachment?.Preview);
                using SqliteConnection database = OpenDatabase();
                using SqliteCommand command = RoomCommand(database, userId, roomId, """
                    INSERT INTO ChatMessages (UserId, RoomId, MessageId, Outgoing, Text, FileName, FileSize, FilePath, Preview)
                    VALUES ($user, $room, $message, $outgoing, $text, $name, $size, $path, $preview)
                    ON CONFLICT (UserId, RoomId, MessageId, Outgoing) DO NOTHING RETURNING Id;
                    """);
                command.Parameters.AddWithValue("$message", messageId.ToString("N"));
                command.Parameters.AddWithValue("$outgoing", message.Outgoing);
                command.Parameters.AddWithValue("$text", message.Text);
                command.Parameters.AddWithValue("$name", (object?)attachment?.Name ?? DBNull.Value);
                command.Parameters.AddWithValue("$size", (object?)attachment?.ByteCount ?? DBNull.Value);
                command.Parameters.AddWithValue("$path", (object?)Path.GetFileName(file?.Path) ?? DBNull.Value);
                command.Parameters.Add("$preview", SqliteType.Blob).Value = (object?)preview ?? DBNull.Value;
                if (command.ExecuteScalar() is not long id)
                    return (long?)null;

                file?.Keep();
                return id;
            });
            writes = ObserveWriteAsync(operation);
            return operation;
        }
    }

    private Task CopyLegacyFileAsync(Guid userId, Guid roomId, long id, Stream output, CancellationToken token) =>
        Task.Run(async () =>
        {
            using SqliteConnection database = OpenDatabase();
            using SqliteCommand command = RoomCommand(database, userId, roomId, """
                SELECT Id FROM ChatMessages WHERE UserId = $user AND RoomId = $room AND Id = $id AND FileData IS NOT NULL;
                """);
            command.Parameters.AddWithValue("$id", id);
            if (command.ExecuteScalar() is not long rowId)
                throw new IOException("Файл отсутствует в истории");

            using SqliteBlob input = new(database, "ChatMessages", "FileData", rowId, readOnly: true);
            await input.CopyToAsync(output, 64 * 1024, token);
        }, token);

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

    private SqliteConnection OpenDatabase()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
        SqliteConnection database = new(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            DefaultTimeout = 5
        }.ToString());

        try
        {
            database.Open();
            lock (schemaLock)
            {
                if (!initialized)
                {
                    Initialize(database);
                    initialized = true;
                }
            }
            return database;
        }
        catch
        {
            database.Dispose();
            throw;
        }
    }

    private static void Initialize(SqliteConnection database)
    {
        using SqliteCommand command = database.CreateCommand();
        command.CommandText = "PRAGMA journal_mode = WAL;";
        command.ExecuteNonQuery();
        using SqliteTransaction transaction = database.BeginTransaction();
        command.Transaction = transaction;
        command.CommandText = """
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
                FileSize INTEGER,
                FilePath TEXT,
                UNIQUE (UserId, RoomId, MessageId, Outgoing)
            );
            CREATE INDEX IF NOT EXISTS IX_ChatMessages_Room ON ChatMessages (UserId, RoomId, Id);
            """;
        command.ExecuteNonQuery();

        command.CommandText = "PRAGMA table_info(ChatMessages);";
        HashSet<string> columns = [];
        using (SqliteDataReader reader = command.ExecuteReader())
            while (reader.Read())
                columns.Add(reader.GetString(1));
        if (!columns.Contains("FileSize"))
        {
            command.CommandText = "ALTER TABLE ChatMessages ADD COLUMN FileSize INTEGER;";
            command.ExecuteNonQuery();
        }
        if (!columns.Contains("FilePath"))
        {
            command.CommandText = "ALTER TABLE ChatMessages ADD COLUMN FilePath TEXT;";
            command.ExecuteNonQuery();
        }
        transaction.Commit();
    }

    private string AttachmentPath(string fileName)
    {
        if (Path.GetFileNameWithoutExtension(fileName).Length != 32 ||
            !Guid.TryParseExact(Path.GetFileNameWithoutExtension(fileName), "N", out _) ||
            !string.Equals(fileName, Path.GetFileName(fileName), StringComparison.Ordinal))
            throw new IOException("Некорректный путь вложения");
        return Path.Combine(attachmentsPath, fileName);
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
