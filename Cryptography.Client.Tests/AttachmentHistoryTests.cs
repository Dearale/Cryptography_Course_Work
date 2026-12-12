using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Data.Sqlite;

namespace Cryptography.Client.Tests;

public class AttachmentHistoryTests
{
    [Test]
    public async Task LegacyBlobAndNewDiskAttachmentAreAvailableAfterReopeningHistory()
    {
        string directory = Directory.CreateTempSubdirectory("CourseHistoryTests-").FullName;
        string databasePath = Path.Combine(directory, "history.db");
        string saved = Path.Combine(directory, "saved.bin");
        Guid user = Guid.NewGuid();
        Guid room = Guid.NewGuid();
        Guid message = Guid.NewGuid();
        byte[] oldBytes = [1, 2, 3];
        byte[] newBytes = [4, 5, 6, 7];
        try
        {
            using (SqliteConnection database = new($"Data Source={databasePath}"))
            {
                database.Open();
                using SqliteCommand command = database.CreateCommand();
                command.CommandText = """
                    CREATE TABLE ChatMessages (
                        Id INTEGER PRIMARY KEY, UserId TEXT NOT NULL, RoomId TEXT NOT NULL, MessageId TEXT NOT NULL,
                        Outgoing INTEGER NOT NULL, Text TEXT NOT NULL, FileName TEXT, FileData BLOB, Preview BLOB,
                        UNIQUE (UserId, RoomId, MessageId, Outgoing)
                    );
                    INSERT INTO ChatMessages (UserId, RoomId, MessageId, Outgoing, Text, FileName, FileData)
                    VALUES ($user, $room, $id, 0, '', 'old.bin', $data);
                    """;
                command.Parameters.AddWithValue("$user", user.ToString("N"));
                command.Parameters.AddWithValue("$room", room.ToString("N"));
                command.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
                command.Parameters.AddWithValue("$data", oldBytes);
                command.ExecuteNonQuery();
            }

            ChatHistory history = new(databasePath);
            string originalPath;
            using (TransferFile file = history.CreateAttachment())
            {
                originalPath = file.Path;
                await File.WriteAllBytesAsync(originalPath, newBytes);
                BitmapSource image = BitmapSource.Create(1, 1, 96, 96, PixelFormats.Bgra32, null, new byte[] { 0, 0, 255, 255 }, 4);
                image.Freeze();
                ChatAttachment attachment = ChatAttachment.FromFile("new.bin", newBytes.Length, originalPath, image);
                Assert.That(await history.AppendAsync(user, room, message, new ChatMessage(string.Empty, true, attachment), file),
                    Is.Not.Null);
            }
            using (TransferFile duplicate = history.CreateAttachment())
            {
                ChatAttachment attachment = ChatAttachment.FromFile("other.bin", 0, duplicate.Path);
                Assert.That(await history.AppendAsync(user, room, message, new ChatMessage(string.Empty, true, attachment), duplicate),
                    Is.Null);
            }
            Assert.That(Directory.GetFiles(Path.GetDirectoryName(originalPath)!), Is.EqualTo(new[] { originalPath }));

            ChatHistory reopened = new(databasePath);
            List<(long Id, ChatMessage Message)> page = await reopened.ReadPageAsync(user, room, long.MaxValue);
            Assert.That(page, Has.Count.EqualTo(2));
            ChatAttachment current = page[0].Message.Attachment!;
            ChatAttachment legacy = page[1].Message.Attachment!;
            Assert.That(current.Name, Is.EqualTo("new.bin"));
            Assert.That(current.Preview?.PixelWidth, Is.EqualTo(1));
            Assert.That(current.ByteCount, Is.EqualTo(newBytes.Length));
            await current.SaveAsync(saved, CancellationToken.None);
            Assert.That(await File.ReadAllBytesAsync(saved), Is.EqualTo(newBytes));
            Assert.That(legacy.Name, Is.EqualTo("old.bin"));
            Assert.That(legacy.ByteCount, Is.EqualTo(oldBytes.Length));
            await legacy.SaveAsync(saved, CancellationToken.None);
            Assert.That(await File.ReadAllBytesAsync(saved), Is.EqualTo(oldBytes));

            using SqliteConnection check = new($"Data Source={databasePath}");
            check.Open();
            using SqliteCommand query = check.CreateCommand();
            query.CommandText = "SELECT FileData IS NULL, FileSize, FilePath FROM ChatMessages ORDER BY Id DESC LIMIT 1;";
            using SqliteDataReader row = query.ExecuteReader();
            Assert.That(row.Read(), Is.True);
            Assert.That(row.GetBoolean(0), Is.True);
            Assert.That(row.GetInt64(1), Is.EqualTo(newBytes.Length));
            Assert.That(row.GetString(2), Is.EqualTo(Path.GetFileName(originalPath)));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            foreach (string file in Directory.EnumerateFiles(directory))
                File.Delete(file);
            string attachments = Path.Combine(directory, "history-attachments");
            if (Directory.Exists(attachments))
            {
                foreach (string file in Directory.EnumerateFiles(attachments))
                    File.Delete(file);
                Directory.Delete(attachments);
            }
            Directory.Delete(directory);
        }
    }

    [Test]
    public void CancelledSaveRemovesTemporaryFileAndPreservesDestination()
    {
        string directory = Directory.CreateTempSubdirectory("CourseSaveTests-").FullName;
        string saved = Path.Combine(directory, "existing.bin");
        byte[] original = [1, 2, 3];
        using CancellationTokenSource cancel = new();
        ChatAttachment attachment = ChatAttachment.FromHistory("new.bin", 1, null, async (output, token) =>
        {
            await output.WriteAsync(new byte[] { 4 }, token);
            cancel.Cancel();
        });
        try
        {
            File.WriteAllBytes(saved, original);
            Assert.CatchAsync<OperationCanceledException>(() => attachment.SaveAsync(saved, cancel.Token));
            Assert.That(File.ReadAllBytes(saved), Is.EqualTo(original));
            Assert.That(Directory.GetFiles(directory), Is.EqualTo(new[] { saved }));
        }
        finally
        {
            File.Delete(saved);
            Directory.Delete(directory);
        }
    }
}
