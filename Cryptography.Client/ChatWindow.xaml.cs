using System.Collections.Specialized;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;

namespace Cryptography.Client;

public partial class ChatWindow : Window
{
    private readonly RoomChat chat;
    private CancellationTokenSource? sending;

    public ChatWindow(RoomChat chat, string login)
    {
        this.chat = chat;
        InitializeComponent();
        Title = $"Чат с {login}";
        ContactName.Text = login;
        MessageList.ItemsSource = chat.Messages;
        chat.Messages.CollectionChanged += MessagesChanged;
        chat.StateChanged += ConnectionChanged;
        Loaded += async (_, _) =>
        {
            Draft.Focus();
            await chat.LoadHistoryAsync();
            ScrollToLastMessage();
        };
        UpdateControls();
    }

    private void MessagesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (!chat.LoadingHistory && e.Action == NotifyCollectionChangedAction.Add && e.NewStartingIndex == chat.Messages.Count - 1)
            ScrollToLastMessage();
    }

    private async void LoadEarlier(object sender, RoutedEventArgs e)
    {
        await chat.LoadHistoryAsync(earlier: true);
        if (chat.Messages.Count != 0)
            MessageList.ScrollIntoView(chat.Messages[0]);
    }

    private void ScrollToLastMessage()
    {
        if (chat.Messages.Count != 0)
            MessageList.ScrollIntoView(chat.Messages[^1]);
    }

    private void DraftChanged(object sender, TextChangedEventArgs e)
    {
        if (IsInitialized)
            UpdateControls();
    }

    private void ConnectionChanged(object? sender, EventArgs e) => UpdateControls();

    private void UpdateControls()
    {
        bool busy = sending != null;
        ConnectionText.Text = chat.ReceiveStatus ?? (chat.IsReceiving
            ? chat.IsDecrypting ? "Расшифровываем…" : "Получаем сообщение…"
            : chat.IsConnected ? "Ключ согласован" : "Ожидание соединения");

        ReceiveProgress.Value = chat.ReceiveProgress ?? 0;
        ReceiveProgress.IsIndeterminate = chat.IsReceiving && !chat.ReceiveProgress.HasValue;
        ReceiveProgress.Visibility = CancelReceiveButton.Visibility = chat.IsReceiving ? Visibility.Visible : Visibility.Hidden;

        HistoryStatus.Text = chat.HistoryError ?? string.Empty;
        HistoryStatus.Visibility = chat.HistoryError == null ? Visibility.Collapsed : Visibility.Visible;

        EarlierButton.Visibility = chat.HasEarlierMessages ? Visibility.Visible : Visibility.Collapsed;
        EarlierButton.IsEnabled = !chat.LoadingHistory;

        Draft.IsReadOnly = busy;
        SendButton.IsEnabled = chat.IsConnected && !busy && !string.IsNullOrWhiteSpace(Draft.Text);
        AttachButton.IsEnabled = chat.IsConnected && !busy;
        CancelSendButton.IsEnabled = busy;
    }

    private async void DraftKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || e.KeyboardDevice.Modifiers != ModifierKeys.None)
            return;

        e.Handled = true;
        if (!e.IsRepeat)
            await SendAsync();
    }

    private async void Send(object sender, RoutedEventArgs e) => await SendAsync();

    private async void Attach(object sender, RoutedEventArgs e)
    {
        OpenFileDialog picker = new()
        {
            Title = $"Выберите файл до {chat.MaxFileSize}",
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) == true)
            await SendAsync(picker.FileName);
    }

    private async Task SendAsync(string? path = null)
    {
        if (sending != null || !chat.IsConnected || (path == null && string.IsNullOrWhiteSpace(Draft.Text)))
            return;

        string text = Draft.Text;
        if (path == null && Encoding.UTF8.GetByteCount(text) > RoomMessagePacket.MaxTextBytes)
        {
            SetSendStatus($"Текст должен занимать до {RoomMessagePacket.MaxTextBytes / 1024} КБ в UTF-8.", Brushes.Firebrick);
            return;
        }

        using CancellationTokenSource operation = new();
        sending = operation;
        UpdateControls();
        SetSendStatus(path == null ? "Шифруем…" : "Читаем и шифруем файл…", Brushes.DimGray);
        SendProgress.Value = 0;
        SendProgress.IsIndeterminate = true;
        SendProgress.Visibility = Visibility.Visible;
        void Report(double value, string status)
        {
            if (sending != operation)
                return;
            SendProgress.IsIndeterminate = false;
            SendProgress.Value = value;
            SetSendStatus(status, Brushes.DimGray);
        }

        Progress<double> progress = new(value => Report(value, "Отправляем…"));
        Progress<double> encryption = new(value => Report(value, "Шифруем файл…"));

        try
        {
            if (path == null)
            {
                await chat.SendAsync(text, progress, operation.Token);
                Draft.Clear();
            }
            else
                await chat.SendFileAsync(path, progress, operation.Token, encryption);

            SetSendStatus("Отправлено.", Brushes.DarkGreen);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested || !chat.IsConnected)
        {
            SetSendStatus("Отправка отменена.", Brushes.DimGray);
        }
        catch (ArgumentException exception) when (path != null && exception.ParamName == "path")
        {
            SetSendStatus($"Максимальный размер файла — {chat.MaxFileSize}.", Brushes.Firebrick);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            SetSendStatus("Не удалось прочитать или записать файл.", Brushes.Firebrick);
        }
        catch (Exception exception) when (RequestErrors.IsExpected(exception) || exception is CryptographicException or ArgumentException)
        {
            SetSendStatus("Не удалось подтвердить отправку.", Brushes.Firebrick);
        }
        finally
        {
            sending = null;
            SendProgress.Visibility = Visibility.Hidden;
            UpdateControls();
        }
    }

    private void CancelSend(object sender, RoutedEventArgs e) => sending?.Cancel();

    private void CancelReceive(object sender, RoutedEventArgs e) => chat.CancelReceive();

    private async void SaveAttachment(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: ChatAttachment attachment })
            return;

        SaveFileDialog picker = new() { FileName = attachment.Name, OverwritePrompt = true };
        if (picker.ShowDialog(this) != true)
            return;

        try
        {
            await attachment.SaveAsync(picker.FileName, CancellationToken.None);
            SetSendStatus("Файл сохранён.", Brushes.DarkGreen);
        }
        catch (Exception exception) when (ChatHistory.IsStorageError(exception))
        {
            SetSendStatus("Не удалось сохранить файл.", Brushes.Firebrick);
        }
    }

    private void SetSendStatus(string message, Brush color)
    {
        SendStatus.Text = message;
        SendStatus.Foreground = color;
    }

    protected override void OnClosed(EventArgs e)
    {
        sending?.Cancel();
        chat.StateChanged -= ConnectionChanged;
        chat.Messages.CollectionChanged -= MessagesChanged;
        base.OnClosed(e);
    }
}
