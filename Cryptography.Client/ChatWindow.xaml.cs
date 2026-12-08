using System.Collections.Specialized;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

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
        Loaded += (_, _) =>
        {
            ScrollToLastMessage();
            Draft.Focus();
        };
        UpdateControls();
    }

    private void MessagesChanged(object? sender, NotifyCollectionChangedEventArgs e) => ScrollToLastMessage();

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
        ConnectionText.Text = chat.ReceiveStatus ?? (chat.IsConnected ? "Ключ согласован" : "Ожидание соединения");
        Draft.IsReadOnly = busy;
        SendButton.IsEnabled = chat.IsConnected && !busy && !string.IsNullOrWhiteSpace(Draft.Text);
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

    private async Task SendAsync()
    {
        if (sending != null || !chat.IsConnected || string.IsNullOrWhiteSpace(Draft.Text))
            return;

        string text = Draft.Text;
        if (Encoding.UTF8.GetByteCount(text) > RoomTextMessage.MaxTextBytes)
        {
            SetSendStatus($"Текст должен занимать до {RoomTextMessage.MaxTextBytes / 1024} КБ в UTF-8.", Brushes.Firebrick);
            return;
        }

        using CancellationTokenSource operation = new();
        sending = operation;
        UpdateControls();
        SetSendStatus("Шифруем…", Brushes.DimGray);
        SendProgress.Value = 0;
        SendProgress.IsIndeterminate = true;
        SendProgress.Visibility = Visibility.Visible;
        Progress<double> progress = new(value =>
        {
            if (sending != operation)
                return;
            SendProgress.IsIndeterminate = false;
            SendProgress.Value = value;
            SetSendStatus("Отправляем…", Brushes.DimGray);
        });

        try
        {
            await chat.SendAsync(text, progress, operation.Token);
            Draft.Clear();
            SetSendStatus("Отправлено.", Brushes.DarkGreen);
        }
        catch (OperationCanceledException) when (operation.IsCancellationRequested || !chat.IsConnected)
        {
            SetSendStatus("Отправка отменена.", Brushes.DimGray);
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
