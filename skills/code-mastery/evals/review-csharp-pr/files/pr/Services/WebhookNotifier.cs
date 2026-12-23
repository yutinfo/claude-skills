namespace DocShare.Services;

public class WebhookNotifier(ILogger<WebhookNotifier> logger)
{
    public async Task NotifyAsync(string callbackUrl, object payload)
    {
        using var client = new HttpClient();
        using var response = await client.PostAsJsonAsync(callbackUrl, payload);
        logger.LogInformation("Webhook responded with {StatusCode}", (int)response.StatusCode);
    }
}
