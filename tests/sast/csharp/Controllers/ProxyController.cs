using System.Net;
using System.Net.Http;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ProxyController : ControllerBase
{
    private static readonly HashSet<string> AllowedHosts = new() { "api.example.com" };
    private readonly HttpClient _httpClient;
    private readonly IMemoryCache _cache;

    [HttpGet("fetch")]
    public async Task<IActionResult> Fetch(string url, string key)
    {
        // ruleid: csharp-ssrf
        var body = await _httpClient.GetStringAsync(url);
        // ruleid: csharp-ssrf
        var response = await _httpClient.GetAsync("https://" + key + "/status");
        // ok: csharp-ssrf
        var fixedHost = await _httpClient.GetAsync("https://api.example.com/items/" + Uri.EscapeDataString(key));
        // ok: csharp-ssrf
        var cached = await _cache.GetAsync(key);
        // ok: csharp-ssrf
        var relative = await _httpClient.GetAsync($"/items?key={key}");
        // ruleid: csharp-ssrf
        var request = new HttpRequestMessage(HttpMethod.Post, url);
        // ruleid: csharp-ssrf
        var legacy = WebRequest.Create(url);
        var uri = new Uri(url);
        if (!AllowedHosts.Contains(uri.Host))
        {
            return BadRequest();
        }
        // ok: csharp-ssrf
        var allowed = await _httpClient.GetStringAsync(uri.Host);
        using var client = new WebClient();
        // ruleid: csharp-ssrf
        var page = client.DownloadString(key);
        return Ok(body);
    }

    [HttpPost("hooks")]
    public async Task<IActionResult> Hook([FromBody] WebhookRequest hook)
    {
        // ruleid: csharp-ssrf
        await _httpClient.PostAsJsonAsync(hook.CallbackUrl, new { ok = true });
        return Ok();
    }

    [HttpGet("{id}")]
    public async Task<IActionResult> Item(int id, [FromServices] IItemStore store)
    {
        // ok: csharp-ssrf
        var item = await _httpClient.GetAsync($"https://api.example.com/items/{id}");
        // ok: csharp-ssrf
        var other = await _httpClient.GetAsync(store.BaseUrl);
        return Ok(item);
    }
}
