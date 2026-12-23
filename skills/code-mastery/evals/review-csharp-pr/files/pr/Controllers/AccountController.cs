using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using DocShare.Data;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace DocShare.Controllers;

public record RegisterRequest([Required, EmailAddress] string Email, [Required, MinLength(12)] string Password);

public class UserSettings
{
    public string Theme { get; set; } = "light";
    public bool EmailNotifications { get; set; } = true;
    public Dictionary<string, object> Preferences { get; set; } = new();
}

[ApiController]
[Authorize]
[Route("api/account")]
public class AccountController(AppDbContext db) : ControllerBase
{
    [AllowAnonymous]
    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterRequest request)
    {
        if (await db.Users.AnyAsync(u => u.Email == request.Email)) return Conflict();

        var user = new User { Email = request.Email, PasswordHash = HashPassword(request.Password) };
        db.Users.Add(user);
        await db.SaveChangesAsync();
        return Ok(new { user.Id, user.Email });
    }

    [HttpPost("settings/import")]
    [RequestSizeLimit(64 * 1024)]
    public async Task<IActionResult> ImportSettings(IFormFile file)
    {
        using var reader = new StreamReader(file.OpenReadStream());
        var json = await reader.ReadToEndAsync();
        var settings = JsonConvert.DeserializeObject<UserSettings>(
            json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
        if (settings is null) return BadRequest();

        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        var user = await db.Users.SingleAsync(u => u.Id == userId);
        user.SettingsJson = JsonConvert.SerializeObject(settings);
        await db.SaveChangesAsync();
        return NoContent();
    }

    private static string HashPassword(string password) =>
        Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(password)));
}
