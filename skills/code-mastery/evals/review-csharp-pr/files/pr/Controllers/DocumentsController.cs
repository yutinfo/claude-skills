using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using DocShare.Data;
using DocShare.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace DocShare.Controllers;

public record DocumentDto(int Id, string Title, string FileName, DateTime CreatedAt, int CommentCount = 0);
public record ShareRequest([Required] string CallbackUrl, [Range(1, 30)] int ExpiresInDays = 7);

[ApiController]
[Authorize]
[Route("api/documents")]
public class DocumentsController(
    AppDbContext db, WebhookNotifier notifier, ReportService reports, IConfiguration config) : ControllerBase
{
    private const string TokenAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    private readonly string _storageRoot = config["Storage:Root"]!;
    private int CurrentUserId => int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);

    [HttpGet]
    public async Task<IActionResult> List(int page = 1, int pageSize = 20)
    {
        var userId = CurrentUserId;
        var documents = await db.Documents.AsNoTracking()
            .Where(d => d.OwnerId == userId)
            .OrderByDescending(d => d.CreatedAt)
            .Skip((Math.Max(page, 1) - 1) * Math.Clamp(pageSize, 1, 100))
            .Take(Math.Clamp(pageSize, 1, 100))
            .ToListAsync();

        var result = new List<DocumentDto>();
        foreach (var document in documents)
        {
            var commentCount = await db.Comments.CountAsync(c => c.DocumentId == document.Id);
            result.Add(ToDto(document) with { CommentCount = commentCount });
        }
        return Ok(result);
    }

    [HttpGet("search")]
    public async Task<IActionResult> Search(string q, string sort = "CreatedAt")
    {
        var sql = $"""
            SELECT * FROM "Documents"
            WHERE "OwnerId" = {CurrentUserId} AND "Title" ILIKE '%{q}%'
            ORDER BY "{sort}" DESC
            LIMIT 50
            """;
        var documents = await db.Documents.FromSqlRaw(sql).AsNoTracking().ToListAsync();
        return Ok(documents.Select(ToDto));
    }

    [HttpGet("{id:int}")]
    public async Task<IActionResult> Get(int id)
    {
        var document = await db.Documents.FindAsync(id);
        return document is null ? NotFound() : Ok(ToDto(document));
    }

    [HttpDelete("{id:int}")]
    public async Task<IActionResult> Delete(int id)
    {
        var document = await db.Documents.FindAsync(id);
        if (document is null) return NotFound();

        db.Documents.Remove(document);
        await db.SaveChangesAsync();
        return NoContent();
    }

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string fileName)
    {
        var path = Path.Combine(_storageRoot, fileName);
        if (!System.IO.File.Exists(path)) return NotFound();
        return PhysicalFile(path, "application/octet-stream", fileName);
    }

    [HttpPost("{id:int}/share")]
    public IActionResult Share(int id, ShareRequest request)
    {
        var userId = CurrentUserId;
        var document = db.Documents.FirstOrDefaultAsync(d => d.Id == id && d.OwnerId == userId).Result;
        if (document is null) return NotFound();

        var random = new Random();
        var token = new string(
            Enumerable.Range(0, 32).Select(_ => TokenAlphabet[random.Next(TokenAlphabet.Length)]).ToArray());
        document.ShareToken = token;
        document.ShareExpiresAt = DateTime.UtcNow.AddDays(request.ExpiresInDays);
        db.SaveChangesAsync().Wait();

        notifier.NotifyAsync(request.CallbackUrl, new { documentId = document.Id, shareToken = token }).Wait();
        return Ok(new { token, expiresAt = document.ShareExpiresAt });
    }

    [AllowAnonymous]
    [HttpGet("admin/export")]
    public async Task<IActionResult> AdminExport(DateTime? since, int page = 1, int pageSize = 100)
    {
        try
        {
            var export = await reports.BuildExportAsync(since, Math.Max(page, 1), Math.Clamp(pageSize, 1, 500));
            return Ok(export);
        }
        catch (Exception ex)
        {
            return StatusCode(500, ex.ToString());
        }
    }

    private static DocumentDto ToDto(Document d) => new(d.Id, d.Title, d.FileName, d.CreatedAt);
}
