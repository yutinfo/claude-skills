using DocShare.Data;
using Microsoft.EntityFrameworkCore;

namespace DocShare.Services;

public record ExportRow(int Id, int OwnerId, string Title, string FileName, DateTime CreatedAt);
public record ExportPage(int Total, IReadOnlyList<ExportRow> Rows);

public class ReportService(AppDbContext db)
{
    public async Task<ExportPage> BuildExportAsync(DateTime? since, int page, int pageSize)
    {
        var documents = await db.Documents.AsNoTracking().ToListAsync();
        var matching = documents
            .Where(d => since == null || d.CreatedAt >= since)
            .OrderByDescending(d => d.CreatedAt)
            .ToList();
        var rows = matching
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .Select(d => new ExportRow(d.Id, d.OwnerId, d.Title, d.FileName, d.CreatedAt))
            .ToList();
        return new ExportPage(matching.Count, rows);
    }
}
