using Microsoft.EntityFrameworkCore;

namespace DocShare.Data;

[Index(nameof(Email), IsUnique = true)]
public class User
{
    public int Id { get; set; }
    public required string Email { get; set; }
    public required string PasswordHash { get; set; }
    public string Role { get; set; } = "User";
    public string? SettingsJson { get; set; }
}

[Index(nameof(OwnerId), nameof(CreatedAt))]
[Index(nameof(ShareToken), IsUnique = true)]
public class Document
{
    public int Id { get; set; }
    public int OwnerId { get; set; }
    public required string Title { get; set; }
    public required string FileName { get; set; }
    public DateTime CreatedAt { get; set; }
    public string? ShareToken { get; set; }
    public DateTime? ShareExpiresAt { get; set; }
}

[Index(nameof(DocumentId))]
public class Comment
{
    public int Id { get; set; }
    public int DocumentId { get; set; }
    public required string Body { get; set; }
}

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Document> Documents => Set<Document>();
    public DbSet<Comment> Comments => Set<Comment>();
}
