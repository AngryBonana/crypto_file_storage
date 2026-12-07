using System.Text.RegularExpressions;
using FileStorage.Contracts;
using Microsoft.EntityFrameworkCore;

namespace FileStorage.Server;

public sealed class Endpoints
{
    public const long MaxFileBytes = 64L * 1024 * 1024;
    private readonly string _filesDirectory;

    public Endpoints(string dataDirectory)
    {
        _filesDirectory = Path.Combine(dataDirectory, "files");
    }

    public void Map(WebApplication app)
    {
        app.MapGet(ApiRoutes.Health, () => new HealthResponse("ok"));

        app.MapPost(ApiRoutes.Register, RegisterAsync);
        app.MapPost(ApiRoutes.Login, LoginAsync);
        app.MapPost(ApiRoutes.Logout, LogoutAsync).AddEndpointFilter<AuthFilter>();

        RouteGroupBuilder files = app.MapGroup(ApiRoutes.Files).AddEndpointFilter<AuthFilter>();

        files.MapPost("/", UploadAsync).DisableAntiforgery();
        files.MapGet("/", ListAsync);
        files.MapGet("/{id:guid}", DownloadAsync);
        files.MapDelete("/{id:guid}", DeleteAsync);
    }

    private static async Task<IResult> RegisterAsync(RegisterRequest request, AppDbContext db)
    {
        string username = request.Username?.Trim() ?? string.Empty;

        if (!Regex.IsMatch(username, @"^[A-Za-z0-9_.-]{3,32}$"))
        {
            return Results.Problem(
                "Логин должен содержать от 3 до 32 символов: латинские буквы, цифры, _, - и .",
                statusCode: 400);
        }

        if (string.IsNullOrEmpty(request.Password) ||
            request.Password.Length < 8 ||
            request.Password.Length > 128)
        {
            return Results.Problem("Пароль должен содержать от 8 до 128 символов.", statusCode: 400);
        }

        string normalized = username.ToUpperInvariant();

        if (await db.Users.AnyAsync(x => x.NormalizedUsername == normalized))
            return Results.Problem("Такой логин уже занят.", statusCode: 409);

        var user = new User
        {
            Id = Guid.NewGuid(),
            Username = username,
            NormalizedUsername = normalized,
            PasswordHash = PasswordHasher.Hash(request.Password),
            CreatedAt = DateTimeOffset.UtcNow
        };

        db.Users.Add(user);

        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            return Results.Problem("Такой логин уже занят.", statusCode: 409);
        }

        return Results.Created($"/api/users/{user.Id}", new UserResponse(user.Id, user.Username));
    }

    private static async Task<IResult> LoginAsync(LoginRequest request, AppDbContext db)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrEmpty(request.Password))
            return Results.Problem("Неверный логин или пароль.", statusCode: 401);

        string normalized = request.Username.Trim().ToUpperInvariant();
        User? user = await db.Users.FirstOrDefaultAsync(x => x.NormalizedUsername == normalized);

        if (user is null || !PasswordHasher.Verify(request.Password, user.PasswordHash))
            return Results.Problem("Неверный логин или пароль.", statusCode: 401);

        string value = TokenGenerator.Create();
        DateTimeOffset expiresAt = DateTimeOffset.UtcNow.AddHours(24);

        var token = new Token
        {
            Id = Guid.NewGuid(),
            UserId = user.Id,
            TokenHash = TokenGenerator.Hash(value),
            CreatedAt = DateTimeOffset.UtcNow,
            ExpiresAt = expiresAt
        };

        db.Tokens.Add(token);
        await db.SaveChangesAsync();

        return Results.Ok(new AuthResponse(value, expiresAt));
    }

    private static async Task<IResult> LogoutAsync(HttpContext context, AppDbContext db)
    {
        Token? token = await db.Tokens.FindAsync(context.GetTokenId());

        if (token is not null)
        {
            db.Tokens.Remove(token);
            await db.SaveChangesAsync();
        }

        return Results.NoContent();
    }

    private async Task<IResult> UploadAsync(IFormFile? file, HttpContext context, AppDbContext db)
    {
        if (file is null || file.Length == 0)
            return Results.Problem("Файл не передан.", statusCode: 400);

        if (file.Length > MaxFileBytes)
            return Results.Problem("Файл слишком большой.", statusCode: 413);

        Guid id = Guid.NewGuid();
        string storedName = id.ToString("N") + ".cfs";
        string path = Path.Combine(_filesDirectory, storedName);

        try
        {
            await using Stream input = file.OpenReadStream();
            await using FileStream output = File.Create(path);
            await input.CopyToAsync(output);
        }
        catch
        {
            File.Delete(path);
            throw;
        }

        var entity = new StoredFile
        {
            Id = id,
            OwnerId = context.GetUserId(),
            Name = CleanFileName(file.FileName),
            StoredName = storedName,
            SizeBytes = file.Length,
            CreatedAt = DateTimeOffset.UtcNow
        };

        db.Files.Add(entity);

        try
        {
            await db.SaveChangesAsync();
        }
        catch
        {
            File.Delete(path);
            throw;
        }

        return Results.Created(ApiRoutes.File(id), ToResponse(entity));
    }

    private async Task<IResult> ListAsync(HttpContext context, AppDbContext db)
    {
        Guid userId = context.GetUserId();

        List<StoredFile> files = await db.Files
            .AsNoTracking()
            .Where(x => x.OwnerId == userId)
            .ToListAsync();

        // SQLite не умеет сортировать DateTimeOffset, поэтому сортируем в памяти.
        List<StoredFileResponse> response = files
            .OrderByDescending(x => x.CreatedAt)
            .Select(ToResponse)
            .ToList();

        return Results.Ok(response);
    }

    private async Task<IResult> DownloadAsync(Guid id, HttpContext context, AppDbContext db)
    {
        Guid userId = context.GetUserId();

        StoredFile? file = await db.Files
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == id && x.OwnerId == userId);

        if (file is null)
            return Results.Problem("Файл не найден.", statusCode: 404);

        string path = Path.Combine(_filesDirectory, file.StoredName);

        if (!File.Exists(path))
            return Results.Problem("Файл не найден в хранилище.", statusCode: 404);

        return Results.File(path, "application/octet-stream", file.Name, enableRangeProcessing: true);
    }

    private async Task<IResult> DeleteAsync(Guid id, HttpContext context, AppDbContext db)
    {
        Guid userId = context.GetUserId();

        StoredFile? file = await db.Files
            .FirstOrDefaultAsync(x => x.Id == id && x.OwnerId == userId);

        if (file is null)
            return Results.Problem("Файл не найден.", statusCode: 404);

        db.Files.Remove(file);
        await db.SaveChangesAsync();

        File.Delete(Path.Combine(_filesDirectory, file.StoredName));

        return Results.NoContent();
    }

    private StoredFileResponse ToResponse(StoredFile file) =>
        new(
            file.Id,
            file.Name,
            Path.Combine(_filesDirectory, file.StoredName),
            file.SizeBytes,
            file.CreatedAt);

    private static string CleanFileName(string name)
    {
        name = Path.GetFileName(name);

        if (string.IsNullOrWhiteSpace(name))
            return "file";

        return name.Length <= 255 ? name : name[..255];
    }
}
