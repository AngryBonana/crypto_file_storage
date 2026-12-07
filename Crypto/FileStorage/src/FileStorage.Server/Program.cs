using FileStorage.Contracts;
using FileStorage.Server;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

string dataDirectory = Path.Combine(builder.Environment.ContentRootPath, "data");
Directory.CreateDirectory(Path.Combine(dataDirectory, "files"));

long requestLimit = Endpoints.MaxFileBytes + 1024 * 1024;

builder.WebHost.ConfigureKestrel(options =>
    options.Limits.MaxRequestBodySize = requestLimit);

builder.Services.Configure<FormOptions>(options =>
    options.MultipartBodyLengthLimit = requestLimit);

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseSqlite($"Data Source={Path.Combine(dataDirectory, "storage.db")}"));

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    AppDbContext db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
}

app.Logger.LogInformation("Каталог данных: {Path}", dataDirectory);

new Endpoints(dataDirectory).Map(app);

app.Run("http://localhost:5080");
