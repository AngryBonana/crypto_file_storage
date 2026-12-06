using FileStorage.Contracts;
using FileStorage.Server.Configuration;

var builder = WebApplication.CreateBuilder(args);

var storage = builder.Configuration.GetSection("Storage").Get<StorageOptions>() ?? new StorageOptions();
var auth = builder.Configuration.GetSection("Auth").Get<AuthOptions>() ?? new AuthOptions();

storage.RootPath = Path.GetFullPath(storage.RootPath, builder.Environment.ContentRootPath);
Directory.CreateDirectory(Path.Combine(storage.RootPath, "files"));

builder.Services.AddSingleton(storage);
builder.Services.AddSingleton(auth);

var app = builder.Build();

app.Logger.LogInformation("Каталог данных: {Path}", storage.RootPath);

app.MapGet(ApiRoutes.Health, () => new HealthResponse("ok"));

app.Run();

public partial class Program;
