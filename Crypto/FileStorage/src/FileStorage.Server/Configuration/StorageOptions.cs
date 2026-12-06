namespace FileStorage.Server.Configuration;

public sealed class StorageOptions
{
    public string RootPath { get; set; } = "data";

    public long MaxFileBytes { get; set; } = 64 * 1024 * 1024;
}
