namespace FileStorage.Contracts;

public sealed record StoredFileResponse(
    Guid Id,
    string Name,
    string StoragePath,
    long SizeBytes,
    DateTimeOffset CreatedAt);
