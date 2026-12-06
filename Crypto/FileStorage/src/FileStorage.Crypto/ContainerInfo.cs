namespace FileStorage.Crypto;

public sealed record ContainerInfo(
    CryptoAlgorithm Algorithm,
    CryptoMode Mode,
    CryptoPadding Padding,
    string FileName,
    long PlaintextLength,
    byte[] PlaintextSha256);
