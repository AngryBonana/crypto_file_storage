namespace FileStorage.Crypto;

public sealed class ContainerEncryptOptions
{
    public CryptoAlgorithm Algorithm { get; init; } = CryptoAlgorithm.Camellia;

    public CryptoMode Mode { get; init; } = CryptoMode.Cbc;

    public CryptoPadding Padding { get; init; } = CryptoPadding.Pkcs7;

    public required CryptoKey Key { get; init; }

    public string FileName { get; init; } = string.Empty;

    public int Pbkdf2Iterations { get; init; } = CryptoKey.DefaultPbkdf2Iterations;
}
