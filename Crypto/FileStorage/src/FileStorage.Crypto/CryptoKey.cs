using System.Security.Cryptography;

namespace FileStorage.Crypto;

public enum KeyKind : byte
{
    Raw = 0,

    Passphrase = 1
}

public sealed class CryptoKey
{
    public const int SaltSize = 16;
    public const int DefaultPbkdf2Iterations = 600_000;
    public const int PassphraseKeySize = 32;

    private readonly byte[]? _keyBytes;
    private readonly string? _passphrase;

    private CryptoKey(byte[]? keyBytes, string? passphrase)
    {
        _keyBytes = keyBytes;
        _passphrase = passphrase;
    }

    public KeyKind Kind => _passphrase is null ? KeyKind.Raw : KeyKind.Passphrase;

    public static CryptoKey FromBytes(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ должен иметь длину 16, 24 или 32 байта.", nameof(key));

        return new CryptoKey(key.ToArray(), null);
    }

    public static CryptoKey FromHex(string hex)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hex);

        try
        {
            return FromBytes(Convert.FromHexString(hex.Trim()));
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Ключ должен быть строкой в формате hex.", nameof(hex), ex);
        }
    }

    public static CryptoKey FromBase64(string base64)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(base64);

        try
        {
            return FromBytes(Convert.FromBase64String(base64.Trim()));
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Ключ должен быть строкой в формате Base64.", nameof(base64), ex);
        }
    }

    public static CryptoKey FromPassphrase(string passphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);
        return new CryptoKey(null, passphrase);
    }

    internal byte[] DeriveKey(byte[]? salt, int iterations)
    {
        if (_keyBytes is not null)
            return (byte[])_keyBytes.Clone();

        if (salt is null || salt.Length != SaltSize)
            throw new ArgumentException("Для ключа-парольной фразы требуется соль длиной 16 байт.", nameof(salt));

        if (iterations <= 0)
            throw new ArgumentOutOfRangeException(nameof(iterations), "Число итераций PBKDF2 должно быть положительным.");

        return Rfc2898DeriveBytes.Pbkdf2(
            _passphrase!,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            PassphraseKeySize);
    }
}
