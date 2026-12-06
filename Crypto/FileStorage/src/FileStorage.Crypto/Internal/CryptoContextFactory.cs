using Camellia.Core.Ciphers;
using LOKI97.Core.Ciphers;

namespace FileStorage.Crypto.Internal;

internal interface ICryptoContext : IDisposable
{
    void Encrypt(Stream input, Stream output, CancellationToken cancellationToken);

    void Decrypt(Stream input, Stream output, CancellationToken cancellationToken);
}

internal static class CryptoContextFactory
{
    public static ICryptoContext Create(
        CryptoAlgorithm algorithm,
        byte[] key,
        CryptoMode mode,
        CryptoPadding padding,
        byte[]? iv,
        byte[]? delta) => algorithm switch
    {
        CryptoAlgorithm.Camellia => new CamelliaContext(key, mode, padding, iv, delta),
        CryptoAlgorithm.Loki97 => new Loki97Context(key, mode, padding, iv, delta),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Неизвестный алгоритм шифрования.")
    };
}

internal sealed class CamelliaContext : ICryptoContext
{
    private readonly Camellia.Core.SymmetricCryptoContext _context;

    public CamelliaContext(byte[] key, CryptoMode mode, CryptoPadding padding, byte[]? iv, byte[]? delta)
    {
        _context = new Camellia.Core.SymmetricCryptoContext(
            new CamelliaCipher(),
            key,
            MapMode(mode),
            MapPadding(padding),
            iv,
            delta is null ? Array.Empty<object>() : new object[] { delta });
    }

    public void Encrypt(Stream input, Stream output, CancellationToken cancellationToken) =>
        _context.Encrypt(input, output, cancellationToken);

    public void Decrypt(Stream input, Stream output, CancellationToken cancellationToken) =>
        _context.Decrypt(input, output, cancellationToken);

    public void Dispose()
    {
    }

    private static Camellia.Core.Modes.CipherMode MapMode(CryptoMode mode) => mode switch
    {
        CryptoMode.Ecb => Camellia.Core.Modes.CipherMode.ECB,
        CryptoMode.Cbc => Camellia.Core.Modes.CipherMode.CBC,
        CryptoMode.Pcbc => Camellia.Core.Modes.CipherMode.PCBC,
        CryptoMode.Cfb => Camellia.Core.Modes.CipherMode.CFB,
        CryptoMode.Ofb => Camellia.Core.Modes.CipherMode.OFB,
        CryptoMode.Ctr => Camellia.Core.Modes.CipherMode.CTR,
        CryptoMode.RandomDelta => Camellia.Core.Modes.CipherMode.RandomDelta,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Неизвестный режим шифрования.")
    };

    private static Camellia.Core.Padding.PaddingMode MapPadding(CryptoPadding padding) => padding switch
    {
        CryptoPadding.Zeros => Camellia.Core.Padding.PaddingMode.Zeros,
        CryptoPadding.AnsiX923 => Camellia.Core.Padding.PaddingMode.ANSI_X923,
        CryptoPadding.Pkcs7 => Camellia.Core.Padding.PaddingMode.PKCS7,
        CryptoPadding.Iso10126 => Camellia.Core.Padding.PaddingMode.ISO10126,
        _ => throw new ArgumentOutOfRangeException(nameof(padding), padding, "Неизвестный режим дополнения.")
    };
}

internal sealed class Loki97Context : ICryptoContext
{
    private readonly LOKI97.Core.SymmetricCryptoContext _context;

    public Loki97Context(byte[] key, CryptoMode mode, CryptoPadding padding, byte[]? iv, byte[]? delta)
    {
        _context = new LOKI97.Core.SymmetricCryptoContext(
            new Loki97Cipher(),
            key,
            MapMode(mode),
            MapPadding(padding),
            iv,
            delta is null ? Array.Empty<object>() : new object[] { delta });
    }

    public void Encrypt(Stream input, Stream output, CancellationToken cancellationToken) =>
        _context.Encrypt(input, output, cancellationToken);

    public void Decrypt(Stream input, Stream output, CancellationToken cancellationToken) =>
        _context.Decrypt(input, output, cancellationToken);

    public void Dispose()
    {
    }

    private static LOKI97.Core.Modes.CipherMode MapMode(CryptoMode mode) => mode switch
    {
        CryptoMode.Ecb => LOKI97.Core.Modes.CipherMode.ECB,
        CryptoMode.Cbc => LOKI97.Core.Modes.CipherMode.CBC,
        CryptoMode.Pcbc => LOKI97.Core.Modes.CipherMode.PCBC,
        CryptoMode.Cfb => LOKI97.Core.Modes.CipherMode.CFB,
        CryptoMode.Ofb => LOKI97.Core.Modes.CipherMode.OFB,
        CryptoMode.Ctr => LOKI97.Core.Modes.CipherMode.CTR,
        CryptoMode.RandomDelta => LOKI97.Core.Modes.CipherMode.RandomDelta,
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Неизвестный режим шифрования.")
    };

    private static LOKI97.Core.Padding.PaddingMode MapPadding(CryptoPadding padding) => padding switch
    {
        CryptoPadding.Zeros => LOKI97.Core.Padding.PaddingMode.Zeros,
        CryptoPadding.AnsiX923 => LOKI97.Core.Padding.PaddingMode.ANSI_X923,
        CryptoPadding.Pkcs7 => LOKI97.Core.Padding.PaddingMode.PKCS7,
        CryptoPadding.Iso10126 => LOKI97.Core.Padding.PaddingMode.ISO10126,
        _ => throw new ArgumentOutOfRangeException(nameof(padding), padding, "Неизвестный режим дополнения.")
    };
}
