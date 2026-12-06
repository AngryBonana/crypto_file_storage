using LOKI97.Core;
using LOKI97.Core.Ciphers;
using LOKI97.Core.Modes;
using LOKI97.Core.Padding;

namespace LOKI97.Tests;

public class Loki97ContextTests
{
    private static readonly byte[] Key =
        Convert.FromHexString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");

    [Fact]
    public void EncryptDecrypt_EcbMode_ReturnsOriginalData()
    {
        byte[] data = CreateData(100);
        var context = new SymmetricCryptoContext(
            new Loki97Cipher(), Key, CipherMode.ECB, PaddingMode.PKCS7);

        byte[] encrypted = context.EncryptStream(data);
        byte[] decrypted = context.DecryptStream(encrypted);

        Assert.Equal(Convert.ToHexString(data), Convert.ToHexString(decrypted));
    }

    [Fact]
    public void EncryptDecrypt_CbcMode_ReturnsOriginalData()
    {
        byte[] data = CreateData(100);
        byte[] iv = CreateData(16);
        var context = new SymmetricCryptoContext(
            new Loki97Cipher(), Key, CipherMode.CBC, PaddingMode.PKCS7, iv);

        byte[] encrypted = context.EncryptStream(data);
        byte[] decrypted = context.DecryptStream(encrypted);

        Assert.Equal(Convert.ToHexString(data), Convert.ToHexString(decrypted));
    }

    private static byte[] CreateData(int length)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < data.Length; i++)
            data[i] = (byte)(i * 17 + 5);
        return data;
    }
}
