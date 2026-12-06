using Camellia.Core;
using Camellia.Core.Ciphers;
using Camellia.Core.Modes;
using Camellia.Core.Padding;

namespace Camellia.Tests;

public class CamelliaContextTests
{
    private static readonly byte[] Key =
        Convert.FromHexString("0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF");

    [Fact]
    public void EncryptDecrypt_EcbMode_ReturnsOriginalData()
    {
        byte[] data = CreateData(100);
        var context = new SymmetricCryptoContext(
            new CamelliaCipher(), Key, CipherMode.ECB, PaddingMode.PKCS7);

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
            new CamelliaCipher(), Key, CipherMode.CBC, PaddingMode.PKCS7, iv);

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
