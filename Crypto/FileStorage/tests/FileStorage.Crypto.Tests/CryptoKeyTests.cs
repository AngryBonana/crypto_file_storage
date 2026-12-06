namespace FileStorage.Crypto.Tests;

public sealed class CryptoKeyTests
{
    private const string ValidHex =
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

    [Fact]
    public void FromBytes_ValidLength_HasRawKind()
    {
        CryptoKey key = CryptoKey.FromBytes(Convert.FromHexString(ValidHex));

        Assert.Equal(KeyKind.Raw, key.Kind);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    [InlineData(31)]
    [InlineData(33)]
    public void FromBytes_InvalidLength_Throws(int length)
    {
        Assert.Throws<ArgumentException>(() => CryptoKey.FromBytes(new byte[length]));
    }

    [Fact]
    public void FromHex_Valid_Succeeds()
    {
        CryptoKey key = CryptoKey.FromHex(ValidHex);

        Assert.Equal(KeyKind.Raw, key.Kind);
    }

    [Fact]
    public void FromHex_WithWhitespace_Succeeds()
    {
        CryptoKey key = CryptoKey.FromHex($"  {ValidHex}  ");

        Assert.Equal(KeyKind.Raw, key.Kind);
    }

    [Fact]
    public void FromHex_InvalidLength_Throws()
    {
        Assert.Throws<ArgumentException>(() => CryptoKey.FromHex("0001020304"));
    }

    [Fact]
    public void FromHex_InvalidCharacters_Throws()
    {
        Assert.Throws<ArgumentException>(() => CryptoKey.FromHex(new string('Z', 32)));
    }

    [Fact]
    public void FromBase64_Valid_Succeeds()
    {
        CryptoKey key = CryptoKey.FromBase64(Convert.ToBase64String(Convert.FromHexString(ValidHex)));

        Assert.Equal(KeyKind.Raw, key.Kind);
    }

    [Fact]
    public void FromBase64_Invalid_Throws()
    {
        Assert.Throws<ArgumentException>(() => CryptoKey.FromBase64("не base64!"));
    }

    [Fact]
    public void FromPassphrase_Valid_HasPassphraseKind()
    {
        CryptoKey key = CryptoKey.FromPassphrase("строка");

        Assert.Equal(KeyKind.Passphrase, key.Kind);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void FromPassphrase_Empty_Throws(string passphrase)
    {
        Assert.Throws<ArgumentException>(() => CryptoKey.FromPassphrase(passphrase));
    }
}
