using Camellia.Core.Rounds;

namespace Camellia.Tests;

public class CamelliaRoundFunctionTests
{
    [Theory]
    [InlineData("0123456789ABCDEF", "0F1E2D3C4B5A6978", "AC429B3ADF335F21")]
    [InlineData("0001020304050607", "F0E0D0C0B0A09080", "A31A6EEB39CEB7A6")]
    public void Transform_KnownInputs_ReturnsExpectedValue(string block, string roundKey, string expected)
    {
        var roundFunction = new CamelliaRoundFunction();

        byte[] result = roundFunction.Transform(
            Convert.FromHexString(block),
            Convert.FromHexString(roundKey));

        Assert.Equal(expected, Convert.ToHexString(result));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(16)]
    public void Transform_WithInvalidBlockLength_ThrowsArgumentException(int blockLength)
    {
        var roundFunction = new CamelliaRoundFunction();

        Assert.Throws<ArgumentException>(() =>
            roundFunction.Transform(new byte[blockLength], new byte[8]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(16)]
    public void Transform_WithInvalidKeyLength_ThrowsArgumentException(int keyLength)
    {
        var roundFunction = new CamelliaRoundFunction();

        Assert.Throws<ArgumentException>(() =>
            roundFunction.Transform(new byte[8], new byte[keyLength]));
    }

    [Fact]
    public void FL_KnownInput_ReturnsExpectedValue()
    {
        byte[] result = CamelliaRoundFunction.FL(
            Convert.FromHexString("0123456789ABCDEF"),
            Convert.FromHexString("FEDCBA9876543210"));

        Assert.Equal("FEDCBA9889ABCDEF", Convert.ToHexString(result));
    }

    [Fact]
    public void FLInv_KnownInput_ReturnsExpectedValue()
    {
        byte[] result = CamelliaRoundFunction.FLInv(
            Convert.FromHexString("0123456789ABCDEF"),
            Convert.FromHexString("FEDCBA9876543210"));

        Assert.Equal("FEDCBA987412B8DE", Convert.ToHexString(result));
    }

    [Fact]
    public void FLInv_AfterFL_ReturnsOriginalData()
    {
        byte[] block = Convert.FromHexString("0123456789ABCDEF");
        byte[] key = Convert.FromHexString("FEDCBA9876543210");

        byte[] result = CamelliaRoundFunction.FLInv(
            CamelliaRoundFunction.FL(block, key),
            key);

        Assert.Equal(Convert.ToHexString(block), Convert.ToHexString(result));
    }
}
