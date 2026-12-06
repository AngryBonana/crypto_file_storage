using LOKI97.Core.Rounds;

namespace LOKI97.Tests;

public class Loki97RoundFunctionTests
{
    [Theory]
    [InlineData("BE599DDFA774A843", "1011121314151617", "ECB92313412EFF0D")]
    [InlineData("F4C12B1B51390719", "592CD965E4168E33", "64CA9BCBCF12F637")]
    public void Transform_KnownInputs_ReturnsExpectedValue(string block, string roundKey, string expected)
    {
        var roundFunction = new Loki97RoundFunction();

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
        var roundFunction = new Loki97RoundFunction();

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
        var roundFunction = new Loki97RoundFunction();

        Assert.Throws<ArgumentException>(() =>
            roundFunction.Transform(new byte[8], new byte[keyLength]));
    }
}
