namespace MLKEM.NetCore.Tests;

public class PolynomialTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void TransformAndMultiplyMatchIndependentArithmetic(int pattern)
    {
        const int q = 3329;
        const int n = 256;
        var random = new Random(21709);
        var left = Enumerable.Range(0, n).Select(i => (short)(pattern switch
        {
            0 => 0,
            1 => i == 0 ? 1 : 0,
            2 => i % 2 == 0 ? q - 1 : 0,
            3 => q - 1,
            _ => random.Next(q)
        })).ToArray();
        var right = pattern == 3 ? left.ToArray() :
            Enumerable.Range(0, n).Select(_ => (short)random.Next(q)).ToArray();

        var leftHat = left.ToArray();
        var rightHat = right.ToArray();
        Polynomial.ForwardNtt(leftHat);
        Polynomial.ForwardNtt(rightHat);
        var recovered = leftHat.ToArray();
        Polynomial.InverseNtt(recovered);
        Assert.Equal(left, recovered);

        var reference = new long[n];
        for (var i = 0; i < n; i++)
        {
            for (var j = 0; j < n; j++)
            {
                var product = (long)left[i] * right[j];
                if (i + j < n)
                {
                    reference[i + j] += product;
                }
                else
                {
                    reference[i + j - n] -= product;
                }
            }
        }
        var expected = reference.Select(value => (short)((value % q + q) % q)).ToArray();

        var actual = new short[n];
        Polynomial.MultiplyAddNtt(actual, leftHat, rightHat);
        Polynomial.InverseNtt(actual);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(11)]
    public void RoundingMatchesExactRationalFormula(int width)
    {
        const int q = 3329;
        var scale = 1 << width;
        for (var coefficient = 0; coefficient < q; coefficient++)
        {
            var expected = (2 * coefficient * scale + q) / (2 * q) % scale;
            Assert.Equal(expected, MLKem.Compress(coefficient, width));
        }

        for (var encoded = 0; encoded < scale; encoded++)
        {
            var expected = (2 * encoded * q + scale) / (2 * scale);
            Assert.Equal(expected, MLKem.Decompress(encoded, width));
        }
    }

    [Fact]
    public void ReduceAndDivideMatchReferenceAtBoundaries()
    {
        const int q = 3329;
        int[] signed = [int.MinValue, int.MinValue + 1, -2 * q - 1, -2 * q, -q - 1, -q, -q + 1,
            -1, 0, 1, q - 1, q, q + 1, int.MaxValue - 1, int.MaxValue];
        foreach (var value in signed)
        {
            Assert.Equal((value % q + q) % q, Polynomial.Reduce(value));
        }

        uint[] unsigned = [0, 1, q - 1, q, q + 1, 2 * q, uint.MaxValue - 1, uint.MaxValue];
        foreach (var value in unsigned)
        {
            Assert.Equal(value / q, Polynomial.DivideByQ(value));
        }

        var random = new Random(3329);
        for (var i = 0; i < 20_000; i++)
        {
            var value = (uint)random.NextInt64(0, 1L << 32);
            Assert.Equal(value / q, Polynomial.DivideByQ(value));
            var signedValue = unchecked((int)value);
            Assert.Equal((signedValue % q + q) % q, Polynomial.Reduce(signedValue));
        }
    }

    [Fact]
    public void EncodedCoefficientPairsAreLittleEndian()
    {
        var coefficients = new short[256];
        coefficients[0] = 0x123;
        coefficients[1] = 0x456;
        coefficients[254] = 3328;
        coefficients[255] = 0x078;
        var bytes = new byte[384];

        MLKem.PackPoly12(coefficients, bytes);
        Assert.Equal(new byte[] { 0x23, 0x61, 0x45 }, bytes[..3]);
        Assert.Equal(new byte[] { 0x00, 0x8D, 0x07 }, bytes[^3..]);

        var decoded = new short[256];
        MLKem.UnpackPoly12(bytes, decoded);
        Assert.Equal(coefficients, decoded);
    }
}
