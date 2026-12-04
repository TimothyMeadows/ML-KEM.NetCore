using System.Numerics;

namespace MLKEM.NetCore;

// FIPS 203 uses ordinary residues in both coefficient and NTT representations.
// The transforms change representation, with no Montgomery scaling.
internal static class Polynomial
{
    internal const int N = 256;
    internal const int Q = 3329;
    // floor(2^32 / Q). The estimated quotient is exact or one too small for any uint.
    private const uint QReciprocal = 1_290_167;
    private const int Zeta = 17;
    private const int Inverse128 = 3303;
    private static readonly short[] Zetas = CreateZetas();
    private static readonly short[] Gammas = CreateGammas();

    internal static short Reduce(int value)
    {
        var sign = value >> 31;
        var magnitude = unchecked((uint)((value ^ sign) - sign));
        var residue = Normalize((int)(magnitude - EstimateQuotient(magnitude) * Q) - Q);
        return Normalize((residue ^ sign) - sign);
    }

    internal static uint DivideByQ(uint value)
    {
        var quotient = EstimateQuotient(value);
        var correction = 1 + (((int)(value - quotient * Q) - Q) >> 31);
        return quotient + (uint)correction;
    }

    private static uint EstimateQuotient(uint value) => (uint)(((ulong)value * QReciprocal) >> 32);

    internal static short Normalize(int value) => (short)(value + ((value >> 31) & Q));

    internal static void ForwardNtt(Span<short> polynomial)
    {
        var index = 1;
        for (var length = 128; length >= 2; length /= 2)
        {
            for (var start = 0; start < N; start += 2 * length)
            {
                var root = Zetas[index++];
                for (var j = start; j < start + length; j++)
                {
                    var left = polynomial[j];
                    var right = Reduce(root * polynomial[j + length]);
                    polynomial[j] = Normalize(left + right - Q);
                    polynomial[j + length] = Normalize(left - right);
                }
            }
        }
    }

    internal static void InverseNtt(Span<short> polynomial)
    {
        var index = 127;
        for (var length = 2; length <= 128; length *= 2)
        {
            for (var start = 0; start < N; start += 2 * length)
            {
                var root = Zetas[index--];
                for (var j = start; j < start + length; j++)
                {
                    var left = polynomial[j];
                    var right = polynomial[j + length];
                    polynomial[j] = Normalize(left + right - Q);
                    polynomial[j + length] = Reduce(root * (right - left));
                }
            }
        }

        for (var i = 0; i < N; i++)
        {
            polynomial[i] = Reduce(polynomial[i] * Inverse128);
        }
    }

    // Accumulate the NTT product. Each adjacent pair is a separate degree-one
    // polynomial modulo X² - gamma. Inputs and accumulator are canonical.
    internal static void MultiplyAddNtt(Span<short> accumulator, ReadOnlySpan<short> a, ReadOnlySpan<short> b)
    {
        for (var i = 0; i < N; i += 2)
        {
            var a0 = a[i];
            var a1 = a[i + 1];
            var b0 = b[i];
            var b1 = b[i + 1];
            var constant = a0 * b0 + Reduce(a1 * b1) * Gammas[i / 2];
            var linear = a0 * b1 + a1 * b0;
            accumulator[i] = Reduce(accumulator[i] + constant);
            accumulator[i + 1] = Reduce(accumulator[i + 1] + linear);
        }
    }

    internal static void Add(Span<short> accumulator, ReadOnlySpan<short> other, bool useSimd)
    {
        var i = 0;
        if (useSimd)
        {
            var q = new Vector<short>(Q);
            var width = Vector<short>.Count;
            for (; i <= N - width; i += width)
            {
                var sum = new Vector<short>(accumulator[i..]) + new Vector<short>(other[i..]);
                (sum - (Vector.GreaterThanOrEqual(sum, q) & q)).CopyTo(accumulator[i..]);
            }
        }

        for (; i < N; i++)
        {
            accumulator[i] = Normalize(accumulator[i] + other[i] - Q);
        }
    }

    private static short[] CreateZetas()
    {
        var table = new short[128];
        short power = 1;
        for (var i = 0; i < table.Length; i++)
        {
            var reversed = 0;
            for (var bit = 0; bit < 7; bit++)
            {
                reversed = (reversed << 1) | ((i >> bit) & 1);
            }
            table[reversed] = power;
            power = Reduce(power * Zeta);
        }
        return table;
    }

    private static short[] CreateGammas()
    {
        var table = new short[128];
        for (var i = 0; i < table.Length; i++)
        {
            table[i] = Reduce(Zetas[i] * Zetas[i] * Zeta);
        }
        return table;
    }
}
