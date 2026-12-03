using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace MLKEM.NetCore;

internal static class Keccak
{
    private static readonly int[] RotationOffsets =
    {
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    };

    private static readonly ulong[] RoundConstants =
    {
        0x0000000000000001UL, 0x0000000000008082UL,
        0x800000000000808AUL, 0x8000000080008000UL,
        0x000000000000808BUL, 0x0000000080000001UL,
        0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008AUL, 0x0000000000000088UL,
        0x0000000080008009UL, 0x000000008000000AUL,
        0x000000008000808BUL, 0x800000000000008BUL,
        0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL,
        0x000000000000800AUL, 0x800000008000000AUL,
        0x8000000080008081UL, 0x8000000000008080UL,
        0x0000000080000001UL, 0x8000000080008008UL
    };

    internal static void Hash(ReadOnlySpan<byte> input, int rate, Span<byte> output, byte delimitedSuffix)
    {
        Span<ulong> workspace = stackalloc ulong[60];
        Span<byte> finalBlock = stackalloc byte[200];
        Hash(input, rate, output, delimitedSuffix, workspace, finalBlock);
    }

    // Owns the supplied scratch for this call. The output belongs to the caller.
    internal static void Hash(ReadOnlySpan<byte> input, int rate, Span<byte> output, byte delimitedSuffix,
        Span<ulong> workspace, Span<byte> finalBlock)
    {
        try
        {
            var state = workspace[..25];
            var b = workspace.Slice(25, 25);
            var c = workspace.Slice(50, 5);
            var d = workspace.Slice(55, 5);
            state.Clear();
            finalBlock.Clear();

            var inputOffset = 0;
            while (input.Length - inputOffset >= rate)
            {
                AbsorbBlock(state, input.Slice(inputOffset, rate));
                Permute(state, b, c, d);
                inputOffset += rate;
            }

            var remaining = input.Length - inputOffset;
            input[inputOffset..].CopyTo(finalBlock);
            finalBlock[remaining] ^= delimitedSuffix;
            finalBlock[rate - 1] ^= 0x80;

            AbsorbBlock(state, finalBlock[..rate]);
            Permute(state, b, c, d);

            var outOffset = 0;
            while (outOffset < output.Length)
            {
                var blockLen = Math.Min(rate, output.Length - outOffset);
                SqueezeBlock(state, output.Slice(outOffset, blockLen));
                outOffset += blockLen;
                if (outOffset < output.Length)
                {
                    Permute(state, b, c, d);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(workspace));
            CryptographicOperations.ZeroMemory(finalBlock);
        }
    }

    private static void AbsorbBlock(Span<ulong> state, ReadOnlySpan<byte> block)
    {
        for (var i = 0; i < block.Length / 8; i++)
        {
            state[i] ^= ReadUInt64LittleEndian(block.Slice(i * 8, 8));
        }
    }

    private static void SqueezeBlock(ReadOnlySpan<ulong> state, Span<byte> output)
    {
        for (var i = 0; i < output.Length; i++)
        {
            var lane = i / 8;
            var shift = (i % 8) * 8;
            output[i] = (byte)(state[lane] >> shift);
        }
    }

    private static ulong ReadUInt64LittleEndian(ReadOnlySpan<byte> src)
    {
        ulong value = 0;
        for (var i = 0; i < 8; i++)
        {
            value |= ((ulong)src[i]) << (8 * i);
        }
        return value;
    }

    private static void Permute(Span<ulong> a, Span<ulong> b, Span<ulong> c, Span<ulong> d)
    {
        for (var round = 0; round < 24; round++)
        {
            for (var x = 0; x < 5; x++)
            {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }

            for (var x = 0; x < 5; x++)
            {
                d[x] = c[(x + 4) % 5] ^ RotateLeft(c[(x + 1) % 5], 1);
            }

            for (var i = 0; i < 25; i++)
            {
                a[i] ^= d[i % 5];
            }

            for (var x = 0; x < 5; x++)
            {
                for (var y = 0; y < 5; y++)
                {
                    var idx = x + 5 * y;
                    var newX = y;
                    var newY = (2 * x + 3 * y) % 5;
                    b[newX + 5 * newY] = RotateLeft(a[idx], RotationOffsets[idx]);
                }
            }

            for (var x = 0; x < 5; x++)
            {
                for (var y = 0; y < 5; y++)
                {
                    a[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
                }
            }

            a[0] ^= RoundConstants[round];
        }
    }

    private static ulong RotateLeft(ulong x, int n) => (x << n) | (x >> (64 - n));
}
