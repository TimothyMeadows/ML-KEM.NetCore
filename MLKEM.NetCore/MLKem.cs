using System.Security.Cryptography;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace MLKEM.NetCore;

/// <summary>Identifies a FIPS 203 ML-KEM parameter set.</summary>
public enum MLKemParameterSet
{
    MLKem512,
    MLKem768,
    MLKem1024
}

public sealed class SecureKeyPair : IDisposable
{
    public SecureKeyPair(byte[] publicKey, PinnedSecret secretKey)
    {
        PublicKey = publicKey;
        SecretKey = secretKey;
    }

    public byte[] PublicKey { get; }
    /// <summary>The expanded decapsulation key. The caller owns this buffer and must dispose it.</summary>
    public PinnedSecret SecretKey { get; }

    /// <summary>Clears and disposes the owned private key.</summary>
    public void Dispose() => SecretKey.Dispose();
}

public sealed class EncapsulationResult : IDisposable
{
    public EncapsulationResult(byte[] cipherText, PinnedSecret sharedSecret)
    {
        CipherText = cipherText;
        SharedSecret = sharedSecret;
    }

    public byte[] CipherText { get; }
    /// <summary>The 32-byte shared secret. The caller owns this buffer and must dispose it.</summary>
    public PinnedSecret SharedSecret { get; }

    /// <summary>Clears and disposes the owned shared secret.</summary>
    public void Dispose() => SharedSecret.Dispose();
}

/// <summary>Performs FIPS 203 key generation, encapsulation and decapsulation.</summary>
public sealed class MLKem
{
    private const int N = Polynomial.N;
    private const int Q = Polynomial.Q;

    internal enum SimdMode
    {
        Auto,
        ForceEnabled,
        ForceDisabled
    }

    internal static SimdMode SimdExecutionMode { get; set; } = SimdMode.Auto;

    private readonly Parameters _p;
    private readonly Func<int, PinnedSecret> _allocateSecret;

    public MLKem(MLKemParameterSet parameterSet)
        : this(parameterSet, static length => new PinnedSecret(length))
    {
    }

    // Allows tests to observe or fault the output allocation.
    internal MLKem(MLKemParameterSet parameterSet, Func<int, PinnedSecret> allocateSecret)
    {
        _allocateSecret = allocateSecret;
        _p = parameterSet switch
        {
            MLKemParameterSet.MLKem512 => new Parameters(2, 3, 2, 10, 4),
            MLKemParameterSet.MLKem768 => new Parameters(3, 2, 2, 10, 4),
            MLKemParameterSet.MLKem1024 => new Parameters(4, 2, 2, 11, 5),
            _ => throw new ArgumentOutOfRangeException(nameof(parameterSet))
        };
    }

    public int PublicKeyBytes => (_p.K * 384) + 32;
    /// <summary>The size of the expanded decapsulation key, in bytes.</summary>
    public int SecretKeyBytes => (_p.K * 384) + PublicKeyBytes + 64;
    public int CipherTextBytes => (_p.K * 32 * _p.Du) + (32 * _p.Dv);
    public int SharedSecretBytes => 32;

    /// <summary>Generates an encapsulation key and an expanded decapsulation key using fresh randomness.</summary>
    public SecureKeyPair GenerateKeyPair()
    {
        Span<byte> seeds = stackalloc byte[64];
        try
        {
            RandomNumberGenerator.Fill(seeds);
            return ImportSeed(seeds[..32], seeds[32..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seeds);
        }
    }

    /// <summary>Expands the caller's two 32-byte FIPS 203 seeds into a key pair.</summary>
    /// <remarks>Protect both seeds as private-key material. For fresh key pairs, use the parameterless GenerateKeyPair method.</remarks>
    public SecureKeyPair ImportSeed(ReadOnlySpan<byte> d, ReadOnlySpan<byte> z)
    {
        RequireLength(d, 32, nameof(d));
        RequireLength(z, 32, nameof(z));

        var ek = new byte[PublicKeyBytes];
        PinnedSecret? pinned = _allocateSecret(SecretKeyBytes);
        try
        {
            var dk = pinned.WritableBytes;
            KpkeKeyGen(d, ek, dk[..PkeKeyBytes]);
            ek.CopyTo(dk[PkeKeyBytes..]);
            Keccak.Hash(ek, 136, dk.Slice(PkeKeyBytes + PublicKeyBytes, 32), 0x06);
            z.CopyTo(dk[(SecretKeyBytes - 32)..]);

            var result = new SecureKeyPair(ek, pinned);
            pinned = null; // Ownership transfers to the result.
            return result;
        }
        finally
        {
            pinned?.Dispose();
        }
    }

    /// <summary>Generates a ciphertext and shared secret using fresh randomness.</summary>
    public EncapsulationResult Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        Span<byte> message = stackalloc byte[32];
        try
        {
            RandomNumberGenerator.Fill(message);
            return EncapsulateDeterministic(publicKey, message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(message);
        }
    }

    /// <summary>Encapsulates using a caller-provided 32-byte FIPS 203 message.</summary>
    /// <remarks>Used by the RNG-backed entry point and the conformance tests.</remarks>
    internal EncapsulationResult EncapsulateDeterministic(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> m)
    {
        RequireLength(publicKey, PublicKeyBytes, nameof(publicKey));
        RequireLength(m, 32, nameof(m));

        // Use the same key bytes for validation, hashing and encryption.
        Span<byte> ek = stackalloc byte[PublicKeyBytes];
        publicKey.CopyTo(ek);
        CheckEncapsulationKey(ek[..PkeKeyBytes]);

        Span<byte> gInput = stackalloc byte[64];
        Span<byte> gOutput = stackalloc byte[64];
        PinnedSecret? pinned = null;
        try
        {
            m.CopyTo(gInput);
            Keccak.Hash(ek, 136, gInput[32..], 0x06);
            Keccak.Hash(gInput, 72, gOutput, 0x06);
            var ciphertext = new byte[CipherTextBytes];
            KpkeEncrypt(ek, gInput[..32], gOutput[32..], ciphertext);

            pinned = _allocateSecret(SharedSecretBytes);
            gOutput[..32].CopyTo(pinned.WritableBytes);
            var result = new EncapsulationResult(ciphertext, pinned);
            pinned = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(gInput);
            CryptographicOperations.ZeroMemory(gOutput);
            pinned?.Dispose();
        }
    }

    /// <summary>Decapsulates a ciphertext with an expanded FIPS 203 decapsulation key.</summary>
    /// <remarks>Returns an implicit-rejection key for an invalid ciphertext of the correct size. Dispose the returned buffer.</remarks>
    public PinnedSecret Decapsulate(ReadOnlySpan<byte> secretKey, ReadOnlySpan<byte> cipherText)
    {
        RequireLength(secretKey, SecretKeyBytes, nameof(secretKey));
        RequireLength(cipherText, CipherTextBytes, nameof(cipherText));

        Span<byte> dk = stackalloc byte[SecretKeyBytes];
        Span<byte> ciphertext = stackalloc byte[CipherTextBytes];
        Span<byte> gInput = stackalloc byte[64];
        Span<byte> gOutput = stackalloc byte[64];
        Span<byte> jInput = stackalloc byte[32 + CipherTextBytes];
        Span<byte> reencryption = stackalloc byte[CipherTextBytes];
        PinnedSecret? pinned = null;
        try
        {
            secretKey.CopyTo(dk);
            cipherText.CopyTo(ciphertext);
            var ek = dk.Slice(PkeKeyBytes, PublicKeyBytes);
            var storedHash = dk.Slice(PkeKeyBytes + PublicKeyBytes, 32);
            Span<byte> embeddedHash = stackalloc byte[32];
            Keccak.Hash(ek, 136, embeddedHash, 0x06);
            if (!CryptographicOperations.FixedTimeEquals(embeddedHash, storedHash))
            {
                throw new ArgumentException("The embedded encapsulation key hash does not match.", nameof(secretKey));
            }

            KpkeDecrypt(dk[..PkeKeyBytes], ciphertext, gInput[..32]);
            storedHash.CopyTo(gInput[32..]);
            Keccak.Hash(gInput, 72, gOutput, 0x06);

            dk[^32..].CopyTo(jInput);
            ciphertext.CopyTo(jInput[32..]);
            pinned = _allocateSecret(SharedSecretBytes);
            var key = pinned.WritableBytes;
            Keccak.Hash(jInput, 136, key, 0x1F);
            KpkeEncrypt(ek, gInput[..32], gOutput[32..], reencryption);
            SelectSharedKey(key, gOutput[..32], CryptographicOperations.FixedTimeEquals(ciphertext, reencryption));

            var result = pinned;
            pinned = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dk);
            CryptographicOperations.ZeroMemory(gInput);
            CryptographicOperations.ZeroMemory(gOutput);
            CryptographicOperations.ZeroMemory(jInput);
            CryptographicOperations.ZeroMemory(reencryption);
            pinned?.Dispose();
        }
    }

    private int PkeKeyBytes => _p.K * 384;

    private static void RequireLength(ReadOnlySpan<byte> input, int length, string name)
    {
        if (input.Length != length)
        {
            throw new ArgumentException($"Must be {length} bytes.", name);
        }
    }

    private static void SelectSharedKey(Span<byte> rejection, ReadOnlySpan<byte> success, bool match)
    {
        // FixedTimeEquals produces a canonical Boolean. Read its low bit without a branch.
        var mask = -(Unsafe.BitCast<bool, byte>(match) & 1);
        for (var i = 0; i < 32; i++)
        {
            rejection[i] ^= (byte)(mask & (rejection[i] ^ success[i]));
        }
    }

    private static void CheckEncapsulationKey(ReadOnlySpan<byte> encoded)
    {
        // Coefficients and control flow here depend only on public input.
        for (var i = 0; i < encoded.Length; i += 3)
        {
            DecodePair(encoded[i..], out var first, out var second);
            if (first >= Q || second >= Q)
            {
                throw new ArgumentException("A polynomial coefficient is outside the canonical range.", "publicKey");
            }
        }
    }

    private void KpkeKeyGen(ReadOnlySpan<byte> d, Span<byte> ek, Span<byte> dkPke)
    {
        Span<byte> seed = stackalloc byte[33];
        Span<byte> expanded = stackalloc byte[64];
        Span<short> s = stackalloc short[_p.K * N];
        Span<short> t = stackalloc short[N];
        Span<short> a = stackalloc short[N];
        try
        {
            d.CopyTo(seed);
            seed[32] = (byte)_p.K;
            Keccak.Hash(seed, 72, expanded, 0x06);
            var rho = expanded[..32];
            var sigma = expanded[32..];

            for (var i = 0; i < _p.K; i++)
            {
                var shat = s.Slice(i * N, N);
                SamplePolyCbd(sigma, (byte)i, _p.Eta1, shat);
                Polynomial.ForwardNtt(shat);
                PackPoly12(shat, dkPke.Slice(i * 384, 384));
            }

            for (var i = 0; i < _p.K; i++)
            {
                // Start the accumulator at ehat[i].
                SamplePolyCbd(sigma, (byte)(_p.K + i), _p.Eta1, t);
                Polynomial.ForwardNtt(t);
                for (var j = 0; j < _p.K; j++)
                {
                    SampleMatrixEntry(rho, i, j, a);
                    Polynomial.MultiplyAddNtt(t, a, s.Slice(j * N, N));
                }
                PackPoly12(t, ek.Slice(i * 384, 384));
            }
            rho.CopyTo(ek[PkeKeyBytes..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(expanded);
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(s));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(t));
        }
    }

    private void KpkeEncrypt(ReadOnlySpan<byte> ek, ReadOnlySpan<byte> message, ReadOnlySpan<byte> randomness,
        Span<byte> ciphertext)
    {
        var rho = ek[PkeKeyBytes..];
        Span<short> r = stackalloc short[_p.K * N];
        Span<short> accumulator = stackalloc short[N];
        Span<short> term = stackalloc short[N];
        var useSimd = ShouldUseSimd();
        try
        {
            for (var j = 0; j < _p.K; j++)
            {
                var rhat = r.Slice(j * N, N);
                SamplePolyCbd(randomness, (byte)j, _p.Eta1, rhat);
                Polynomial.ForwardNtt(rhat);
            }

            var uBytes = 32 * _p.Du;
            for (var i = 0; i < _p.K; i++)
            {
                accumulator.Clear();
                for (var j = 0; j < _p.K; j++)
                {
                    SampleMatrixEntry(rho, j, i, term); // A transpose
                    Polynomial.MultiplyAddNtt(accumulator, term, r.Slice(j * N, N));
                }
                Polynomial.InverseNtt(accumulator);
                SamplePolyCbd(randomness, (byte)(_p.K + i), _p.Eta2, term);
                Polynomial.Add(accumulator, term, useSimd);
                PackCompressedPoly(accumulator, _p.Du, ciphertext.Slice(i * uBytes, uBytes));
            }

            accumulator.Clear();
            for (var j = 0; j < _p.K; j++)
            {
                UnpackPoly12(ek.Slice(j * 384, 384), term);
                Polynomial.MultiplyAddNtt(accumulator, term, r.Slice(j * N, N));
            }
            Polynomial.InverseNtt(accumulator);
            SamplePolyCbd(randomness, (byte)(2 * _p.K), _p.Eta2, term);
            Polynomial.Add(accumulator, term, useSimd);
            for (var i = 0; i < N; i++)
            {
                term[i] = (short)(GetBit(message, i) * ((Q + 1) / 2));
            }
            Polynomial.Add(accumulator, term, useSimd);
            PackCompressedPoly(accumulator, _p.Dv, ciphertext[(_p.K * uBytes)..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(r));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(accumulator));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(term));
        }
    }

    private void KpkeDecrypt(ReadOnlySpan<byte> dkPke, ReadOnlySpan<byte> ciphertext, Span<byte> message)
    {
        Span<short> accumulator = stackalloc short[N];
        Span<short> shat = stackalloc short[N];
        Span<short> term = stackalloc short[N];
        try
        {
            accumulator.Clear();
            var uBytes = 32 * _p.Du;
            for (var i = 0; i < _p.K; i++)
            {
                UnpackPoly12(dkPke.Slice(i * 384, 384), shat);
                UnpackCompressedPoly(ciphertext.Slice(i * uBytes, uBytes), _p.Du, term);
                Polynomial.ForwardNtt(term);
                Polynomial.MultiplyAddNtt(accumulator, shat, term);
            }

            Polynomial.InverseNtt(accumulator);
            UnpackCompressedPoly(ciphertext[(_p.K * uBytes)..], _p.Dv, term);
            message.Clear();
            for (var i = 0; i < N; i++)
            {
                var coefficient = Polynomial.Normalize(term[i] - accumulator[i]);
                message[i / 8] |= (byte)(Compress(coefficient, 1) << (i % 8));
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(accumulator));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(shat));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(term));
        }
    }

    private static void SampleMatrixEntry(ReadOnlySpan<byte> rho, int row, int column, Span<short> polynomial)
    {
        Span<byte> input = stackalloc byte[34];
        rho.CopyTo(input);
        input[32] = (byte)column;
        input[33] = (byte)row;

        // Sampling consumes a public seed. Extend the prefix if it has too few accepted candidates.
        Span<byte> firstBlocks = stackalloc byte[672];
        Keccak.Hash(input, 168, firstBlocks, 0x1F);
        if (TryRejectionSample(firstBlocks, polynomial))
        {
            return;
        }
        for (var length = 840; ; length += 168)
        {
            var bytes = new byte[length];
            Keccak.Hash(input, 168, bytes, 0x1F);
            if (TryRejectionSample(bytes, polynomial))
            {
                return;
            }
        }
    }

    private static bool TryRejectionSample(ReadOnlySpan<byte> bytes, Span<short> polynomial)
    {
        var pos = 0;
        for (var i = 0; i + 2 < bytes.Length && pos < polynomial.Length; i += 3)
        {
            DecodePair(bytes[i..], out var first, out var second);
            if (first < Q)
            {
                polynomial[pos++] = (short)first;
            }
            if (pos < polynomial.Length && second < Q)
            {
                polynomial[pos++] = (short)second;
            }
        }
        return pos == polynomial.Length;
    }

    private static void SamplePolyCbd(ReadOnlySpan<byte> seed, byte nonce, int eta, Span<short> polynomial)
    {
        Span<byte> input = stackalloc byte[33];
        Span<byte> prf = stackalloc byte[64 * eta];
        try
        {
            seed.CopyTo(input);
            input[32] = nonce;
            Keccak.Hash(input, 136, prf, 0x1F);
            var bitPos = 0;
            for (var i = 0; i < N; i++)
            {
                var a = 0;
                var b = 0;
                for (var j = 0; j < eta; j++)
                {
                    a += GetBit(prf, bitPos++);
                }
                for (var j = 0; j < eta; j++)
                {
                    b += GetBit(prf, bitPos++);
                }
                polynomial[i] = Polynomial.Normalize(a - b);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(prf);
        }
    }

    private static int GetBit(ReadOnlySpan<byte> bytes, int bitPos) => (bytes[bitPos / 8] >> (bitPos % 8)) & 1;

    private static void DecodePair(ReadOnlySpan<byte> bytes, out int first, out int second)
    {
        first = bytes[0] | ((bytes[1] & 0x0F) << 8);
        second = (bytes[1] >> 4) | (bytes[2] << 4);
    }

    internal static void PackPoly12(ReadOnlySpan<short> polynomial, Span<byte> bytes)
    {
        for (var i = 0; i < N / 2; i++)
        {
            var first = polynomial[2 * i];
            var second = polynomial[2 * i + 1];
            bytes[3 * i] = (byte)first;
            bytes[3 * i + 1] = (byte)((first >> 8) | (second << 4));
            bytes[3 * i + 2] = (byte)(second >> 4);
        }
    }

    internal static void UnpackPoly12(ReadOnlySpan<byte> bytes, Span<short> polynomial)
    {
        for (var i = 0; i < N / 2; i++)
        {
            DecodePair(bytes[(3 * i)..], out var first, out var second);
            polynomial[2 * i] = Polynomial.Normalize(first - Q);
            polynomial[2 * i + 1] = Polynomial.Normalize(second - Q);
        }
    }

    internal static int Compress(int coefficient, int width) =>
        (int)Polynomial.DivideByQ((uint)((coefficient << width) + Q / 2)) & ((1 << width) - 1);

    internal static int Decompress(int encoded, int width) =>
        (encoded * Q + (1 << (width - 1))) >> width;

    private static void PackCompressedPoly(ReadOnlySpan<short> polynomial, int width, Span<byte> bytes)
    {
        bytes.Clear();
        for (var i = 0; i < N; i++)
        {
            var value = Compress(polynomial[i], width);
            for (var bit = 0; bit < width; bit++)
            {
                var pos = i * width + bit;
                bytes[pos / 8] |= (byte)(((value >> bit) & 1) << (pos % 8));
            }
        }
    }

    private static void UnpackCompressedPoly(ReadOnlySpan<byte> bytes, int width, Span<short> polynomial)
    {
        for (var i = 0; i < N; i++)
        {
            var value = 0;
            for (var bit = 0; bit < width; bit++)
            {
                value |= GetBit(bytes, i * width + bit) << bit;
            }
            polynomial[i] = (short)Decompress(value, width);
        }
    }

    private static bool ShouldUseSimd() =>
        Vector.IsHardwareAccelerated && SimdExecutionMode != SimdMode.ForceDisabled;

    private sealed record Parameters(int K, int Eta1, int Eta2, int Du, int Dv);
}
