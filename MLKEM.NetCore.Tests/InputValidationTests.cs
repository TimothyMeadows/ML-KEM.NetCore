namespace MLKEM.NetCore.Tests;

public class InputValidationTests
{
    [Theory]
    [InlineData(MLKemParameterSet.MLKem512, 0)]
    [InlineData(MLKemParameterSet.MLKem768, 768)]
    [InlineData(MLKemParameterSet.MLKem1024, 1856)]
    public void EveryCiphertextByteSelectsExactRejectionKey(MLKemParameterSet set, int firstMutation)
    {
        var kem = new MLKem(set);
        var (key, ciphertext, _) = Fips203VectorTests.ValidDecapsulation(set);
        var expectations = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "TestVectors", "rejection.bin"));
        Assert.Equal(3424 * 32, expectations.Length);
        for (var i = 0; i < ciphertext.Length; i++)
        {
            ciphertext[i] ^= 1;
            using var rejected = kem.Decapsulate(key, ciphertext);
            var expected = expectations.AsSpan((firstMutation + i) * 32, 32);
            Assert.True(expected.SequenceEqual(rejected.Read().AsSpan(0, 32)), $"Incorrect rejection at byte {i}.");
            if (i == ciphertext.Length - 1)
            {
                using var repeated = kem.Decapsulate(key, ciphertext);
                Assert.True(expected.SequenceEqual(repeated.Read().AsSpan(0, 32)));
            }
            ciphertext[i] ^= 1;
        }
    }

    [Theory]
    [InlineData(MLKemParameterSet.MLKem512)]
    [InlineData(MLKemParameterSet.MLKem768)]
    [InlineData(MLKemParameterSet.MLKem1024)]
    public void CanonicalPublicCoefficientBoundaries(MLKemParameterSet set)
    {
        var kem = new MLKem(set);
        var ek = new byte[kem.PublicKeyBytes];
        var message = new byte[32];
        foreach (var offset in new[] { 0, ek.Length - 32 - 3 })
        {
            foreach (var first in new[] { true, false })
            {
                foreach (var coefficient in new[] { 3328, 3329, 4095 })
                {
                    ek.AsSpan().Clear();
                    if (first)
                    {
                        ek[offset] = (byte)coefficient;
                        ek[offset + 1] = (byte)(coefficient >> 8);
                    }
                    else
                    {
                        ek[offset + 1] = (byte)(coefficient << 4);
                        ek[offset + 2] = (byte)(coefficient >> 4);
                    }

                    if (coefficient == 3328)
                    {
                        using var result = kem.EncapsulateDeterministic(ek, message).SharedSecret;
                    }
                    else
                    {
                        Assert.Throws<ArgumentException>("publicKey", () => kem.EncapsulateDeterministic(ek, message));
                    }
                }
            }
        }

        // The matrix seed occupies the final 32 bytes and can contain any byte value.
        ek.AsSpan().Clear();
        ek.AsSpan(^32..).Fill(0xFF);
        using var accepted = kem.EncapsulateDeterministic(ek, message).SharedSecret;
    }

    [Theory]
    [InlineData(MLKemParameterSet.MLKem512)]
    [InlineData(MLKemParameterSet.MLKem768)]
    [InlineData(MLKemParameterSet.MLKem1024)]
    public void EveryEmbeddedHashByteIsChecked(MLKemParameterSet set)
    {
        var kem = new MLKem(set);
        var (key, ciphertext, _) = Fips203VectorTests.ValidDecapsulation(set);
        for (var i = key.Length - 64; i < key.Length - 32; i++)
        {
            key[i] ^= 1;
            Assert.Throws<ArgumentException>("secretKey", () => kem.Decapsulate(key, ciphertext));
            key[i] ^= 1;
        }

        ciphertext[^1] ^= 1;
        using var rejection = kem.Decapsulate(key, ciphertext);
    }

    [Theory]
    [InlineData(MLKemParameterSet.MLKem512)]
    [InlineData(MLKemParameterSet.MLKem768)]
    [InlineData(MLKemParameterSet.MLKem1024)]
    public void InvalidLengthsHaveDistinctArgumentNames(MLKemParameterSet set)
    {
        var kem = new MLKem(set);
        var (key, ciphertext, _) = Fips203VectorTests.ValidDecapsulation(set);
        var ek = new byte[kem.PublicKeyBytes];
        var seed = new byte[32];
        foreach (var delta in new[] { -1, 1 })
        {
            Assert.Throws<ArgumentException>("secretKey", () => kem.Decapsulate(new byte[key.Length + delta], ciphertext));
            Assert.Throws<ArgumentException>("cipherText", () => kem.Decapsulate(key, new byte[ciphertext.Length + delta]));
            Assert.Throws<ArgumentException>("publicKey", () => kem.Encapsulate(new byte[ek.Length + delta]));
            Assert.Throws<ArgumentException>("m", () => kem.EncapsulateDeterministic(ek, new byte[32 + delta]));
            Assert.Throws<ArgumentException>("d", () => kem.GenerateKeyPair(new byte[32 + delta], seed));
            Assert.Throws<ArgumentException>("z", () => kem.GenerateKeyPair(seed, new byte[32 + delta]));
        }
        Assert.Throws<ArgumentException>("secretKey", () => kem.Decapsulate([], ciphertext));
        Assert.Throws<ArgumentException>("cipherText", () => kem.Decapsulate(key, []));
        Assert.Throws<ArgumentException>("publicKey", () => kem.Encapsulate([]));
        Assert.Throws<ArgumentException>("m", () => kem.EncapsulateDeterministic(ek, []));
        Assert.Throws<ArgumentException>("d", () => kem.GenerateKeyPair([], seed));
        Assert.Throws<ArgumentException>("z", () => kem.GenerateKeyPair(seed, []));
        Assert.Throws<ArgumentOutOfRangeException>("parameterSet", () => new MLKem((MLKemParameterSet)(-1)));
    }
}
