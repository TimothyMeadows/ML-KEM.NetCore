using System.Text.Json;
using PinnedMemory;

namespace MLKEM.NetCore.Tests;

public class SecretCleanupTests
{
    public static IEnumerable<object[]> HashCases()
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(
            Path.Combine(AppContext.BaseDirectory, "TestVectors", "keccak.json")));
        foreach (var vector in document.RootElement.EnumerateArray())
        {
            var length = vector.GetProperty("length").GetInt32();
            yield return new object[] { "sha3_256", length, 136, 0x06, vector.GetProperty("sha3_256").GetString()! };
            yield return new object[] { "sha3_512", length, 72, 0x06, vector.GetProperty("sha3_512").GetString()! };
            yield return new object[] { "shake_128", length, 168, 0x1F, vector.GetProperty("shake_128").GetString()! };
            yield return new object[] { "shake_256", length, 136, 0x1F, vector.GetProperty("shake_256").GetString()! };
        }
    }

    [Theory]
    [MemberData(nameof(HashCases))]
    public void HashOutputMatchesIndependentFixtureAndScratchIsWiped(string algorithm, int length, int rate,
        int suffix, string expectedHex)
    {
        var input = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        var expected = Convert.FromHexString(expectedHex);
        var actual = new byte[expected.Length];
        var workspace = Enumerable.Repeat(ulong.MaxValue, 60).ToArray();
        var block = Enumerable.Repeat(byte.MaxValue, 200).ToArray();
        Keccak.Hash(input, rate, actual, (byte)suffix, workspace, block);

        Assert.True(expected.AsSpan().SequenceEqual(actual), $"{algorithm} failed for {length} input bytes.");
        Assert.All(workspace, lane => Assert.Equal(0UL, lane));
        Assert.All(block, value => Assert.Equal(0, value));
    }

    [Fact]
    public void KeccakClearsWorkspaceWhenPaddingFailsAfterAbsorption()
    {
        // Supply a deliberately short padding scratch buffer to the internal overload.
        // The full input block is absorbed and permuted before padding fails.
        var input = Enumerable.Repeat((byte)0xF3, 136).ToArray();
        var workspace = Enumerable.Repeat(ulong.MaxValue, 60).ToArray();
        var block = new byte[] { 0xFF };
        Assert.Throws<IndexOutOfRangeException>(() => Keccak.Hash(input, 136, new byte[32], 0x06, workspace, block));
        Assert.All(workspace, lane => Assert.Equal(0UL, lane));
        Assert.All(block, value => Assert.Equal(0, value));
    }

    public enum Operation { KeyGeneration, Encapsulation, Decapsulation }

    [Theory]
    [InlineData(Operation.KeyGeneration, false)]
    [InlineData(Operation.Encapsulation, false)]
    [InlineData(Operation.Decapsulation, false)]
    [InlineData(Operation.KeyGeneration, true)]
    [InlineData(Operation.Encapsulation, true)]
    [InlineData(Operation.Decapsulation, true)]
    public void OwnedPinSourceIsClearedOnSuccessAndFailure(Operation operation, bool fail)
    {
        var (dk, ciphertext, _) = Fips203VectorTests.ValidDecapsulation(MLKemParameterSet.MLKem768);
        var ek = dk.AsSpan(1152, 1184).ToArray();
        byte[]? retained = null;
        byte[]? expected = null;
        var fault = new InvalidOperationException("Injected output pin failure");
        var kem = new MLKem(MLKemParameterSet.MLKem768, source =>
        {
            retained = source;
            Assert.Contains(source, value => value != 0);
            if (fail)
            {
                throw fault;
            }
            expected = source.ToArray(); // These are deterministic public test fixtures.
            return new PinnedMemory<byte>(source, zero: false, locked: true);
        });

        PinnedMemory<byte> Run() => operation switch
        {
            Operation.KeyGeneration => kem.GenerateKeyPair(new byte[32], new byte[32]).SecretKey,
            Operation.Encapsulation => kem.EncapsulateDeterministic(ek, new byte[32]).SharedSecret,
            Operation.Decapsulation => kem.Decapsulate(dk, ciphertext),
            _ => throw new ArgumentOutOfRangeException(nameof(operation))
        };

        if (fail)
        {
            Assert.Same(fault, Assert.Throws<InvalidOperationException>(() => { using var result = Run(); }));
        }
        else
        {
            byte[] pinnedBacking;
            using (var result = Run())
            {
                Assert.NotNull(expected);
                pinnedBacking = result.Read();
                Assert.True(expected.AsSpan().SequenceEqual(pinnedBacking.AsSpan(0, expected!.Length)));
            }
            Assert.All(pinnedBacking.Take(expected!.Length), value => Assert.Equal(0, value));
        }

        Assert.NotNull(retained);
        Assert.All(retained!, value => Assert.Equal(0, value));
    }
}
