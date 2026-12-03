using System.Security.Cryptography;
using System.Text.Json;

namespace MLKEM.NetCore.Tests;

public class Fips203VectorTests
{
    private static readonly JsonElement KeyGenGroups = Load("keygen.json",
        "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713");
    private static readonly JsonElement KemGroups = Load("encapdecap.json",
        "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055");

    private static JsonElement Load(string name, string sha256)
    {
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "TestVectors", name));
        Assert.Equal(sha256, Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
        using var document = JsonDocument.Parse(bytes);
        return document.RootElement.GetProperty("testGroups").Clone();
    }

    public static IEnumerable<object[]> KeyGenCases() => Cases(KeyGenGroups, _ => true);
    public static IEnumerable<object[]> EncapsulationCases() =>
        Cases(KemGroups, group => Function(group) == "encapsulation");
    public static IEnumerable<object[]> DecapsulationCases() =>
        Cases(KemGroups, group => Function(group) == "decapsulation");
    public static IEnumerable<object[]> KeyCheckCases() =>
        Cases(KemGroups, group => Function(group).EndsWith("KeyCheck", StringComparison.Ordinal));

    private static IEnumerable<object[]> Cases(JsonElement groups, Func<JsonElement, bool> include)
    {
        foreach (var group in groups.EnumerateArray().Where(include))
        {
            var set = group.GetProperty("parameterSet").GetString() switch
            {
                "ML-KEM-512" => MLKemParameterSet.MLKem512,
                "ML-KEM-768" => MLKemParameterSet.MLKem768,
                "ML-KEM-1024" => MLKemParameterSet.MLKem1024,
                _ => throw new InvalidDataException("Unknown vector parameter set.")
            };
            foreach (var test in group.GetProperty("tests").EnumerateArray())
            {
                yield return new object[] { set, group.GetProperty("tgId").GetInt32(),
                    test.GetProperty("tcId").GetInt32() };
            }
        }
    }

    internal static (byte[] Key, byte[] Ciphertext, byte[] Secret) ValidDecapsulation(MLKemParameterSet set)
    {
        var group = Group(KemGroups, 4 + (int)set);
        var test = group.GetProperty("tests").EnumerateArray()
            .First(test => test.GetProperty("testPassed").GetBoolean());
        return (Hex(test, "dk"), Hex(test, "c"), Hex(test, "k"));
    }

    private static string Function(JsonElement group) => group.GetProperty("function").GetString()!;
    private static JsonElement Group(JsonElement groups, int id) =>
        groups.EnumerateArray().Single(group => group.GetProperty("tgId").GetInt32() == id);
    private static JsonElement Test(JsonElement group, int id) =>
        group.GetProperty("tests").EnumerateArray().Single(test => test.GetProperty("tcId").GetInt32() == id);
    private static byte[] Hex(JsonElement test, string key) => Convert.FromHexString(test.GetProperty(key).GetString()!);

    [Theory]
    [MemberData(nameof(KeyGenCases))]
    public void KeyGeneration(MLKemParameterSet set, int groupId, int tcId)
    {
        var kem = new MLKem(set);
        var test = Test(Group(KeyGenGroups, groupId), tcId);
        var generated = kem.GenerateKeyPair(Hex(test, "d"), Hex(test, "z"));
        using var dk = generated.SecretKey;
        var ekMatches = generated.PublicKey.AsSpan().SequenceEqual(Hex(test, "ek"));
        var dkMatches = dk.Read().AsSpan(0, kem.SecretKeyBytes).SequenceEqual(Hex(test, "dk"));
        Assert.True(ekMatches && dkMatches, $"ek match: {ekMatches}; dk match: {dkMatches}");
    }

    [Theory]
    [MemberData(nameof(EncapsulationCases))]
    public void Encapsulation(MLKemParameterSet set, int groupId, int tcId)
    {
        var kem = new MLKem(set);
        var test = Test(Group(KemGroups, groupId), tcId);
        var result = kem.EncapsulateDeterministic(Hex(test, "ek"), Hex(test, "m"));
        using var secret = result.SharedSecret;
        var ciphertextMatches = result.CipherText.AsSpan().SequenceEqual(Hex(test, "c"));
        var keyMatches = secret.Read().AsSpan(0, kem.SharedSecretBytes).SequenceEqual(Hex(test, "k"));
        Assert.True(ciphertextMatches && keyMatches, $"ciphertext match: {ciphertextMatches}; K match: {keyMatches}");
    }

    [Theory]
    [MemberData(nameof(DecapsulationCases))]
    public void Decapsulation(MLKemParameterSet set, int groupId, int tcId)
    {
        var kem = new MLKem(set);
        var test = Test(Group(KemGroups, groupId), tcId);
        using var secret = kem.Decapsulate(Hex(test, "dk"), Hex(test, "c"));
        Assert.Equal(Hex(test, "k"), secret.Read().AsSpan(0, kem.SharedSecretBytes).ToArray());
    }

    [Theory]
    [MemberData(nameof(KeyCheckCases))]
    public void KeyValidation(MLKemParameterSet set, int groupId, int tcId)
    {
        var kem = new MLKem(set);
        var group = Group(KemGroups, groupId);
        var test = Test(group, tcId);
        var encapsulation = Function(group) == "encapsulationKeyCheck";
        var key = Hex(test, encapsulation ? "ek" : "dk");
        void UseKey()
        {
            using var secret = encapsulation
                ? kem.EncapsulateDeterministic(key, new byte[32]).SharedSecret
                : kem.Decapsulate(key, new byte[kem.CipherTextBytes]);
        }

        if (test.GetProperty("testPassed").GetBoolean())
        {
            UseKey();
        }
        else
        {
            Assert.Throws<ArgumentException>(UseKey);
        }
    }
}
