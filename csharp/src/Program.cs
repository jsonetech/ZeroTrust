using System.Text.Json;
using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class CliOptions
{
    public string? BundleDir { get; set; }
    public string? NoteFile { get; set; }
    public string? WitnessKeysDir { get; set; }
    public string? PolicyFile { get; set; }
    public string? TrustKeysDir { get; set; }
    public bool JsonOutput { get; set; }
    public bool AllowUnverified { get; set; }
}

internal sealed class CheckpointJson
{
    [JsonPropertyName("root")]
    public string Root { get; set; } = "";

    [JsonPropertyName("tree_size")]
    public ulong TreeSize { get; set; }

    [JsonPropertyName("leaf_index")]
    public ulong LeafIndex { get; set; }
}

public static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--evidence-pack")
            return EvidencePack.RunCli(args[1..]);

        CliOptions opts;
        try
        {
            opts = ParseArgs(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex.Message}");
            return Quorum.ExitUsage;
        }

        var output = Run(opts);
        if (opts.JsonOutput)
        {
            Console.WriteLine(JsonSerializer.Serialize(output, JsonOpts));
        }
        else if (output.Ok)
        {
            Console.WriteLine(output.Message);
        }
        else
        {
            Console.Error.WriteLine($"FAIL: {output.Message}");
        }
        return output.ExitCode;
    }

    public static CliOptions ParseArgs(string[] args)
    {
        if (args.Length == 0)
            throw new ArgumentException("usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json] | verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]");

        var opts = new CliOptions();
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg == "verify") continue;
            if (arg == "--policy")
            {
                if (i + 1 >= args.Length) throw new ArgumentException("--policy requires a file path");
                opts.PolicyFile = args[++i];
            }
            else if (arg == "--note")
            {
                if (i + 1 >= args.Length) throw new ArgumentException("--note requires a file path");
                opts.NoteFile = args[++i];
            }
            else if (arg == "--witness-keys")
            {
                if (i + 1 >= args.Length) throw new ArgumentException("--witness-keys requires a directory path");
                opts.WitnessKeysDir = args[++i];
            }
            else if (arg == "--trust-keys")
            {
                if (i + 1 >= args.Length) throw new ArgumentException("--trust-keys requires a directory path");
                opts.TrustKeysDir = args[++i];
            }
            else if (arg == "--allow-unverified")
            {
                opts.AllowUnverified = true;
            }
            else if (arg == "--json")
            {
                opts.JsonOutput = true;
            }
            else if (arg.StartsWith('-'))
            {
                throw new ArgumentException($"unknown flag: {arg}");
            }
            else if (opts.BundleDir is null && opts.NoteFile is null)
            {
                opts.BundleDir = arg;
            }
            else if (opts.WitnessKeysDir is null)
            {
                opts.WitnessKeysDir = arg;
            }
            else
            {
                throw new ArgumentException($"unexpected positional argument: {arg}");
            }
        }

        if (opts.BundleDir is null && opts.NoteFile is null)
            throw new ArgumentException("must specify <bundle-dir> or --note <file>");
        return opts;
    }

    public static VerdictOutput Run(CliOptions opts)
    {
        Policy? policy = null;
        if (opts.PolicyFile is not null)
        {
            try
            {
                policy = PolicyLoader.Load(opts.PolicyFile);
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"policy not readable: {ex.Message}");
            }
            catch (Exception ex)
            {
                return Fail(Quorum.ExitFormat, $"policy invalid: {ex.Message}");
            }
        }

        byte[]? rootBin = null;
        ulong? treeSizeJson = null;
        ulong? leafIndexJson = null;
        string noteText;

        if (opts.BundleDir is not null)
        {
            try
            {
                var cpRaw = File.ReadAllText(Path.Combine(opts.BundleDir, "checkpoint.json"));
                var cp = JsonSerializer.Deserialize<CheckpointJson>(cpRaw)
                    ?? throw new FormatException("checkpoint.json is empty");
                if (cp.Root.Length != 64 || !cp.Root.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
                    return Fail(Quorum.ExitFormat, "checkpoint.json root must be 64 lowercase hex characters");
                treeSizeJson = cp.TreeSize;
                leafIndexJson = cp.LeafIndex;
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, ex.Message);
            }
            catch (Exception ex)
            {
                return Fail(Quorum.ExitFormat, ex.Message);
            }

            try
            {
                rootBin = File.ReadAllBytes(Path.Combine(opts.BundleDir, "root.bin"));
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"root.bin not readable: {ex.Message}");
            }
            if (rootBin.Length != 32)
                return Fail(Quorum.ExitFormat, "root.bin must be exactly 32 bytes");

            var notePath = opts.NoteFile ?? Path.Combine(opts.BundleDir, "checkpoint.note");
            try
            {
                noteText = File.ReadAllText(notePath);
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"checkpoint.note not readable: {ex.Message}");
            }
        }
        else
        {
            try
            {
                noteText = File.ReadAllText(opts.NoteFile!);
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"checkpoint.note not readable: {ex.Message}");
            }
        }

        CheckpointNote note;
        try
        {
            note = Parser.ParseNoteD2(noteText);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitFormat, ex.Message);
        }

        if (note.IsLegacy)
        {
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = Quorum.ExitQuorum,
                Origin = note.Origin,
                Legacy = true,
                Message = $"legacy origin {note.Origin} is not witnessed (D2 not applicable)"
            };
        }

        BundleVerification? bundleRes = null;
        if (rootBin is not null && treeSizeJson.HasValue && leafIndexJson.HasValue)
        {
            try
            {
                Quorum.VerifyRootAgainstJson(note, rootBin, treeSizeJson.Value);
            }
            catch (Exception ex)
            {
                return Fail(Quorum.ExitCrypto, ex.Message);
            }
            try
            {
                Quorum.ValidateLeafIndex(leafIndexJson.Value, treeSizeJson.Value);
            }
            catch (Exception ex)
            {
                return Fail(Quorum.ExitFormat, ex.Message);
            }
            var (bRes, bCode, bErr) = Bundle.VerifyBundleArtifacts(opts.BundleDir!, leafIndexJson.Value, treeSizeJson.Value, note.Root, policy?.TrustedReceiptKeys());
            if (bErr is not null)
                return Fail(bCode, bErr);
            bundleRes = bRes;
        }

        var keysProvided = false;
        if (opts.WitnessKeysDir is not null)
        {
            try
            {
                var witnessKeys = PolicyLoader.ReadWitnessKeysDir(opts.WitnessKeysDir);
                policy = PolicyLoader.MergeWitnessKeys(policy, witnessKeys);
                keysProvided = true;
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"witness-keys/ not readable: {ex.Message}");
            }
        }
        if (opts.TrustKeysDir is not null)
        {
            try
            {
                var trustKeys = PolicyLoader.ReadWitnessKeysDir(opts.TrustKeysDir);
                policy = PolicyLoader.MergeWitnessKeys(policy, trustKeys);
                keysProvided = true;
            }
            catch (IOException ex)
            {
                return Fail(Quorum.ExitRead, $"trust-keys/ not readable: {ex.Message}");
            }
        }
        if (policy is not null) keysProvided = true;

        var lines = Parser.SplitNoteLines(noteText);
        var sigLines = lines.Length > 3 ? lines[3..] : [];
        try
        {
            Parser.ProcessSignatures(note, sigLines, policy);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ClassifyError(ex.Message), ex.Message);
        }

        var verdict = Quorum.Verify(note, policy, note.LogSignatureVerified, keysProvided, opts.AllowUnverified);
        if (bundleRes is not null)
        {
            verdict.MerkleVerified = bundleRes.MerkleVerified;
            verdict.ReceiptVerified = bundleRes.ReceiptVerified;
            verdict.TsaStatus = bundleRes.TsaStatus;
        }
        return verdict;
    }

    private static VerdictOutput Fail(int code, string msg) => new()
    {
        Ok = false,
        Status = "FAIL",
        ExitCode = code,
        Message = msg
    };
}
