package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;

public final class Main {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final class CliOptions {
        String bundleDir;
        String noteFile;
        String witnessKeysDir;
        String policyFile;
        String trustKeysDir;
        boolean jsonOutput;
        boolean allowUnverified;
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--evidence-pack".equals(args[0])) {
            System.exit(EvidencePack.runCli(Arrays.copyOfRange(args, 1, args.length)));
            return;
        }
        CliOptions opts;
        try {
            opts = parseArgs(args);
        } catch (IllegalArgumentException e) {
            System.err.println("FAIL: " + e.getMessage());
            System.exit(Quorum.EXIT_USAGE);
            return;
        }

        Quorum.VerdictOutput out = run(opts);
        if (opts.jsonOutput) {
            System.out.println(MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(out));
        } else if (out.ok()) {
            System.out.println(out.message());
        } else {
            System.err.println("FAIL: " + out.message());
        }
        System.exit(out.exit_code());
    }

    private static CliOptions parseArgs(String[] args) {
        if (args.length == 0) {
            throw new IllegalArgumentException(
                "usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json] | verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]"
            );
        }
        CliOptions opts = new CliOptions();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("verify".equals(arg)) continue;
            switch (arg) {
                case "--policy" -> {
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--policy requires a file path");
                    opts.policyFile = args[++i];
                }
                case "--note" -> {
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--note requires a file path");
                    opts.noteFile = args[++i];
                }
                case "--witness-keys" -> {
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--witness-keys requires a directory path");
                    opts.witnessKeysDir = args[++i];
                }
                case "--trust-keys" -> {
                    if (i + 1 >= args.length) throw new IllegalArgumentException("--trust-keys requires a directory path");
                    opts.trustKeysDir = args[++i];
                }
                case "--allow-unverified" -> opts.allowUnverified = true;
                case "--json" -> opts.jsonOutput = true;
                default -> {
                    if (arg.startsWith("-")) throw new IllegalArgumentException("unknown flag: " + arg);
                    if (opts.bundleDir == null && opts.noteFile == null) opts.bundleDir = arg;
                    else if (opts.witnessKeysDir == null) opts.witnessKeysDir = arg;
                    else throw new IllegalArgumentException("unexpected positional argument: " + arg);
                }
            }
        }
        if (opts.bundleDir == null && opts.noteFile == null) {
            throw new IllegalArgumentException("must specify <bundle-dir> or --note <file>");
        }
        return opts;
    }

    public static Quorum.VerdictOutput run(CliOptions opts) {
        Policy policy = null;
        if (opts.policyFile != null) {
            try {
                policy = Policy.load(Path.of(opts.policyFile));
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "policy not readable: " + e.getMessage());
            } catch (Exception e) {
                return fail(Quorum.EXIT_FORMAT, "policy invalid: " + e.getMessage());
            }
        }

        byte[] rootBin = null;
        BigInteger treeSizeJson = null;
        BigInteger leafIndexJson = null;
        String noteText;

        if (opts.bundleDir != null) {
            Path bdir = Path.of(opts.bundleDir);
            try {
                JsonNode cp = MAPPER.readTree(Files.readString(bdir.resolve("checkpoint.json"), StandardCharsets.UTF_8));
                String rootHex = cp.get("root").asText();
                if (rootHex.length() != 64 || !rootHex.matches("^[0-9a-f]+$")) {
                    return fail(Quorum.EXIT_FORMAT, "checkpoint.json root must be 64 lowercase hex characters");
                }
                treeSizeJson = cp.get("tree_size").bigIntegerValue();
                leafIndexJson = cp.get("leaf_index").bigIntegerValue();
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, e.getMessage());
            } catch (Exception e) {
                return fail(Quorum.EXIT_FORMAT, e.getMessage());
            }

            try {
                rootBin = Files.readAllBytes(bdir.resolve("root.bin"));
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "root.bin not readable: " + e.getMessage());
            }
            if (rootBin.length != 32) {
                return fail(Quorum.EXIT_FORMAT, "root.bin must be exactly 32 bytes");
            }

            Path notePath = opts.noteFile != null ? Path.of(opts.noteFile) : bdir.resolve("checkpoint.note");
            try {
                noteText = Files.readString(notePath, StandardCharsets.UTF_8);
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "checkpoint.note not readable: " + e.getMessage());
            }
        } else {
            try {
                noteText = Files.readString(Path.of(opts.noteFile), StandardCharsets.UTF_8);
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "checkpoint.note not readable: " + e.getMessage());
            }
        }

        Parser.CheckpointNote note;
        try {
            note = Parser.parseNoteD2(noteText);
        } catch (Exception e) {
            return fail(Quorum.EXIT_FORMAT, e.getMessage());
        }

        if (note.isLegacy) {
            return new Quorum.VerdictOutput(false, "FAIL", Quorum.EXIT_QUORUM, note.origin, null, null, 0, 0, true, false,
                "legacy origin " + note.origin + " is not witnessed (D2 not applicable)");
        }

        Bundle.BundleVerification bundleRes = null;
        if (rootBin != null && treeSizeJson != null && leafIndexJson != null) {
            try {
                Quorum.verifyRootAgainstJson(note, rootBin, treeSizeJson);
            } catch (Exception e) {
                return fail(Quorum.EXIT_CRYPTO, e.getMessage());
            }
            try {
                Quorum.validateLeafIndex(leafIndexJson, treeSizeJson);
            } catch (Exception e) {
                return fail(Quorum.EXIT_FORMAT, e.getMessage());
            }
            Bundle.BundleCheckOutcome bOut = Bundle.verifyBundleArtifacts(Path.of(opts.bundleDir), leafIndexJson, treeSizeJson, note.root, policy == null ? null : policy.trustedReceiptKeys());
            if (bOut.error() != null) {
                return fail(bOut.exitCode(), bOut.error());
            }
            bundleRes = bOut.result();
        }

        boolean keysProvided = false;
        if (opts.witnessKeysDir != null) {
            try {
                Map<String, byte[]> keys = Policy.readWitnessKeysDir(Path.of(opts.witnessKeysDir));
                policy = Policy.mergeWitnessKeys(policy, keys);
                keysProvided = true;
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "witness-keys/ not readable: " + e.getMessage());
            }
        }
        if (opts.trustKeysDir != null) {
            try {
                Map<String, byte[]> keys = Policy.readWitnessKeysDir(Path.of(opts.trustKeysDir));
                policy = Policy.mergeWitnessKeys(policy, keys);
                keysProvided = true;
            } catch (IOException e) {
                return fail(Quorum.EXIT_READ, "trust-keys/ not readable: " + e.getMessage());
            }
        }
        if (policy != null) keysProvided = true;

        String[] lines = Parser.splitNoteLines(noteText);
        String[] sigLines = lines.length > 3 ? Arrays.copyOfRange(lines, 3, lines.length) : new String[0];
        try {
            Parser.processSignatures(note, sigLines, policy);
        } catch (Exception e) {
            return fail(Quorum.classifyError(e.getMessage()), e.getMessage());
        }

        Quorum.VerdictOutput v = Quorum.verify(note, policy, note.logSignatureVerified, keysProvided, opts.allowUnverified);
        if (bundleRes != null) {
            return new Quorum.VerdictOutput(
                v.ok(), v.status(), v.exit_code(), v.origin(), v.tree_size(), v.root(),
                v.cosignatures(), v.verified(), v.legacy(), v.log_verified(),
                bundleRes.merkleVerified(), bundleRes.receiptVerified(), bundleRes.tsaStatus(), v.message()
            );
        }
        return v;
    }

    private static Quorum.VerdictOutput fail(int code, String msg) {
        return new Quorum.VerdictOutput(false, "FAIL", code, null, null, null, 0, 0, false, false, msg);
    }
}
