import D2Note
import Foundation

func failVerdict(_ code: Int, _ msg: String) -> VerdictOutput {
    VerdictOutput(ok: false, status: "FAIL", exit_code: code, origin: nil, tree_size: nil, root: nil, cosignatures: 0, verified: 0, legacy: false, log_verified: false, message: msg)
}

let args = Array(CommandLine.arguments.dropFirst())
if args.first == "--evidence-pack" {
    let rest = Array(args.dropFirst())
    let jsonOut = rest.contains("--json")
    let allowUnverified = rest.contains("--allow-unverified")
    var policyFile: String? = nil
    var trustKeysDir: String? = nil
    var path: String? = nil
    var i = 0
    while i < rest.count {
        let arg = rest[i]
        if arg == "--policy", i + 1 < rest.count { i += 1; policyFile = rest[i] }
        else if arg == "--trust-keys", i + 1 < rest.count { i += 1; trustKeysDir = rest[i] }
        else if arg != "--json" && arg != "--allow-unverified" && !arg.hasPrefix("-") {
            path = (path == nil) ? arg : path
        }
        i += 1
    }
    guard let p = path else {
        FileHandle.standardError.write(Data("usage: verify-d2 --evidence-pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]\n".utf8))
        exit(Int32(D2NoteQuorum.exitUsage))
    }
    let data: Data
    do { data = try Data(contentsOf: URL(fileURLWithPath: p)) } catch {
        FileHandle.standardError.write(Data("FAIL: read manifest: \(error.localizedDescription)\n".utf8))
        exit(Int32(D2NoteQuorum.exitRead))
    }
    let pd: EvidencePack.ParsedDocument
    do { pd = try EvidencePack.parseDocument(data) } catch {
        FileHandle.standardError.write(Data("FAIL: \(error.localizedDescription)\n".utf8))
        exit(Int32(D2NoteQuorum.exitFormat))
    }
    var policy: Policy?
    if let policyFile {
        do {
            let polData = try Data(contentsOf: URL(fileURLWithPath: policyFile))
            policy = try Policy.parseJSON(data: polData)
        } catch {
            FileHandle.standardError.write(Data("FAIL: policy invalid: \(error.localizedDescription)\n".utf8))
            exit(Int32(D2NoteQuorum.exitFormat))
        }
    }
    if let trustKeysDir {
        do {
            let keys = try Policy.readWitnessKeysDir(trustKeysDir)
            policy = Policy.mergeWitnessKeys(policy, keys)
        } catch {
            FileHandle.standardError.write(Data("FAIL: trust-keys/ not readable: \(error.localizedDescription)\n".utf8))
            exit(Int32(D2NoteQuorum.exitRead))
        }
    }
    let trustedKeys = policy?.trustedReceiptKeys() ?? []
    let fm = FileManager.default
    let isDir = fm.fileExists(atPath: p) && (try? URL(fileURLWithPath: p).resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true
    if isDir {
        for name in ["manifest.json", "evidence-pack.json"] {
            let cand = (p as NSString).appendingPathComponent(name)
            if fm.fileExists(atPath: cand), let d = try? Data(contentsOf: URL(fileURLWithPath: cand)) {
                if let reparsed = try? EvidencePack.parseDocument(d) { pd = reparsed }
                break
            }
        }
        let sealCand = (p as NSString).appendingPathComponent("retentionSeal.json")
        if fm.fileExists(atPath: sealCand), let d = try? Data(contentsOf: URL(fileURLWithPath: sealCand)),
           let obj = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            pd = EvidencePack.ParsedDocument(manifest: pd.manifest, seal: obj, manifestCanon: pd.manifestCanon)
        }
    }
    let v = EvidencePack.verifyEvidencePackStrict(pd.manifest, pd.seal, pd.manifestCanon, trustedKeys, allowUnverified)
    if jsonOut {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let encoded = try? enc.encode(v), let s = String(data: encoded, encoding: .utf8) {
            print(s)
        }
    } else if v.ok {
        print("OK: \(v.systemId)@\(v.systemVersion) (\(v.complianceCount) articles, \(v.envelopeCount) envelopes, \(v.testReportCount) reports, \(v.outOfEnvelopeCount) drift warnings)")
    } else {
        FileHandle.standardError.write(Data("FAIL: \(v.errors.joined(separator: "; "))\n".utf8))
    }
    exit(v.ok ? 0 : Int32(v.exitCode))
}
if args.isEmpty {
    FileHandle.standardError.write(Data("FAIL: usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--json] | verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--json]\n".utf8))
    exit(Int32(D2NoteQuorum.exitUsage))
}

var bundleDir: String?
var noteFile: String?
var witnessKeysDir: String?
var trustKeysDir: String?
var policyFile: String?
var jsonOutput = false
var allowUnverified = false

var i = 0
while i < args.count {
    let arg = args[i]
    if arg == "verify" { i += 1; continue }
    if arg == "--policy" {
        guard i + 1 < args.count else {
            FileHandle.standardError.write(Data("FAIL: --policy requires a file path\n".utf8))
            exit(Int32(D2NoteQuorum.exitUsage))
        }
        i += 1; policyFile = args[i]
    } else if arg == "--note" {
        guard i + 1 < args.count else {
            FileHandle.standardError.write(Data("FAIL: --note requires a file path\n".utf8))
            exit(Int32(D2NoteQuorum.exitUsage))
        }
        i += 1; noteFile = args[i]
    } else if arg == "--witness-keys" {
        guard i + 1 < args.count else {
            FileHandle.standardError.write(Data("FAIL: --witness-keys requires a directory path\n".utf8))
            exit(Int32(D2NoteQuorum.exitUsage))
        }
        i += 1; witnessKeysDir = args[i]
    } else if arg == "--trust-keys" {
        guard i + 1 < args.count else {
            FileHandle.standardError.write(Data("FAIL: --trust-keys requires a directory path\n".utf8))
            exit(Int32(D2NoteQuorum.exitUsage))
        }
        i += 1; trustKeysDir = args[i]
    } else if arg == "--allow-unverified" {
        allowUnverified = true
    } else if arg == "--json" {
        jsonOutput = true
    } else if arg.hasPrefix("-") {
        FileHandle.standardError.write(Data("FAIL: unknown flag: \(arg)\n".utf8))
        exit(Int32(D2NoteQuorum.exitUsage))
    } else if bundleDir == nil && noteFile == nil {
        bundleDir = arg
    } else if witnessKeysDir == nil {
        witnessKeysDir = arg
    } else {
        FileHandle.standardError.write(Data("FAIL: unexpected positional argument: \(arg)\n".utf8))
        exit(Int32(D2NoteQuorum.exitUsage))
    }
    i += 1
}

var policy: Policy?
if let policyFile {
    let data: Data
    do {
        data = try Data(contentsOf: URL(fileURLWithPath: policyFile))
    } catch {
        emit(failVerdict(D2NoteQuorum.exitRead, "policy not readable: \(error.localizedDescription)"))
    }
    do {
        policy = try Policy.parseJSON(data)
    } catch {
        emit(failVerdict(D2NoteQuorum.exitFormat, "policy invalid: \(error.localizedDescription)"))
    }
}

func emit(_ v: VerdictOutput) -> Never {
    if jsonOutput {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(v), let s = String(data: data, encoding: .utf8) {
            print(s)
        }
    } else if v.ok {
        print(v.message)
    } else {
        FileHandle.standardError.write(Data("FAIL: \(v.message)\n".utf8))
    }
    exit(Int32(v.exit_code))
}

var rootBin: [UInt8]?
var treeSizeJson: UInt64?
var leafIndexJson: UInt64?
let notePath: String

if let bundleDir {
    let cpPath = (bundleDir as NSString).appendingPathComponent("checkpoint.json")
    guard let cpData = try? Data(contentsOf: URL(fileURLWithPath: cpPath)) else {
        emit(failVerdict(D2NoteQuorum.exitRead, "checkpoint.json not readable"))
    }
    guard let cpObj = try? JSONSerialization.jsonObject(with: cpData) as? [String: Any],
          let rootHex = cpObj["root"] as? String,
          rootHex.count == 64,
          rootHex.unicodeScalars.allSatisfy({ ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102) }),
          let ts = cpObj["tree_size"] as? UInt64,
          let li = cpObj["leaf_index"] as? UInt64 else {
        emit(failVerdict(D2NoteQuorum.exitFormat, "checkpoint.json invalid fields"))
    }
    treeSizeJson = ts
    leafIndexJson = li

    let rbPath = (bundleDir as NSString).appendingPathComponent("root.bin")
    guard let rbData = try? Data(contentsOf: URL(fileURLWithPath: rbPath)) else {
        emit(failVerdict(D2NoteQuorum.exitRead, "root.bin not readable"))
    }
    guard rbData.count == 32 else {
        emit(failVerdict(D2NoteQuorum.exitFormat, "root.bin must be exactly 32 bytes"))
    }
    rootBin = [UInt8](rbData)
    notePath = noteFile ?? (bundleDir as NSString).appendingPathComponent("checkpoint.note")
} else if let nf = noteFile {
    notePath = nf
} else {
    emit(failVerdict(D2NoteQuorum.exitUsage, "must specify <bundle-dir> or --note <file>"))
}

guard let noteText = try? String(contentsOfFile: notePath, encoding: .utf8) else {
    emit(failVerdict(D2NoteQuorum.exitRead, "checkpoint.note not readable"))
}

let note: CheckpointNote
do {
    note = try D2NoteParser.parseNoteD2(noteText)
} catch {
    emit(failVerdict(D2NoteQuorum.exitFormat, error.localizedDescription))
}

if note.isLegacy {
    emit(VerdictOutput(ok: false, status: "FAIL", exit_code: D2NoteQuorum.exitQuorum, origin: note.origin, tree_size: nil, root: nil, cosignatures: 0, verified: 0, legacy: true, log_verified: false, message: "legacy origin \(note.origin) is not witnessed (D2 not applicable)"))
}

var bundleRes: BundleVerification?
if let rootBin, let ts = treeSizeJson, let li = leafIndexJson, let bDir = bundleDir {
    if note.root != rootBin {
        emit(failVerdict(D2NoteQuorum.exitCrypto, "checkpoint.note root differs from root.bin"))
    }
    if note.treeSize != ts {
        emit(failVerdict(D2NoteQuorum.exitCrypto, "checkpoint.note tree_size \(note.treeSize) differs from checkpoint.json \(ts)"))
    }
    if li >= ts {
        emit(failVerdict(D2NoteQuorum.exitFormat, "checkpoint.json leaf_index \(li) must be less than tree_size \(ts)"))
    }
    let check = D2NoteBundle.verifyBundleArtifacts(bundleDir: bDir, leafIndex: li, treeSize: ts, root: note.root, trustedKeys: policy?.trustedReceiptKeys() ?? [])
    if let err = check.error {
        emit(failVerdict(check.exitCode, err))
    }
    bundleRes = check.result
}

var keysProvided = (policy != nil)
if let witnessKeysDir {
    do {
        let keys = try Policy.readWitnessKeysDir(witnessKeysDir)
        policy = Policy.mergeWitnessKeys(policy, keys)
        keysProvided = true
    } catch {
        emit(failVerdict(D2NoteQuorum.exitRead, "witness-keys/ not readable: \(error.localizedDescription)"))
    }
}
if let trustKeysDir {
    do {
        let keys = try Policy.readWitnessKeysDir(trustKeysDir)
        policy = Policy.mergeWitnessKeys(policy, keys)
        keysProvided = true
    } catch {
        emit(failVerdict(D2NoteQuorum.exitRead, "trust-keys/ not readable: \(error.localizedDescription)"))
    }
}

let lines = D2NoteParser.splitNoteLines(noteText)
let sigLines = lines.count > 3 ? Array(lines[3...]) : []
do {
    try D2NoteParser.processSignatures(note: note, sigLines: sigLines, policy: policy)
} catch {
    emit(failVerdict(D2NoteQuorum.classifyError(error.localizedDescription), error.localizedDescription))
}

let verdict = D2NoteQuorum.verify(note: note, policy: policy, logSignatureVerified: note.logSignatureVerified, keysProvided: keysProvided, allowUnverified: allowUnverified)
if let bundleRes {
    emit(VerdictOutput(
        ok: verdict.ok, status: verdict.status, exit_code: verdict.exit_code,
        origin: verdict.origin, tree_size: verdict.tree_size, root: verdict.root,
        cosignatures: verdict.cosignatures, verified: verdict.verified,
        legacy: verdict.legacy, log_verified: verdict.log_verified,
        merkle_verified: bundleRes.merkleVerified, receipt_verified: bundleRes.receiptVerified,
        tsa_status: bundleRes.tsaStatus, message: verdict.message
    ))
}
emit(verdict)
