import D2Note
import Foundation
import XCTest

final class D2NoteTests: XCTestCase {
    private func loadManifest() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("../testdata/vectors/manifest.json")
            .standardizedFileURL
        let data = try Data(contentsOf: url)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    func testKeyIdAndBase64C2SPMatch() throws {
        let manifest = try loadManifest()
        let keys = manifest["keys"] as! [String: Any]
        let mlPub = try D2NoteCrypto.decodeWitnessPublicKey(keys["witness_ml_pub_hex"] as! String)
        XCTAssertEqual(mlPub.count, 1312)
        XCTAssertEqual(
            D2NoteCrypto.bytesToHex(D2NoteCrypto.deriveKeyId(name: "w-mldsa", typ: 0x06, publicKey: mlPub)),
            keys["witness_ml_key_id_hex"] as! String
        )

        let ed2Hex = try D2NoteCrypto.decodeWitnessPublicKey(keys["witness_ed2_pub_hex"] as! String)
        let ed2B64 = try D2NoteCrypto.decodeWitnessPublicKey(keys["witness_ed2_pub_b64"] as! String)
        XCTAssertEqual(ed2Hex, ed2B64)
    }

    func testSharedVectors() throws {
        let manifest = try loadManifest()
        let cases = manifest["cases"] as! [[String: Any]]
        for tc in cases {
            let id = tc["id"] as! String
            let noteText = tc["note_text"] as! String
            let keysProvided = tc["keys_provided"] as! Bool
            let expectOk = tc["expect_ok"] as! Bool
            let expectStatus = tc["expect_status"] as! String
            let expectExit = tc["expect_exit"] as! Int

            var allowUnverified = false
            if let au = tc["allow_unverified"] as? Bool { allowUnverified = au }

            var policy: Policy?
            if let polObj = tc["policy"], !(polObj is NSNull) {
                let polData = try JSONSerialization.data(withJSONObject: polObj)
                policy = try Policy.parseJSON(polData)
            }

            do {
                let note = try D2NoteParser.parseNoteD2(noteText)
                if note.isLegacy {
                    XCTAssertFalse(expectOk, id)
                    XCTAssertEqual(D2NoteQuorum.exitQuorum, expectExit, id)
                    continue
                }
                let lines = D2NoteParser.splitNoteLines(noteText)
                let sigLines = lines.count > 3 ? Array(lines[3...]) : []
                try D2NoteParser.processSignatures(note: note, sigLines: sigLines, policy: policy)
                let verdict = D2NoteQuorum.verify(note: note, policy: policy, logSignatureVerified: note.logSignatureVerified, keysProvided: keysProvided, allowUnverified: allowUnverified)
                XCTAssertEqual(verdict.ok, expectOk, id)
                XCTAssertEqual(verdict.status, expectStatus, id)
                XCTAssertEqual(verdict.exit_code, expectExit, id)
            } catch {
                XCTAssertFalse(expectOk, "\(id): unexpected error \(error.localizedDescription)")
                XCTAssertEqual("FAIL", expectStatus, id)
                XCTAssertEqual(D2NoteQuorum.classifyError(error.localizedDescription), expectExit, id)
            }
        }
    }
}
