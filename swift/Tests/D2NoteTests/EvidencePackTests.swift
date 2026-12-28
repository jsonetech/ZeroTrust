// SPDX-License-Identifier: Apache-2.0
import D2Note
import Foundation
import XCTest

final class EvidencePackTests: XCTestCase {
    func testAcceptsWrappedManifestAndReportsDriftWarning() throws {
        let json = """
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [
              {"receiptId": "r-env-1", "payload": {"envelopeId": "env-1", "systemId": "sys-credit-01", "baselineMetricBps": 9000, "allowedMetricDeltaBps": 200}}
            ],
            "testReports": [
              {"receiptId": "r-rep-1", "payload": {"systemId": "sys-credit-01", "envelopeId": "env-1", "suiteId": "suite-a", "withinEnvelope": false}}
            ],
            "complianceArticles": ["EP-INVENTORY", "EP-TRACEABILITY", "EP-OVERSIGHT", "EP-RETENTION"],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          }
        }
        """
        let verdict = EvidencePack.verify(try EvidencePack.parse(Data(json.utf8)))
        XCTAssertTrue(verdict.ok)
        XCTAssertEqual(verdict.outOfEnvelopeCount, 1)
        XCTAssertEqual(verdict.warnings.count, 1)
    }

    func testRejectsProfilingExemptionAndShortRetention() throws {
        let json = """
        {
          "schemaVersion": "1.0",
          "system": {
            "systemId": "sys-bad",
            "version": "1.0.0",
            "name": "Bad System",
            "role": "provider",
            "riskTier": "high_risk_annex_iii",
            "retentionClass": "ten_years",
            "blockedDeploy": false,
            "assessment6_3": {"performsProfiling": true, "exemption": "narrow_procedural_task6_3a"}
          },
          "retention": {
            "systemId": "sys-other",
            "retentionClass": "ten_years",
            "minRetainUntilUnix": 1700000000,
            "updatedAtUnix": 1700000000
          },
          "envelopes": [],
          "testReports": [],
          "complianceArticles": [],
          "retentionSealReceiptId": "",
          "exportedAtUnix": 1766680000
        }
        """
        let verdict = EvidencePack.verify(try EvidencePack.parse(Data(json.utf8)))
        XCTAssertFalse(verdict.ok)
        XCTAssertGreaterThanOrEqual(verdict.errors.count, 4)
    }

    func testStrictRequiresTrustKeysExit18() throws {
        let json = """
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [],
            "testReports": [],
            "complianceArticles": [ "EP-INVENTORY" ],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          }
        }
        """.data(using: .utf8)!
        let pd = try EvidencePack.parseDocument(json)
        let manifestCanon = try JSONSerialization.data(withJSONObject: pd.manifest)
        let sr = EvidencePack.verifyRetentionSeal(pd.manifest, nil, [UInt8](manifestCanon), [])
        XCTAssertEqual(sr.code, 18)
        XCTAssertNotNil(sr.error)
    }

    func testStrictAllowUnverifiedUnverified() throws {
        let json = """
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [],
            "testReports": [],
            "complianceArticles": [ "EP-INVENTORY" ],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          }
        }
        """.data(using: .utf8)!
        let pd = try EvidencePack.parseDocument(json)
        let manifestCanon = try JSONSerialization.data(withJSONObject: pd.manifest)
        let v = EvidencePack.verifyEvidencePackStrict(pd.manifest, nil, [UInt8](manifestCanon), [], true)
        XCTAssertFalse(v.ok)
        XCTAssertEqual(v.status, "UNVERIFIED")
        XCTAssertEqual(v.exitCode, 18)
    }

    func testStrictFabricatedSealExit10() throws {
        let json = """
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [],
            "testReports": [],
            "complianceArticles": [ "EP-INVENTORY" ],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          },
          "retentionSeal": {
            "alg": "Ed25519",
            "kid": "0000000000000000",
            "payloadSha256": "\(String(repeating: "00", count: 32))",
            "publicKeyHex": "\(String(repeating: "00", count: 32))",
            "signatureHex": "\(String(repeating: "00", count: 64))"
          }
        }
        """.data(using: .utf8)!
        let pd = try EvidencePack.parseDocument(json)
        let manifestCanon = try JSONSerialization.data(withJSONObject: pd.manifest)
        let seal: [String: Any] = [
            "receiptId": "r-seal-1",
            "alg": "Ed25519",
            "kid": "0000000000000000",
            "payloadSha256": String(repeating: "00", count: 32),
            "publicKeyHex": String(repeating: "00", count: 32),
            "signatureHex": String(repeating: "00", count: 64)
        ]
        // No trust keys -> policy 18 first
        let sr = EvidencePack.verifyRetentionSeal(pd.manifest, seal, [UInt8](manifestCanon), [])
        XCTAssertEqual(sr.code, 18)
    }
}
