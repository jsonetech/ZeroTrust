// SPDX-License-Identifier: Apache-2.0
import Foundation

/// Tool definitions served by tools/list (mirrors the C/Java specs byte for
/// byte in meaning: names, descriptions, schemas, required params).
public enum ToolSpecs {
    public static let verifyD2: [String: Any] = [
        "name": "verify_d2",
        "description": "Offline D2/C2SP verification over a checkpoint bundle. Fail-closed: without trusted keys the result is never OK/0.",
        "inputSchema": [
            "type": "object",
            "properties": [
                "bundle_dir": [
                    "type": "string",
                    "description": "Bundle directory (contains checkpoint.json, root.bin, checkpoint.note)",
                ] as [String: Any],
                "witness_keys_dir": [
                    "type": "string",
                    "description": "Directory with .hex witness public key files (optional)",
                ] as [String: Any],
                "policy_file": [
                    "type": "string",
                    "description": "Additional JSON policy file (optional; merged with the server trusted keys)",
                ] as [String: Any],
                "allow_unverified": [
                    "type": "boolean",
                    "description": "If true and no keys exist, returns UNVERIFIED (non-zero exit) instead of FAIL",
                    "default": false,
                ] as [String: Any],
                "json": [
                    "type": "boolean",
                    "description": "Always true: output is structured JSON",
                    "default": true,
                ] as [String: Any],
            ] as [String: Any],
            "required": ["bundle_dir"],
        ] as [String: Any],
    ]

    public static let verifyEvidencePack: [String: Any] = [
        "name": "verify_evidence_pack",
        "description": "Verify an Auditor Evidence Pack with its Ed25519 retention seal. Fail-closed.",
        "inputSchema": [
            "type": "object",
            "properties": [
                "pack_dir": [
                    "type": "string",
                    "description": "Evidence pack directory (contains manifest.json) or path to the manifest file",
                ] as [String: Any],
                "policy_file": [
                    "type": "string",
                    "description": "JSON policy file with receipt_keys (optional; merged with the server trusted keys)",
                ] as [String: Any],
                "trust_keys_dir": [
                    "type": "string",
                    "description": "Directory with .hex trusted public key files (optional)",
                ] as [String: Any],
                "allow_unverified": [
                    "type": "boolean",
                    "description": "If true and no trusted keys exist, returns UNVERIFIED (non-zero exit)",
                    "default": false,
                ] as [String: Any],
                "json": [
                    "type": "boolean",
                    "description": "Always true: output is structured JSON",
                    "default": true,
                ] as [String: Any],
            ] as [String: Any],
            "required": ["pack_dir"],
        ] as [String: Any],
    ]

    public static let explainVerdict: [String: Any] = [
        "name": "explain_verdict",
        "description": "Translate a ZeroTrust exit code or status into human-readable language.",
        "inputSchema": [
            "type": "object",
            "properties": [
                "exit_code": [
                    "type": "integer",
                    "description": "Exit code of verify-d2 / verify-evidence-pack",
                ] as [String: Any],
                "status": [
                    "type": "string",
                    "description": "Status: OK, UNVERIFIED, FAIL",
                ] as [String: Any],
            ] as [String: Any],
            "oneOf": [
                ["required": ["exit_code"]] as [String: Any],
                ["required": ["status"]] as [String: Any],
            ],
        ] as [String: Any],
    ]

    public static let all: [[String: Any]] = [verifyD2, verifyEvidencePack, explainVerdict]
}
