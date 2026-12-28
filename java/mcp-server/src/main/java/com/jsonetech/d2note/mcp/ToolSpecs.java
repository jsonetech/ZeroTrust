// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;

/** Tool definitions returned by tools/list. */
public final class ToolSpecs {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static final String SPECS_JSON = """
        [
          {
            "name": "verify_d2",
            "description": "Offline D2/C2SP verification over a checkpoint bundle (checkpoint.json, root.bin, checkpoint.note). Fail-closed: without trusted keys the result is never OK/0.",
            "inputSchema": {
              "type": "object",
              "properties": {
                "bundle_dir": {
                  "type": "string",
                  "description": "Bundle directory containing checkpoint.json, root.bin and checkpoint.note"
                },
                "witness_keys_dir": {
                  "type": "string",
                  "description": "Directory with witness public key .hex files (optional)"
                },
                "policy_file": {
                  "type": "string",
                  "description": "Additional JSON policy file (logs, witnesses, receipt_keys); merged with the server trusted keys (optional)"
                },
                "allow_unverified": {
                  "type": "boolean",
                  "description": "If true and no trusted keys are available, return UNVERIFIED (exit != 0) instead of FAIL",
                  "default": false
                },
                "json": {
                  "type": "boolean",
                  "description": "Always true: output is structured JSON",
                  "default": true
                }
              },
              "required": ["bundle_dir"]
            }
          },
          {
            "name": "verify_evidence_pack",
            "description": "Verify an Auditor Evidence Pack with its Ed25519 retention seal. Fail-closed: without trusted keys the pack cannot be authenticated.",
            "inputSchema": {
              "type": "object",
              "properties": {
                "pack_dir": {
                  "type": "string",
                  "description": "Evidence pack directory (manifest.json, retentionSeal.json) or path to a manifest file"
                },
                "policy_file": {
                  "type": "string",
                  "description": "JSON policy file with receipt_keys/logs/witnesses (optional; merged with server trusted keys)"
                },
                "trust_keys_dir": {
                  "type": "string",
                  "description": "Directory with trusted .hex public keys (optional)"
                },
                "allow_unverified": {
                  "type": "boolean",
                  "description": "If true and no trusted keys are available, return UNVERIFIED (exit != 0)",
                  "default": false
                },
                "json": {
                  "type": "boolean",
                  "description": "Always true: output is structured JSON",
                  "default": true
                }
              },
              "required": ["pack_dir"]
            }
          },
          {
            "name": "explain_verdict",
            "description": "Translate an exit code or status into human-readable language.",
            "inputSchema": {
              "type": "object",
              "properties": {
                "exit_code": {
                  "type": "integer",
                  "description": "Exit code (0, 2, 3, 4, 10, 17, 18); one of exit_code/status is required"
                },
                "status": {
                  "type": "string",
                  "description": "Status (OK, UNVERIFIED, FAIL); one of exit_code/status is required"
                }
              },
              "required": []
            }
          }
        ]
        """;

    private ToolSpecs() {}

    /** The three tool definitions as a JSON array. */
    public static JsonNode toolsList() throws IOException {
        return MAPPER.readTree(SPECS_JSON);
    }
}
