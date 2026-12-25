import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

interface DerNode {
  tag: number;
  start: number;
  headerLen: number;
  contentLen: number;
  end: number;
  content: Uint8Array;
  full: Uint8Array;
}

const OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
const OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
const OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
const OID_SHA256 = "2.16.840.1.101.3.4.2.1";
const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
const OID_SHA512 = "2.16.840.1.101.3.4.2.3";
const OID_RSA_PSS = "1.2.840.113549.1.1.10";
const OID_EKU_EXT = "2.5.29.37";
const OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

function readDerNode(buf: Uint8Array, offset: number): DerNode {
  if (offset + 2 > buf.length) throw new Error("truncated DER element");
  const tag = buf[offset];
  let lenByte = buf[offset + 1];
  let headerLen = 2;
  let contentLen = 0;
  if ((lenByte & 0x80) === 0) {
    contentLen = lenByte;
  } else {
    const numBytes = lenByte & 0x7f;
    if (numBytes === 0 || numBytes > 4 || offset + 2 + numBytes > buf.length) {
      throw new Error("invalid DER length");
    }
    headerLen = 2 + numBytes;
    for (let i = 0; i < numBytes; i++) {
      contentLen = contentLen * 256 + buf[offset + 2 + i];
    }
  }
  const end = offset + headerLen + contentLen;
  if (end > buf.length) throw new Error("DER element exceeds buffer");
  return {
    tag,
    start: offset,
    headerLen,
    contentLen,
    end,
    content: buf.subarray(offset + headerLen, end),
    full: buf.subarray(offset, end),
  };
}

function readChildren(content: Uint8Array): DerNode[] {
  const out: DerNode[] = [];
  let off = 0;
  while (off < content.length) {
    const node = readDerNode(content, off);
    out.push(node);
    off = node.end;
  }
  return out;
}

function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) throw new Error("empty OID");
  const first = bytes[0];
  const parts = [Math.floor(first / 40), first % 40];
  if (parts[0] > 2) {
    parts[1] = first - 80;
    parts[0] = 2;
  }
  let val = 0;
  let inArc = false;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    val = val * 128 + (b & 0x7f);
    inArc = true;
    if ((b & 0x80) === 0) {
      parts.push(val);
      val = 0;
      inArc = false;
    }
  }
  if (inArc) throw new Error("truncated OID");
  return parts.join(".");
}

function decodeIntValue(bytes: Uint8Array): number {
  let v = 0;
  for (const b of bytes) v = v * 256 + b;
  return v;
}

function decodeGeneralizedTime(node: DerNode): Date {
  const s = Buffer.from(node.content).toString("ascii");
  if (node.tag === 0x18) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(s);
    if (!m) throw new Error(`invalid GeneralizedTime: ${s}`);
    return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  if (node.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw new Error(`invalid UTCTime: ${s}`);
    const yr = +m[1] >= 50 ? 1900 + +m[1] : 2000 + +m[1];
    return new Date(Date.UTC(yr, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
  }
  throw new Error("invalid ASN.1 time tag");
}

function hashNameForOid(oid: string): "sha256" | "sha384" | "sha512" {
  if (oid === OID_SHA256) return "sha256";
  if (oid === OID_SHA384) return "sha384";
  if (oid === OID_SHA512) return "sha512";
  throw new Error(`unsupported TSA digest algorithm OID ${oid}`);
}

function encodeDerSet(content: Uint8Array): Uint8Array {
  const len = content.length;
  let hdr: number[];
  if (len < 128) hdr = [0x31, len];
  else if (len < 256) hdr = [0x31, 0x81, len];
  else if (len < 65536) hdr = [0x31, 0x82, (len >> 8) & 0xff, len & 0xff];
  else hdr = [0x31, 0x83, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff];
  const out = new Uint8Array(hdr.length + len);
  out.set(hdr, 0);
  out.set(content, hdr.length);
  return out;
}

function parsePemCerts(pemText: string): crypto.X509Certificate[] {
  const blocks = pemText.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0) throw new Error("no PEM certificates found");
  return blocks.map((b) => new crypto.X509Certificate(b));
}

function certHasTimeStampingEku(cert: crypto.X509Certificate): boolean {
  const root = readDerNode(new Uint8Array(cert.raw), 0);
  const tbs = readChildren(root.content)[0];
  const fields = readChildren(tbs.content);
  const extWrapper = fields.find((f) => f.tag === 0xa3);
  if (!extWrapper) return false;
  const exts = readChildren(readChildren(extWrapper.content)[0].content);
  for (const ext of exts) {
    const parts = readChildren(ext.content);
    if (decodeOid(parts[0].content) !== OID_EKU_EXT) continue;
    const octets = parts[parts.length - 1];
    const ekuSeq = readChildren(readDerNode(octets.content, 0).content);
    return ekuSeq.some((o) => o.tag === 0x06 && decodeOid(o.content) === OID_EKU_TIMESTAMPING);
  }
  return false;
}

function certIssuerAndSerial(cert: crypto.X509Certificate): { issuer: Uint8Array; serial: Uint8Array } {
  const root = readDerNode(new Uint8Array(cert.raw), 0);
  const tbs = readChildren(root.content)[0];
  const fields = readChildren(tbs.content);
  let idx = 0;
  if (fields[0].tag === 0xa0) idx = 1;
  const serial = fields[idx].content;
  const issuer = fields[idx + 2].full;
  return { issuer, serial };
}

function certSki(cert: crypto.X509Certificate): Uint8Array | undefined {
  const root = readDerNode(new Uint8Array(cert.raw), 0);
  const tbs = readChildren(root.content)[0];
  const fields = readChildren(tbs.content);
  const extWrapper = fields.find((f) => f.tag === 0xa3);
  if (!extWrapper) return undefined;
  const exts = readChildren(readChildren(extWrapper.content)[0].content);
  for (const ext of exts) {
    const parts = readChildren(ext.content);
    if (decodeOid(parts[0].content) !== "2.5.29.14") continue;
    const octets = parts[parts.length - 1];
    return readDerNode(octets.content, 0).content;
  }
  return undefined;
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.compare(a, b) === 0;
}

function verifyCertChainAt(
  signer: crypto.X509Certificate,
  intermediates: crypto.X509Certificate[],
  roots: crypto.X509Certificate[],
  atTime: Date
): void {
  const seen = new Set<string>();
  const dfs = (cur: crypto.X509Certificate): boolean => {
    const notBefore = new Date(cur.validFrom);
    const notAfter = new Date(cur.validTo);
    if (atTime < notBefore || atTime > notAfter) return false;
    if (roots.some((r) => bytesEq(r.raw, cur.raw))) return true;
    const fp = cur.fingerprint256;
    if (seen.has(fp)) return false;
    seen.add(fp);
    for (const r of roots) {
      if (atTime >= new Date(r.validFrom) && atTime <= new Date(r.validTo) && cur.verify(r.publicKey)) {
        return true;
      }
    }
    for (const ic of intermediates) {
      if (!bytesEq(ic.raw, cur.raw) && cur.verify(ic.publicKey) && dfs(ic)) {
        return true;
      }
    }
    return false;
  };
  if (!dfs(signer)) {
    throw new Error("TSA certificate chain verification failed");
  }
}

export function verifyTsaTokenDer(
  tokenDer: Uint8Array,
  expectedData: Uint8Array,
  roots: crypto.X509Certificate[],
  extras: crypto.X509Certificate[]
): { exitCode: number; error?: string } {
  try {
    const top = readDerNode(tokenDer, 0);
    if (top.tag !== 0x30 || top.end !== tokenDer.length) {
      return { exitCode: 4, error: "TSA token is not valid DER TimeStampResp" };
    }
    const topKids = readChildren(top.content);
    if (topKids.length < 1 || topKids[0].tag !== 0x30) {
      return { exitCode: 4, error: "TSA PKIStatusInfo missing" };
    }
    const statusKids = readChildren(topKids[0].content);
    const status = decodeIntValue(statusKids[0].content);
    if (status !== 0 && status !== 1) {
      return { exitCode: 10, error: `TSA refused request with PKI status ${status}` };
    }
    if (topKids.length < 2) {
      return { exitCode: 4, error: "TSA response contains no timeStampToken" };
    }
    const ciKids = readChildren(topKids[1].content);
    if (decodeOid(ciKids[0].content) !== OID_SIGNED_DATA) {
      return { exitCode: 4, error: "TSA token contentType is not id-signedData" };
    }
    const sd = readChildren(readDerNode(ciKids[1].content, 0).content);
    const eci = readChildren(sd[2].content);
    if (decodeOid(eci[0].content) !== OID_TST_INFO) {
      return { exitCode: 4, error: "TSA eContentType is not id-ct-TSTInfo" };
    }
    const tstOctets = readDerNode(eci[1].content, 0);
    const tstDer = tstOctets.content;
    const tstFields = readChildren(readDerNode(tstDer, 0).content);
    if (decodeIntValue(tstFields[0].content) !== 1) {
      return { exitCode: 4, error: "unsupported TSTInfo version" };
    }
    const imprintKids = readChildren(tstFields[2].content);
    const imprintAlg = hashNameForOid(decodeOid(readChildren(imprintKids[0].content)[0].content));
    const gotImprint = imprintKids[1].content;
    const wantImprint = new Uint8Array(crypto.createHash(imprintAlg).update(expectedData).digest());
    if (!bytesEq(gotImprint, wantImprint)) {
      return { exitCode: 10, error: "TSA token messageImprint does not match root.bin" };
    }
    const genTime = decodeGeneralizedTime(tstFields[4]);

    let idx = 3;
    const embedded: crypto.X509Certificate[] = [];
    if (idx < sd.length && sd[idx].tag === 0xa0) {
      for (const cNode of readChildren(sd[idx].content)) {
        if (cNode.tag === 0x30) embedded.push(new crypto.X509Certificate(cNode.full));
      }
      idx++;
    }
    if (idx < sd.length && sd[idx].tag === 0xa1) idx++;
    const signerInfos = readChildren(sd[idx].content);
    if (signerInfos.length === 0) return { exitCode: 4, error: "TSA SignedData has no SignerInfo" };
    const siKids = readChildren(signerInfos[0].content);
    const sid = siKids[1];
    const digestAlgOid = decodeOid(readChildren(siKids[2].content)[0].content);
    const digestAlg = hashNameForOid(digestAlgOid);

    const candidates = [...embedded, ...extras, ...roots];
    let signer: crypto.X509Certificate | undefined;
    if (sid.tag === 0x80) {
      signer = candidates.find((c) => {
        const ski = certSki(c);
        return ski !== undefined && bytesEq(ski, sid.content);
      });
    } else {
      const ias = readChildren(sid.content);
      signer = candidates.find((c) => {
        const info = certIssuerAndSerial(c);
        return bytesEq(info.issuer, ias[0].full) && bytesEq(info.serial, ias[1].content);
      });
    }
    if (!signer) return { exitCode: 10, error: "TSA signer certificate not found in token" };
    if (!certHasTimeStampingEku(signer)) {
      return { exitCode: 10, error: "TSA signer certificate lacks id-kp-timeStamping EKU" };
    }

    verifyCertChainAt(signer, [...embedded, ...extras], roots, genTime);

    let sIdx = 3;
    if (sIdx >= siKids.length || siKids[sIdx].tag !== 0xa0) {
      return { exitCode: 4, error: "TSA SignerInfo missing signedAttrs" };
    }
    const signedAttrsNode = siKids[sIdx++];
    const sigAlgOid = decodeOid(readChildren(siKids[sIdx++].content)[0].content);
    const signature = siKids[sIdx].content;

    let gotCt = "";
    let gotMd: Uint8Array | undefined;
    for (const attr of readChildren(signedAttrsNode.content)) {
      const aKids = readChildren(attr.content);
      const oid = decodeOid(aKids[0].content);
      const vals = readChildren(aKids[1].content);
      if (oid === OID_CONTENT_TYPE && vals[0]) gotCt = decodeOid(vals[0].content);
      if (oid === OID_MESSAGE_DIGEST && vals[0]) gotMd = vals[0].content;
    }
    if (gotCt !== OID_TST_INFO) {
      return { exitCode: 10, error: "TSA signedAttrs contentType is not id-ct-TSTInfo" };
    }
    const wantMd = new Uint8Array(crypto.createHash(digestAlg).update(tstDer).digest());
    if (!gotMd || !bytesEq(gotMd, wantMd)) {
      return { exitCode: 10, error: "TSA signedAttrs messageDigest does not match TSTInfo" };
    }

    const signedAttrsSet = encodeDerSet(signedAttrsNode.content);
    const verifyOpts =
      sigAlgOid === OID_RSA_PSS
        ? { key: signer.publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }
        : signer.publicKey;
    const sigOk = crypto.verify(digestAlg, signedAttrsSet, verifyOpts, signature);
    if (!sigOk) return { exitCode: 10, error: "TSA CMS signature invalid" };
    return { exitCode: 0 };
  } catch (e) {
    const msg = (e as Error).message;
    const code = msg.includes("chain") || msg.includes("imprint") || msg.includes("signature") ? 10 : 4;
    return { exitCode: code, error: msg };
  }
}

export function verifyBundleTsaTokens(
  bundleDir: string,
  expectedData: Uint8Array
): { status: "absent" | "present_unverified" | "verified"; exitCode: number; error?: string } {
  const entries = fs.readdirSync(bundleDir).filter((n) => /^token-.*\.tsr$/.test(n)).sort();
  if (entries.length === 0) return { status: "absent", exitCode: 0 };
  const rootsPath = path.join(bundleDir, "roots.pem");
  if (!fs.existsSync(rootsPath) || !fs.statSync(rootsPath).isFile()) {
    return { status: "present_unverified", exitCode: 0 };
  }
  let roots: crypto.X509Certificate[];
  try {
    roots = parsePemCerts(fs.readFileSync(rootsPath, "utf-8"));
  } catch (e) {
    return { status: "present_unverified", exitCode: 4, error: `roots.pem invalid: ${(e as Error).message}` };
  }
  let extras: crypto.X509Certificate[] = [];
  const signerPath = path.join(bundleDir, "signer.pem");
  if (fs.existsSync(signerPath) && fs.statSync(signerPath).isFile()) {
    try {
      extras = parsePemCerts(fs.readFileSync(signerPath, "utf-8"));
    } catch (e) {
      return { status: "present_unverified", exitCode: 4, error: `signer.pem invalid: ${(e as Error).message}` };
    }
  }
  for (const name of entries) {
    const der = new Uint8Array(fs.readFileSync(path.join(bundleDir, name)));
    const res = verifyTsaTokenDer(der, expectedData, roots, extras);
    if (res.error) return { status: "present_unverified", exitCode: res.exitCode, error: `${name}: ${res.error}` };
  }
  return { status: "verified", exitCode: 0 };
}
