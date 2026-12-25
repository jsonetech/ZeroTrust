from __future__ import annotations

import datetime
import hashlib
import re
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_RSA_PSS = "1.2.840.113549.1.1.10"


class _DerNode:
    def __init__(self, tag: int, content: bytes, full: bytes, end: int) -> None:
        self.tag = tag
        self.content = content
        self.full = full
        self.end = end


def _read_der(buf: bytes, offset: int) -> _DerNode:
    if offset + 2 > len(buf):
        raise ValueError("truncated DER element")
    tag = buf[offset]
    len_byte = buf[offset + 1]
    if (len_byte & 0x80) == 0:
        header_len = 2
        content_len = len_byte
    else:
        num = len_byte & 0x7F
        if num == 0 or num > 4 or offset + 2 + num > len(buf):
            raise ValueError("invalid DER length")
        header_len = 2 + num
        content_len = int.from_bytes(buf[offset + 2 : offset + header_len], "big")
    end = offset + header_len + content_len
    if end > len(buf):
        raise ValueError("DER element exceeds buffer")
    return _DerNode(tag, buf[offset + header_len : end], buf[offset:end], end)


def _children(content: bytes) -> list[_DerNode]:
    out: list[_DerNode] = []
    off = 0
    while off < len(content):
        n = _read_der(content, off)
        out.append(n)
        off = n.end
    return out


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("empty OID")
    first = raw[0]
    if first >= 80:
        parts = [2, first - 80]
    else:
        parts = [first // 40, first % 40]
    val = 0
    in_arc = False
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        in_arc = True
        if (b & 0x80) == 0:
            parts.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("truncated OID")
    return ".".join(str(p) for p in parts)


def _parse_time(node: _DerNode) -> datetime.datetime:
    s = node.content.decode("ascii")
    if node.tag == 0x18:
        m = re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$", s)
        if not m:
            raise ValueError(f"invalid GeneralizedTime: {s}")
        y, mo, d, h, mi, sec = (int(x) for x in m.groups())
    elif node.tag == 0x17:
        m = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$", s)
        if not m:
            raise ValueError(f"invalid UTCTime: {s}")
        y, mo, d, h, mi, sec = (int(x) for x in m.groups())
        y = 1900 + y if y >= 50 else 2000 + y
    else:
        raise ValueError("invalid ASN.1 time tag")
    return datetime.datetime(y, mo, d, h, mi, sec, tzinfo=datetime.timezone.utc)


def _encode_set(content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        hdr = bytes([0x31, length])
    else:
        lb = length.to_bytes((length.bit_length() + 7) // 8, "big")
        hdr = bytes([0x31, 0x80 | len(lb)]) + lb
    return hdr + content


def _digest_for_oid(oid: str) -> tuple[str, hashes.HashAlgorithm]:
    if oid == OID_SHA256:
        return "sha256", hashes.SHA256()
    if oid == OID_SHA384:
        return "sha384", hashes.SHA384()
    if oid == OID_SHA512:
        return "sha512", hashes.SHA512()
    raise ValueError(f"unsupported TSA digest algorithm OID {oid}")


def _verify_cert_sig(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            alg = child.signature_hash_algorithm
            if alg is None:
                return False
            pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), alg)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            alg = child.signature_hash_algorithm
            if alg is None:
                return False
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(alg))
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


def _verify_chain_at(
    signer: x509.Certificate,
    intermediates: list[x509.Certificate],
    roots: list[x509.Certificate],
    at_time: datetime.datetime,
) -> None:
    seen: set[bytes] = set()

    def dfs(cur: x509.Certificate) -> bool:
        if at_time < cur.not_valid_before_utc or at_time > cur.not_valid_after_utc:
            return False
        cur_der = cur.public_bytes(Encoding.DER)
        if any(r.public_bytes(Encoding.DER) == cur_der for r in roots):
            return True
        if cur_der in seen:
            return False
        seen.add(cur_der)
        for r in roots:
            if r.not_valid_before_utc <= at_time <= r.not_valid_after_utc and _verify_cert_sig(cur, r):
                return True
        for ic in intermediates:
            if ic.public_bytes(Encoding.DER) != cur_der and _verify_cert_sig(cur, ic) and dfs(ic):
                return True
        return False

    if not dfs(signer):
        raise ValueError("TSA certificate chain verification failed")


def _has_timestamping_eku(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        return ExtendedKeyUsageOID.TIME_STAMPING in eku
    except x509.ExtensionNotFound:
        return False


def _cert_issuer_and_serial(cert: x509.Certificate) -> tuple[bytes, int]:
    root = _read_der(cert.public_bytes(Encoding.DER), 0)
    tbs = _children(root.content)[0]
    fields = _children(tbs.content)
    idx = 1 if fields[0].tag == 0xA0 else 0
    return fields[idx + 2].full, int.from_bytes(fields[idx].content, "big")


def verify_tsa_token_der(
    token_der: bytes,
    expected_data: bytes,
    roots: list[x509.Certificate],
    extras: list[x509.Certificate],
) -> tuple[int, str | None]:
    try:
        top = _read_der(token_der, 0)
        if top.tag != 0x30 or top.end != len(token_der):
            return 4, "TSA token is not valid DER TimeStampResp"
        top_kids = _children(top.content)
        status_kids = _children(top_kids[0].content)
        status = int.from_bytes(status_kids[0].content, "big")
        if status not in (0, 1):
            return 10, f"TSA refused request with PKI status {status}"
        if len(top_kids) < 2:
            return 4, "TSA response contains no timeStampToken"

        ci_kids = _children(top_kids[1].content)
        if _decode_oid(ci_kids[0].content) != OID_SIGNED_DATA:
            return 4, "TSA token contentType is not id-signedData"
        sd = _children(_read_der(ci_kids[1].content, 0).content)
        eci = _children(sd[2].content)
        if _decode_oid(eci[0].content) != OID_TST_INFO:
            return 4, "TSA eContentType is not id-ct-TSTInfo"
        tst_der = _read_der(eci[1].content, 0).content
        tst_fields = _children(_read_der(tst_der, 0).content)
        if int.from_bytes(tst_fields[0].content, "big") != 1:
            return 4, "unsupported TSTInfo version"
        imprint_kids = _children(tst_fields[2].content)
        imp_name, _ = _digest_for_oid(_decode_oid(_children(imprint_kids[0].content)[0].content))
        if imprint_kids[1].content != hashlib.new(imp_name, expected_data).digest():
            return 10, "TSA token messageImprint does not match root.bin"
        gen_time = _parse_time(tst_fields[4])

        idx = 3
        embedded: list[x509.Certificate] = []
        if idx < len(sd) and sd[idx].tag == 0xA0:
            for c_node in _children(sd[idx].content):
                if c_node.tag == 0x30:
                    embedded.append(x509.load_der_x509_certificate(c_node.full))
            idx += 1
        if idx < len(sd) and sd[idx].tag == 0xA1:
            idx += 1
        signer_infos = _children(sd[idx].content)
        if not signer_infos:
            return 4, "TSA SignedData has no SignerInfo"
        si_kids = _children(signer_infos[0].content)
        sid = si_kids[1]
        digest_name, digest_alg = _digest_for_oid(_decode_oid(_children(si_kids[2].content)[0].content))

        candidates = embedded + extras + roots
        signer: x509.Certificate | None = None
        if sid.tag == 0x80:
            for c in candidates:
                try:
                    ski = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest
                    if ski == sid.content:
                        signer = c
                        break
                except x509.ExtensionNotFound:
                    continue
        else:
            ias = _children(sid.content)
            want_issuer = ias[0].full
            want_serial = int.from_bytes(ias[1].content, "big")
            for c in candidates:
                iss, ser = _cert_issuer_and_serial(c)
                if iss == want_issuer and ser == want_serial:
                    signer = c
                    break
        if signer is None:
            return 10, "TSA signer certificate not found in token"
        if not _has_timestamping_eku(signer):
            return 10, "TSA signer certificate lacks id-kp-timeStamping EKU"

        _verify_chain_at(signer, embedded + extras, roots, gen_time)

        s_idx = 3
        if s_idx >= len(si_kids) or si_kids[s_idx].tag != 0xA0:
            return 4, "TSA SignerInfo missing signedAttrs"
        signed_attrs_node = si_kids[s_idx]
        s_idx += 1
        sig_alg_oid = _decode_oid(_children(si_kids[s_idx].content)[0].content)
        s_idx += 1
        signature = si_kids[s_idx].content

        got_ct = ""
        got_md: bytes | None = None
        for attr in _children(signed_attrs_node.content):
            a_kids = _children(attr.content)
            a_oid = _decode_oid(a_kids[0].content)
            vals = _children(a_kids[1].content)
            if a_oid == OID_CONTENT_TYPE and vals:
                got_ct = _decode_oid(vals[0].content)
            elif a_oid == OID_MESSAGE_DIGEST and vals:
                got_md = vals[0].content
        if got_ct != OID_TST_INFO:
            return 10, "TSA signedAttrs contentType is not id-ct-TSTInfo"
        if got_md != hashlib.new(digest_name, tst_der).digest():
            return 10, "TSA signedAttrs messageDigest does not match TSTInfo"

        signed_attrs_set = _encode_set(signed_attrs_node.content)
        pub = signer.public_key()
        try:
            if isinstance(pub, rsa.RSAPublicKey):
                if sig_alg_oid == OID_RSA_PSS:
                    pub.verify(
                        signature,
                        signed_attrs_set,
                        padding.PSS(mgf=padding.MGF1(digest_alg), salt_length=padding.PSS.AUTO),
                        digest_alg,
                    )
                else:
                    pub.verify(signature, signed_attrs_set, padding.PKCS1v15(), digest_alg)
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                pub.verify(signature, signed_attrs_set, ec.ECDSA(digest_alg))
            else:
                return 10, f"unsupported TSA signer public key type {type(pub).__name__}"
        except InvalidSignature:
            return 10, "TSA CMS signature invalid"
        return 0, None
    except ValueError as exc:
        msg = str(exc)
        code = 10 if ("chain" in msg or "imprint" in msg or "signature" in msg) else 4
        return code, msg
    except Exception as exc:
        return 4, str(exc)


def verify_bundle_tsa_tokens(bundle_dir: str, expected_data: bytes) -> tuple[str, int, str | None]:
    bdir = Path(bundle_dir)
    tokens = sorted(bdir.glob("token-*.tsr"))
    if not tokens:
        return "absent", 0, None
    roots_path = bdir / "roots.pem"
    if not roots_path.is_file():
        return "present_unverified", 0, None
    try:
        roots = x509.load_pem_x509_certificates(roots_path.read_bytes())
        if not roots:
            return "", 4, "roots.pem contains no certificates"
    except Exception as exc:
        return "", 4, f"roots.pem invalid: {exc}"
    extras: list[x509.Certificate] = []
    signer_path = bdir / "signer.pem"
    if signer_path.is_file():
        try:
            extras = x509.load_pem_x509_certificates(signer_path.read_bytes())
        except Exception as exc:
            return "", 4, f"signer.pem invalid: {exc}"
    for tok in tokens:
        code, err = verify_tsa_token_der(tok.read_bytes(), expected_data, roots, extras)
        if err is not None:
            return "", code, f"{tok.name}: {err}"
    return "verified", 0, None
