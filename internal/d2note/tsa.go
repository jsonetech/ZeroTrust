package d2note

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"time"
)

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAPSS        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

type tsaAlgID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type tsaResp struct {
	Status struct {
		Status int
		// Optional statusString / failInfo ignored after status check.
		Rest []asn1.RawValue `asn1:"optional"`
	}
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsEncapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	EncapContentInfo cmsEncapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    tsaAlgID
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm tsaAlgID
	Signature          []byte
}

type tstMessageImprint struct {
	HashAlgorithm tsaAlgID
	HashedMessage []byte
}

type tstInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint tstMessageImprint
	SerialNumber   *big.Int
	GenTime        time.Time
}

func digestForOID(oid asn1.ObjectIdentifier) (crypto.Hash, func() hash.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, sha256.New, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, sha512.New384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, sha512.New, nil
	default:
		return 0, nil, fmt.Errorf("unsupported TSA digest algorithm OID %s", oid.String())
	}
}

func parsePEMCerts(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid PEM certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificates found")
	}
	return certs, nil
}

func parseDERSetCerts(raw asn1.RawValue) ([]*x509.Certificate, error) {
	if len(raw.Bytes) == 0 {
		return nil, nil
	}
	var certs []*x509.Certificate
	rest := raw.Bytes
	for len(rest) > 0 {
		var elem asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &elem)
		if err != nil {
			return nil, fmt.Errorf("invalid CMS certificate element: %w", err)
		}
		if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence {
			cert, err := x509.ParseCertificate(elem.FullBytes)
			if err != nil {
				return nil, fmt.Errorf("invalid embedded X.509 certificate: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

func findSignerCert(sid asn1.RawValue, certs []*x509.Certificate) *x509.Certificate {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 {
		for _, c := range certs {
			if bytes.Equal(c.SubjectKeyId, sid.Bytes) {
				return c
			}
		}
		return nil
	}
	var ias cmsIssuerAndSerial
	if _, err := asn1.Unmarshal(sid.FullBytes, &ias); err != nil {
		return nil
	}
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.SerialNumber) == 0 {
			return c
		}
	}
	return nil
}

func hasTimeStampingEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageTimeStamping {
			return true
		}
	}
	return false
}

func verifyCMSSignature(cert *x509.Certificate, sigAlg tsaAlgID, hashAlg crypto.Hash, signedAttrsSetDER []byte, sig []byte) error {
	h := hashAlg.New()
	h.Write(signedAttrsSetDER)
	digest := h.Sum(nil)

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if sigAlg.Algorithm.Equal(oidRSAPSS) {
			return rsa.VerifyPSS(pub, hashAlg, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: hashAlg})
		}
		return rsa.VerifyPKCS1v15(pub, hashAlg, digest, sig)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, sig) {
			return errors.New("ECDSA CMS signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported TSA signer public key type %T", cert.PublicKey)
	}
}

// VerifyTSATokenDER cryptographically verifies a DER RFC 3161 TimeStampResp
// against trusted root certificates and expected stamped data bytes.
// Returns (exitCode, err): 0 on success, 4 for format error, 10 for crypto/policy error.
func VerifyTSATokenDER(tokenDER, expectedData []byte, roots []*x509.Certificate, extraIntermediates []*x509.Certificate) (int, error) {
	// Parse status + token leniently because TimeStampResp.status has optional fields.
	var top struct {
		StatusInfo asn1.RawValue
		Token      asn1.RawValue `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(tokenDER, &top)
	if err != nil || len(rest) != 0 {
		return 4, errors.New("TSA token is not valid DER TimeStampResp")
	}
	var statusInt int
	if _, err := asn1.Unmarshal(top.StatusInfo.Bytes, &statusInt); err != nil {
		return 4, errors.New("TSA PKIStatusInfo missing status integer")
	}
	if statusInt != 0 && statusInt != 1 {
		return 10, fmt.Errorf("TSA refused request with PKI status %d", statusInt)
	}
	if len(top.Token.FullBytes) == 0 {
		return 4, errors.New("TSA response contains no timeStampToken")
	}

	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(top.Token.FullBytes, &ci); err != nil || len(rest) != 0 {
		return 4, errors.New("TSA timeStampToken is not valid CMS ContentInfo")
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return 4, errors.New("TSA token contentType is not id-signedData")
	}

	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return 4, fmt.Errorf("TSA SignedData invalid: %w", err)
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		return 4, errors.New("TSA eContentType is not id-ct-TSTInfo")
	}
	var tstDER []byte
	if _, err := asn1.Unmarshal(sd.EncapContentInfo.EContent.Bytes, &tstDER); err != nil {
		return 4, errors.New("TSA eContent OCTET STRING invalid")
	}

	var info tstInfo
	if _, err := asn1.Unmarshal(tstDER, &info); err != nil {
		return 4, fmt.Errorf("TSA TSTInfo invalid: %w", err)
	}
	if info.Version != 1 {
		return 4, fmt.Errorf("unsupported TSTInfo version %d", info.Version)
	}
	_, imprintHasher, err := digestForOID(info.MessageImprint.HashAlgorithm.Algorithm)
	if err != nil {
		return 4, err
	}
	ih := imprintHasher()
	ih.Write(expectedData)
	expectedDigest := ih.Sum(nil)
	if !bytes.Equal(info.MessageImprint.HashedMessage, expectedDigest) {
		return 10, errors.New("TSA token messageImprint does not match root.bin")
	}

	// Parse first SignerInfo.
	var siRaw asn1.RawValue
	if _, err := asn1.Unmarshal(sd.SignerInfos.Bytes, &siRaw); err != nil {
		return 4, errors.New("TSA SignedData has no SignerInfo")
	}
	var si cmsSignerInfo
	if _, err := asn1.Unmarshal(siRaw.FullBytes, &si); err != nil {
		return 4, fmt.Errorf("TSA SignerInfo invalid: %w", err)
	}

	embeddedCerts, err := parseDERSetCerts(sd.Certificates)
	if err != nil {
		return 4, err
	}
	allIntermediates := make([]*x509.Certificate, 0, len(embeddedCerts)+len(extraIntermediates))
	allIntermediates = append(allIntermediates, embeddedCerts...)
	allIntermediates = append(allIntermediates, extraIntermediates...)

	signer := findSignerCert(si.SID, allIntermediates)
	if signer == nil {
		signer = findSignerCert(si.SID, roots)
	}
	if signer == nil {
		return 10, errors.New("TSA signer certificate not found in token")
	}
	if !hasTimeStampingEKU(signer) {
		return 10, errors.New("TSA signer certificate lacks id-kp-timeStamping EKU")
	}

	// Verify certificate chain at token genTime.
	rootPool := x509.NewCertPool()
	for _, rc := range roots {
		rootPool.AddCert(rc)
	}
	interPool := x509.NewCertPool()
	for _, ic := range allIntermediates {
		interPool.AddCert(ic)
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: interPool,
		CurrentTime:   info.GenTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return 10, fmt.Errorf("TSA certificate chain verification failed: %w", err)
	}

	// Verify CMS signedAttrs (contentType + messageDigest) and signature.
	if len(si.SignedAttrs.Bytes) == 0 {
		return 4, errors.New("TSA SignerInfo missing signedAttrs")
	}
	digestHash, digestNew, err := digestForOID(si.DigestAlgorithm.Algorithm)
	if err != nil {
		return 4, err
	}
	var gotCT asn1.ObjectIdentifier
	var gotMD []byte
	attrsRest := si.SignedAttrs.Bytes
	for len(attrsRest) > 0 {
		var attr cmsAttribute
		attrsRest, err = asn1.Unmarshal(attrsRest, &attr)
		if err != nil {
			return 4, fmt.Errorf("invalid CMS signed attribute: %w", err)
		}
		if attr.Type.Equal(oidContentType) {
			_, _ = asn1.Unmarshal(attr.Values.Bytes, &gotCT)
		} else if attr.Type.Equal(oidMessageDigest) {
			_, _ = asn1.Unmarshal(attr.Values.Bytes, &gotMD)
		}
	}
	if !gotCT.Equal(oidTSTInfo) {
		return 10, errors.New("TSA signedAttrs contentType is not id-ct-TSTInfo")
	}
	dh := digestNew()
	dh.Write(tstDER)
	if !bytes.Equal(gotMD, dh.Sum(nil)) {
		return 10, errors.New("TSA signedAttrs messageDigest does not match TSTInfo")
	}

	// Re-tag implicit [0] signedAttrs as DER SET OF (0x31) for signature verification.
	setDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSet,
		IsCompound: true,
		Bytes:      si.SignedAttrs.Bytes,
	})
	if err != nil {
		return 4, errors.New("failed to encode signedAttrs SET")
	}
	if err := verifyCMSSignature(signer, si.SignatureAlgorithm, digestHash, setDER, si.Signature); err != nil {
		return 10, fmt.Errorf("TSA CMS signature invalid: %w", err)
	}
	return 0, nil
}

// verifyBundleTSATokens checks all token-*.tsr files inside bundleDir against root.bin.
func verifyBundleTSATokens(bundleDir string, expectedData []byte) (string, int, error) {
	matches, _ := filepath.Glob(filepath.Join(bundleDir, "token-*.tsr"))
	if len(matches) == 0 {
		return "absent", 0, nil
	}
	sort.Strings(matches)
	rootsPath := filepath.Join(bundleDir, "roots.pem")
	if !fileExists(rootsPath) {
		return "present_unverified", 0, nil
	}
	rootsRaw, err := os.ReadFile(rootsPath)
	if err != nil {
		return "", 3, fmt.Errorf("roots.pem not readable: %w", err)
	}
	roots, err := parsePEMCerts(rootsRaw)
	if err != nil {
		return "", 4, fmt.Errorf("roots.pem invalid: %w", err)
	}
	var extras []*x509.Certificate
	signerPath := filepath.Join(bundleDir, "signer.pem")
	if fileExists(signerPath) {
		if extraRaw, err := os.ReadFile(signerPath); err == nil {
			extras, err = parsePEMCerts(extraRaw)
			if err != nil {
				return "", 4, fmt.Errorf("signer.pem invalid: %w", err)
			}
		}
	}
	for _, tokenPath := range matches {
		tokenDER, err := os.ReadFile(tokenPath)
		if err != nil {
			return "", 3, fmt.Errorf("%s not readable: %w", filepath.Base(tokenPath), err)
		}
		code, err := VerifyTSATokenDER(tokenDER, expectedData, roots, extras)
		if err != nil {
			return "", code, fmt.Errorf("%s: %w", filepath.Base(tokenPath), err)
		}
	}
	return "verified", 0, nil
}
