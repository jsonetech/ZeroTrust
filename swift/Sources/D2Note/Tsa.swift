import COpenSSL
import Foundation

public enum D2NoteTsa {
    private static func loadPemCerts(path: String) -> [OpaquePointer]? {
        guard let bio = BIO_new_file(path, "r") else { return nil }
        defer { BIO_free(bio) }
        var certs: [OpaquePointer] = []
        while let cert = PEM_read_bio_X509(bio, nil, nil, nil) {
            certs.append(cert)
        }
        return certs.isEmpty ? nil : certs
    }

    public static func verifyBundleTsaTokens(
        bundleDir: String,
        expectedData: [UInt8]
    ) -> (status: String, exitCode: Int, error: String?) {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: bundleDir) else {
            return ("absent", 0, nil)
        }
        let tokens = items.filter { $0.hasPrefix("token-") && $0.hasSuffix(".tsr") }.sorted()
        if tokens.isEmpty {
            return ("absent", 0, nil)
        }
        let rootsPath = (bundleDir as NSString).appendingPathComponent("roots.pem")
        guard fm.fileExists(atPath: rootsPath) else {
            return ("present_unverified", 0, nil)
        }
        guard let store = X509_STORE_new() else {
            return ("", D2NoteQuorum.exitCrypto, "failed to allocate X509_STORE")
        }
        defer { X509_STORE_free(store) }
        guard let rootCerts = loadPemCerts(path: rootsPath) else {
            return ("", D2NoteQuorum.exitFormat, "roots.pem invalid or unreadable")
        }
        for c in rootCerts {
            X509_STORE_add_cert(store, c)
            X509_free(c)
        }

        let signerPath = (bundleDir as NSString).appendingPathComponent("signer.pem")
        var extraCerts: [OpaquePointer] = []
        if fm.fileExists(atPath: signerPath) {
            guard let loaded = loadPemCerts(path: signerPath) else {
                return ("", D2NoteQuorum.exitFormat, "signer.pem invalid or unreadable")
            }
            extraCerts = loaded
        }
        defer {
            for c in extraCerts { X509_free(c) }
        }

        for name in tokens {
            let tokPath = (bundleDir as NSString).appendingPathComponent(name)
            guard let bio = BIO_new_file(tokPath, "rb") else {
                return ("", D2NoteQuorum.exitRead, "\(name): not readable")
            }
            let resp = d2i_TS_RESP_bio(bio, nil)
            BIO_free(bio)
            guard let resp else {
                return ("", D2NoteQuorum.exitFormat, "\(name): TSA token is not valid DER TimeStampResp")
            }
            defer { TS_RESP_free(resp) }
            guard let info = TS_RESP_get_tst_info(resp) else {
                let st = TS_RESP_get_status_info(resp)
                let statusInt = st.flatMap { TS_STATUS_INFO_get0_status($0) }.map { ASN1_INTEGER_get($0) } ?? -1
                if statusInt != 0 && statusInt != 1 {
                    return ("", D2NoteQuorum.exitCrypto, "\(name): TSA refused request with PKI status \(statusInt)")
                }
                return ("", D2NoteQuorum.exitFormat, "\(name): TSA response contains no timeStampToken")
            }

            if let gt = TS_TST_INFO_get_time(info) {
                var tmVal = tm()
                if ASN1_TIME_to_tm(gt, &tmVal) == 1 {
                    let epoch = timegm(&tmVal)
                    if let param = X509_STORE_get0_param(store) {
                        X509_VERIFY_PARAM_set_time(param, epoch)
                    }
                }
            }

            guard let ctx = TS_VERIFY_CTX_new() else {
                return ("", D2NoteQuorum.exitCrypto, "failed to allocate TS_VERIFY_CTX")
            }
            TS_VERIFY_CTX_add_flags(ctx, Int32(TS_VFY_SIGNATURE | TS_VFY_DATA | TS_VFY_VERSION))
            X509_STORE_up_ref(store)
            TS_VERIFY_CTX_set0_store(ctx, store)

            let dataBio = expectedData.withUnsafeBytes { ptr in
                BIO_new_mem_buf(ptr.baseAddress, Int32(expectedData.count))
            }
            TS_VERIFY_CTX_set0_data(ctx, dataBio)
            let ok = TS_RESP_verify_response(ctx, resp)
            TS_VERIFY_CTX_free(ctx)
            if ok != 1 {
                return ("", D2NoteQuorum.exitCrypto, "\(name): TSA token failed RFC 3161 CMS/X.509 verification")
            }
        }
        return ("verified", 0, nil)
    }
}
