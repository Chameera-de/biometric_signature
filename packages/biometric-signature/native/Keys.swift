import CryptoKit
import Foundation
import LocalAuthentication
import Security

private typealias Key = SecureEnclave.P256.Signing.PrivateKey

// Only fixed-size X9.63 public keys and raw P-256 signatures cross the ABI.
@_cdecl("bs_keys_v1")
public func keys(_ op: Int32, _ name: UnsafePointer<CChar>,
                 _ reason: UnsafePointer<CChar>, _ input: UnsafePointer<UInt8>,
                 _ count: Int, _ output: UnsafeMutablePointer<UInt8>) -> Int32 {
    autoreleasepool {
        let prompt = String(cString: reason)
        let context = LAContext()
        context.localizedReason = prompt
        context.localizedFallbackTitle = ""
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "biometric-signature.rust.p256.v1",
            kSecAttrAccount: String(cString: name),
            kSecUseDataProtectionKeychain: true
        ]
        do {
            switch op {
            case 0, 1:
                guard SecureEnclave.isAvailable else { return -1 }
                var error: NSError?
                guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
                    else { return -1 }
                if op == 0 { return 0 }
                var failure: Unmanaged<CFError>?
                guard let acl = SecAccessControlCreateWithFlags(nil,
                    kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                    [.privateKeyUsage, .biometryCurrentSet], &failure) else {
                    failure?.release()
                    return -2
                }
                let key = try Key(accessControl: acl, authenticationContext: context)
                var item = query
                item[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                item[kSecValueData] = key.dataRepresentation
                let status = SecItemAdd(item as CFDictionary, nil)
                guard status == errSecSuccess else { return status }
                key.publicKey.x963Representation.copyBytes(to: output, count: 65)
            case 2, 3:
                var lookup = query
                lookup[kSecReturnData] = true
                var result: CFTypeRef?
                let status = SecItemCopyMatching(lookup as CFDictionary, &result)
                guard status == errSecSuccess else { return status }
                guard let blob = result as? Data else { return -2 }
                let key = try Key(dataRepresentation: blob, authenticationContext: context)
                if op == 2 {
                    key.publicKey.x963Representation.copyBytes(to: output, count: 65)
                } else {
                    let signature = try key.signature(for: Data(bytes: input, count: count))
                    signature.rawRepresentation.copyBytes(to: output, count: 64)
                }
            case 4:
                return SecItemDelete(query as CFDictionary)
            case 5:
                let key = try P256.Signing.PublicKey(x963Representation: Data(bytes: output, count: 65))
                let sig = try P256.Signing.ECDSASignature(rawRepresentation: Data(bytes: output + 65, count: 64))
                return key.isValidSignature(sig, for: Data(bytes: input, count: count)) ? 0 : -3
            default: return -2
            }
            return 0
        } catch let error as NSError {
            if error.domain == NSOSStatusErrorDomain { return Int32(clamping: error.code) }
            if error.domain == LAError.errorDomain { return errSecAuthFailed }
            return -2
        }
    }
}
