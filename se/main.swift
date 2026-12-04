// kp-se: Secure Enclave sealing for kp.
//
// A P-256 key-agreement key is created inside the Secure Enclave with access
// control [privateKeyUsage, biometryCurrentSet]. Its private half never leaves
// the Enclave; `dataRepresentation` is an opaque blob only this Mac's Enclave
// can use, and only after a Touch ID match (invalidated if fingerprints change).
//
// seal: ECIES — ephemeral P-256 key ⨯ Enclave public key → HKDF-SHA256 →
// AES-256-GCM. Needs only the public key, so no Touch ID prompt.
// open: one Touch ID prompt (shared LAContext) unseals every given blob.
//
//   kp-se seal <keyfile>   stdin: secret          stdout: base64 blob
//   kp-se open <keyfile>   stdin: {"name":"blob"} stdout: {"name":"secret"}
//
// <keyfile> is created on first seal. KP_SE_TEST_KEY=1 creates a key without
// the biometry requirement (tests only; existing keys keep their policy).
import CryptoKit
import Foundation
import LocalAuthentication

let info = Data("kp-se-v1".utf8)

func fail(_ msg: String, _ code: Int32 = 1) -> Never {
    FileHandle.standardError.write(Data("kp-se: \(msg)\n".utf8))
    exit(code)
}

func loadOrCreateKey(_ path: String, create: Bool, context: LAContext? = nil) throws
    -> SecureEnclave.P256.KeyAgreement.PrivateKey
{
    let url = URL(fileURLWithPath: path)
    if let data = try? Data(contentsOf: url) {
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: data, authenticationContext: context)
    }
    guard create else { fail("no Secure Enclave key at \(path): run `kp signin`") }
    guard SecureEnclave.isAvailable else { fail("no Secure Enclave on this Mac") }
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage, .biometryCurrentSet]
    if ProcessInfo.processInfo.environment["KP_SE_TEST_KEY"] == "1" { flags = [.privateKeyUsage] }
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err)
    else { throw err!.takeRetainedValue() as Error }
    let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
    FileManager.default.createFile(
        atPath: path, contents: key.dataRepresentation, attributes: [.posixPermissions: 0o600])
    return key
}

func symmetricKey(_ shared: SharedSecret, eph: Data, recipient: Data) -> SymmetricKey {
    shared.hkdfDerivedSymmetricKey(
        using: SHA256.self, salt: info, sharedInfo: eph + recipient, outputByteCount: 32)
}

func seal(_ secret: Data, to pub: P256.KeyAgreement.PublicKey) throws -> Data {
    let eph = P256.KeyAgreement.PrivateKey()
    let shared = try eph.sharedSecretFromKeyAgreement(with: pub)
    let ephPub = eph.publicKey.x963Representation
    let key = symmetricKey(shared, eph: ephPub, recipient: pub.x963Representation)
    return ephPub + (try AES.GCM.seal(secret, using: key).combined!)
}

func open(_ blob: Data, with priv: SecureEnclave.P256.KeyAgreement.PrivateKey) throws -> Data {
    guard blob.count > 65 + 28 else { throw CocoaError(.coderInvalidValue) }
    let ephPub = blob.prefix(65)
    let eph = try P256.KeyAgreement.PublicKey(x963Representation: ephPub)
    let shared = try priv.sharedSecretFromKeyAgreement(with: eph)
    let key = symmetricKey(shared, eph: Data(ephPub), recipient: priv.publicKey.x963Representation)
    return try AES.GCM.open(AES.GCM.SealedBox(combined: blob.dropFirst(65)), using: key)
}

let args = CommandLine.arguments
guard args.count == 3 else { fail("usage: kp-se seal|open <keyfile>", 2) }
let input = FileHandle.standardInput.readDataToEndOfFile()

do {
    switch args[1] {
    case "seal":
        let key = try loadOrCreateKey(args[2], create: true)
        print(try seal(input, to: key.publicKey).base64EncodedString())
    case "open":
        guard let blobs = try JSONSerialization.jsonObject(with: input) as? [String: String] else {
            fail("open: stdin must be a JSON object of name → base64 blob", 2)
        }
        let ctx = LAContext()
        ctx.localizedReason = "unlock your KeePass databases"
        let key = try loadOrCreateKey(args[2], create: false, context: ctx)
        var out: [String: String] = [:]
        for (name, b64) in blobs {
            guard let blob = Data(base64Encoded: b64) else { fail("open: \(name): bad base64") }
            out[name] = String(decoding: try open(blob, with: key), as: UTF8.self)
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: out))
    default:
        fail("usage: kp-se seal|open <keyfile>", 2)
    }
} catch {
    fail("\(args[1]): \(error.localizedDescription)")
}
