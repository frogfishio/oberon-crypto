// Answers one question a line with Apple CryptoKit and Security, as a second opinion on a row of the tests:
//   echo "x25519 SCALAR U" | swift public_oracle.swift
// Bytes are hexadecimal, "-" is none. The cases below say what each question takes.
import CryptoKit
import Foundation
import Security

func bytes(_ s: Substring) -> Data {
    if s == "-" { return Data() }
    var out = Data(), rest = s
    while !rest.isEmpty { out.append(UInt8(rest.prefix(2), radix: 16)!); rest = rest.dropFirst(2) }
    return out
}
func hex(_ d: Data) -> String { d.isEmpty ? "-" : d.map { String(format: "%02x", $0) }.joined() }

while let line = readLine() {
    let a = line.split(separator: " "), b = a.dropFirst().map(bytes)
    var answer = "refused"
    do {
        switch a[0] {
        case "x25519":
            let k = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: b[0])
            let u = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: b[1])
            answer = try k.sharedSecretFromKeyAgreement(with: u).withUnsafeBytes { hex(Data($0)) }
        case "edpublic":
            answer = hex(try Curve25519.Signing.PrivateKey(rawRepresentation: b[0]).publicKey.rawRepresentation)
        case "edsign":
            answer = hex(try Curve25519.Signing.PrivateKey(rawRepresentation: b[0]).signature(for: b[1]))
        case "edverify":
            answer = try Curve25519.Signing.PublicKey(rawRepresentation: b[0]).isValidSignature(b[2], for: b[1]) ? "ok" : "refused"
        case "p256sign":
            answer = hex(try P256.Signing.PrivateKey(rawRepresentation: b[0]).signature(for: b[1]).rawRepresentation)
        case "p384sign":
            answer = hex(try P384.Signing.PrivateKey(rawRepresentation: b[0]).signature(for: b[1]).rawRepresentation)
        case "p256fixed":
            answer = try P256.Signing.PublicKey(x963Representation: b[0]).isValidSignature(.init(rawRepresentation: b[2]), for: SHA256.hash(data: b[1])) ? "ok" : "refused"
        case "p256der":
            answer = try P256.Signing.PublicKey(x963Representation: b[0]).isValidSignature(.init(derRepresentation: b[2]), for: SHA256.hash(data: b[1])) ? "ok" : "refused"
        case "p384fixed":
            answer = try P384.Signing.PublicKey(x963Representation: b[0]).isValidSignature(.init(rawRepresentation: b[2]), for: SHA384.hash(data: b[1])) ? "ok" : "refused"
        case "p384der":
            answer = try P384.Signing.PublicKey(x963Representation: b[0]).isValidSignature(.init(derRepresentation: b[2]), for: SHA384.hash(data: b[1])) ? "ok" : "refused"
        case "rsa1", "rsa2", "rsa3", "rsa4", "rsa5", "rsa6":
            let schemes: [SecKeyAlgorithm] = [
                .rsaSignatureDigestPKCS1v15SHA256, .rsaSignatureDigestPKCS1v15SHA384, .rsaSignatureDigestPKCS1v15SHA512,
                .rsaSignatureDigestPSSSHA256, .rsaSignatureDigestPSSSHA384, .rsaSignatureDigestPSSSHA512]
            let kind = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic] as CFDictionary
            if let key = SecKeyCreateWithData(b[0] as CFData, kind, nil),
               SecKeyVerifySignature(key, schemes[Int(a[0].suffix(1))! - 1], b[1] as CFData, b[2] as CFData, nil) { answer = "ok" }
        case "mlkem768public":   // seed
            answer = hex(try MLKEM768.PrivateKey(seedRepresentation: b[0], publicKey: nil).publicKey.rawRepresentation)
        case "mlkem768open":   // seed, ciphertext
            answer = try MLKEM768.PrivateKey(seedRepresentation: b[0], publicKey: nil).decapsulate(b[1]).withUnsafeBytes { hex(Data($0)) }
        case "mlkem768seal":   // public key; the answer is the ciphertext and the secret
            let r = try MLKEM768.PublicKey(rawRepresentation: b[0]).encapsulate()
            answer = hex(r.encapsulated) + " " + r.sharedSecret.withUnsafeBytes { hex(Data($0)) }
        default: answer = "unknown"
        }
    } catch {}
    print(answer)
}
