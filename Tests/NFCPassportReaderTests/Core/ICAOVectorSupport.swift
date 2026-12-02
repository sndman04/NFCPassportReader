import Foundation
import XCTest
import OpenSSL
import PassportTestSupport
@testable import NFCPassportReader

// Only public standards examples or generated test material belong in this bundle.
// Never include fixture values in assertion messages or XCTest attachments.
struct ICAOVector {
    let fields: [String: String]
    init(_ name: String) throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "icao9303", withExtension: "json", subdirectory: "Fixtures"))
        let all = try JSONDecoder().decode([String: [String: String]].self, from: Data(contentsOf: url))
        fields = try XCTUnwrap(all[name], "Missing named standards fixture")
    }
    func bytes(_ name: String) throws -> [UInt8] {
        let value = try XCTUnwrap(fields[name], "Missing standards fixture field")
        let bytes = hexRepToBin(value)
        guard bytes.count * 2 == value.count else { throw VectorError.invalidFixture }
        return bytes
    }
    var isDH: Bool { fields["kind"] == "DH" }
    func parameters() throws -> OpaquePointer {
        try isDH ? OpenSSLUtils.generateDHXKeyPair(rfc5114Group: 1) : OpenSSLUtils.generateECKeyPair(curveNID: NID_brainpoolP256r1)
    }
}

enum VectorError: Error { case invalidFixture }

// Import only published test key pairs; validate their private/public consistency.
func importVectorKey(parameters: OpaquePointer, privateBytes: [UInt8], publicBytes: [UInt8], isDH: Bool) throws -> OpaquePointer {
    try privateBytes.withUnsafeBufferPointer { secret in
        try publicBytes.withUnsafeBufferPointer { pub in
            try XCTUnwrap(NFCPRTestImportKey(parameters, secret.baseAddress, secret.count, pub.baseAddress, pub.count, isDH ? 1 : 0), "Invalid published key pair")
        }
    }
}

// RFC 5114 section 2.1 public key with synthetic chip exponent 17.
enum LeadingZeroDHVector {
    static let chipPublic = hexRepToBin(
        "3e4685cf4c9ee2a51ba5e2ef2d4eafb2d31377c67aaa47ce216df6ff52fed407" +
        "91b263b8dc891cf7ffc9018de6dd92a9756af3bdaaf3e337f6de3381985e4144" +
        "5599c44e6edfc50488a2b94c613be6cbba29a1fa8f01b3ef35473384432aa413" +
        "950c7c813b3fb2327fc496ef41f80c344a463536c68463cd7678e1142b9e16a9"
    )
}
