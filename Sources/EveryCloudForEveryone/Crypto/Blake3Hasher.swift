import Foundation
import BLAKE3

public struct Blake3Hasher: Sendable {

    public static let algorithm = "BLAKE3-XOF-1024"
    public static let digestByteCount = 128
    public static let digestHexCount = 256

    public static func hash(_ data: Data) -> String {
        var hasher = BLAKE3Hasher()
        hasher.update(Array(data))

        let digest = hasher.finalize(
            outputLength: digestByteCount
        )

        precondition(digest.count == digestByteCount)

        return digest.map {
            String(format: "%02x", $0)
        }.joined()
    }

    public static func hash(_ string: String) -> String {
        hash(Data(string.utf8))
    }

    public static func verify(
        data: Data,
        expectedHex: String
    ) -> Bool {

        guard expectedHex.utf8.count == digestHexCount,
              let expected = decodeHex(expectedHex),
              expected.count == digestByteCount else {
            return false
        }

        guard let actual = decodeHex(hash(data)) else {
            return false
        }

        var difference: UInt8 = 0

        for index in 0..<digestByteCount {
            difference |= actual[index] ^ expected[index]
        }

        return difference == 0
    }

    private static func decodeHex(_ hex: String) -> [UInt8]? {
        let bytes = Array(hex.utf8)

        guard bytes.count == digestHexCount else {
            return nil
        }

        var output = [UInt8]()
        output.reserveCapacity(digestByteCount)

        for index in stride(from: 0, to: bytes.count, by: 2) {
            guard let value = UInt8(
                String(decoding: bytes[index...index + 1], as: UTF8.self),
                radix: 16
            ) else {
                return nil
            }

            output.append(value)
        }

        return output
    }
}
