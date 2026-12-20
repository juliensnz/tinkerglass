// SPDX-License-Identifier: AGPL-3.0-or-later
// The phone's side of the pairing experiment, with the Network framework an iPhone app uses: a WebSocket in TLS. See tls.test.ts.
//   client <port> <identity.p12> [<sha256 of the goggles' certificate>]
import CryptoKit
import Foundation
import Network
import Security

setvbuf(stdout, nil, _IOLBF, 0)
func die(_ what: String) -> Never { print("error \(what)"); exit(1) }
func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }

let args = CommandLine.arguments
guard args.count >= 3, let port = NWEndpoint.Port(args[1]), let p12 = FileManager.default.contents(atPath: args[2]) else { die("usage") }
let pinned = args.count > 3 ? args[3] : nil

var items: CFArray?
let options = [kSecImportExportPassphrase: "test", kSecImportToMemoryOnly: true] as [CFString: Any]
let imported = SecPKCS12Import(p12 as CFData, options as CFDictionary, &items)
guard imported == errSecSuccess, let item = (items as? [[String: Any]])?.first, let any = item[kSecImportItemIdentity as String] else { die("p12 \(imported)") }
let identity = any as! SecIdentity
var ownCertificate: SecCertificate?
SecIdentityCopyCertificate(identity, &ownCertificate)
let own = sha256(SecCertificateCopyData(ownCertificate!) as Data)

let queue = DispatchQueue(label: "client")
nonisolated(unsafe) var peer = Data()
let tls = NWProtocolTLS.Options()
let security = tls.securityProtocolOptions
sec_protocol_options_set_min_tls_protocol_version(security, .TLSv12)
sec_protocol_options_set_local_identity(security, sec_identity_create(identity)!)
// The goggles' certificate is their own: its hash is what counts, not who signed it.
sec_protocol_options_set_verify_block(security, { @Sendable _, trust, done in
    let chain = SecTrustCopyCertificateChain(sec_trust_copy_ref(trust).takeRetainedValue()) as? [SecCertificate]
    guard let leaf = chain?.first else { return done(false) }
    peer = sha256(SecCertificateCopyData(leaf) as Data)
    done(pinned == nil || pinned == hex(peer))
}, queue)

let parameters = NWParameters(tls: tls)
parameters.defaultProtocolStack.applicationProtocols.insert(NWProtocolWebSocket.Options(), at: 0)
let connection = NWConnection(to: .url(URL(string: "wss://127.0.0.1:\(port)/link")!), using: parameters)

@Sendable func receive(_ then: @escaping @Sendable (Data) -> Void) {
    connection.receiveMessage { data, context, _, error in
        let ws = context?.protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata
        guard let data, data.count == 32, ws?.opcode == .binary else { die("receive \(String(describing: error))") }
        then(data)
    }
}

@Sendable func pair() {
    let metadata = connection.metadata(definition: NWProtocolTLS.definition) as! NWProtocolTLS.Metadata
    let session = metadata.securityProtocolMetadata
    let label = "EXPORTER-tinkerglass-pair"
    guard let exported = label.withCString({ sec_protocol_metadata_create_secret(session, label.utf8.count, $0, 32) }) else { die("export") }
    let secret = Data(exported as DispatchData)
    let version = sec_protocol_metadata_get_negotiated_tls_protocol_version(session)
    receive { commit in
        let nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let binary = NWConnection.ContentContext(identifier: "nonce", metadata: [NWProtocolWebSocket.Metadata(opcode: .binary)])
        connection.send(content: nonce, contentContext: binary, isComplete: true, completion: .contentProcessed { _ in })
        receive { theirs in
            guard sha256(theirs) == commit else { die("commitment") }
            let mac = HMAC<SHA256>.authenticationCode(for: peer + own + theirs + nonce, using: SymmetricKey(data: secret))
            let number = mac.prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) } % 1_000_000
            print("version \(String(format: "%04x", version.rawValue))")
            print("exporter \(hex(secret))")
            print("peer \(hex(peer))")
            print("number \(String(format: "%06u", number))")
            exit(0)
        }
    }
}

connection.stateUpdateHandler = { @Sendable state in
    switch state {
    case .ready: pair()
    case .failed(let e), .waiting(let e): die("connection \(e)")
    default: break
    }
}
connection.start(queue: queue)
queue.asyncAfter(deadline: .now() + 15) { die("timeout") }
dispatchMain()
