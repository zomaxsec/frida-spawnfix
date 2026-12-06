import SwiftUI
import Network
import zlib

// dlzqv manager — configure frida-server port / magic rename / custom binary,
// package a ready-to-install .deb (the root installer applies the entitlement
// re-sign with ldid), and probe the live server port.

struct Prefs {
    var port: Int = 8899
    var magicName: String = ""
    var binaryPath: String = ""
}

@main
struct DLZQVApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

enum DebBuilder {

    // gzip via libz (deflateInit2 with windowBits 31 = gzip container)
    static func gzip(_ data: Data) -> Data? {
        var stream = z_stream()
        guard deflateInit2_(&stream, 9, Z_DEFLATED, 31, 8, Z_DEFAULT_STRATEGY,
                            ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK
        else { return nil }
        defer { deflateEnd(&stream) }
        var out = Data()
        let chunk = 1 << 16
        let src = [UInt8](data)
        var consumed = 0
        var done = false
        while !done {
            let n = min(chunk, src.count - consumed)
            var input: [UInt8] = n > 0 ? Array(src[consumed..<consumed+n]) : []
            var outChunk = [UInt8](repeating: 0, count: chunk)
            let produced = input.withUnsafeBufferPointer { ib -> Int in
                stream.next_in = UnsafeMutablePointer<Bytef>(mutating: ib.baseAddress)
                stream.avail_in = uInt(ib.count)
                return outChunk.withUnsafeMutableBufferPointer { ob -> Int in
                    stream.next_out = ob.baseAddress
                    stream.avail_out = uInt(ob.count)
                    let rc = deflate(&stream, n > 0 ? Z_NO_FLUSH : Z_FINISH)
                    if rc == Z_STREAM_END { done = true }
                    if rc != Z_OK && rc != Z_BUF_ERROR && rc != Z_STREAM_END { return -1 }
                    return ob.count - Int(stream.avail_out)
                }
            }
            if produced < 0 { return nil }
            if produced > 0 { out.append(contentsOf: outChunk[0..<produced]) }
            if n > 0 { consumed += n }
            if done || (n == 0 && produced == 0) { break }
        }
        return out
    }

    // ustar writer
    static func tar(entries: [(path: String, data: Data, mode: String, type: UInt8)]) -> Data {
        var out = Data()
        func block(_ b: inout [UInt8]) { out.append(contentsOf: b) }
        func zero() -> [UInt8] { [UInt8](repeating: 0, count: 512) }
        func octal(_ v: Int, at: Int, len: Int, b: inout [UInt8]) {
            let s = String(format: "%0\(len)lo", v)
            let bytes = Array(s.utf8)
            for (i, c) in bytes.enumerated() where i < len { b[at + i] = c }
        }
        func name(_ s: String, b: inout [UInt8]) {
            let bytes = Array(s.utf8)
            let n = min(bytes.count, 100)
            for i in 0..<n { b[i] = bytes[i] }
        }
        for e in entries {
            var b = zero()
            name(e.path, b: &b)
            b[100] = e.type
            octal(0o644, at: 100, len: 8, b: &b)   // mode placeholder, overridden below
            var modeBytes = [UInt8](e.mode.utf8)
            for (i, c) in modeBytes.enumerated() where i < 8 { b[100 + i] = c }
            octal(e.data.count, at: 124, len: 12, b: &b)
            octal(0, at: 136, len: 12, b: &b)      // mtime
            b[156] = e.type                        // '0' file, '5' dir
            // checksum: spaces first, then sum
            for i in 148..<156 { b[i] = 0x20 }
            var sum = 0
            for byte in b { sum += Int(byte) }
            let cs = String(format: "%06o", sum) + "\0 "
            let csb = Array(cs.utf8)
            for (i, c) in csb.enumerated() where i < 8 { b[148 + i] = c }
            out.append(contentsOf: b)
            let pad = (512 - e.data.count % 512) % 512
            if pad > 0 { out.append(contentsOf: [UInt8](repeating: 0, count: pad)) }
        }
        out.append(contentsOf: [UInt8](repeating: 0, count: 1024))  // two zero blocks close the tar
        return out
    }

    static func name(_ s: String, b: inout [UInt8]) {
        let bytes = Array(s.utf8)
        let n = min(bytes.count, 32)
        for i in 0..<n { b[i] = bytes[i] }
    }

    // ar wrapper = the .deb
    static func ar(_ members: [(name: String, data: Data)]) -> Data {
        var out = Data("!<arch>\n".utf8)
        for m in members {
            var h = [UInt8](repeating: 0x20, count: 60)
            let n = Array(m.name.utf8); for i in 0..<min(n.count, 16) { h[i] = n[i] }
            let ts = Array(String(Int(Date().timeIntervalSince1970)).utf8)
            for i in 0..<min(ts.count, 12) { h[16 + i] = ts[i] }
            let uid = Array("0".utf8);    for i in 0..<min(uid.count, 6) { h[28 + i] = uid[i] }
            let gid = Array("0".utf8);    for i in 0..<min(gid.count, 6) { h[34 + i] = gid[i] }
            let md = Array("100644".utf8);for i in 0..<min(md.count, 8) { h[40 + i] = md[i] }
            let sz = Array(String(m.data.count).utf8)
            for i in 0..<min(sz.count, 10) { h[48 + i] = sz[i] }
            h[58] = 0x60; h[59] = 0x60                  // "`\n" magic
            out.append(contentsOf: h)
            out.append(m.data)
            if m.data.count % 2 == 1 { out.append(0x0a) }
        }
        return out
    }

    static func replace(_ data: Data, from: String, to: String) -> Data {
        guard let f = from.data(using: .utf8), let t = to.data(using: .utf8) else { return data }
        var out = Data()
        var i = 0
        let body = [UInt8](data)
        while i < body.count {
            if i + f.count <= body.count, Array(body[i..<i+f.count]) == [UInt8](f) {
                out.append(t)
                i += f.count
            } else {
                out.append(body[i])
                i += 1
            }
        }
        return out
    }

    // Build the full .deb with the user's settings. The deb's postinst (root side)
    // performs the ldid entitlement re-sign at Filza-install time.
    static func buildDeb(port: Int, magic: String, serverBinary: Data, agentBinary: Data?) -> Data? {
        var bin = serverBinary
        var agent = agentBinary
        if magic.count == 5, magic.lowercased() != "frida" {
            bin = replace(bin, from: "frida", to: magic)
            agent = agent.map { replace($0, from: "frida", to: magic) }
        }
        let control = """
        Package: re.dlzqv.server
        Version: 17.31.0-1
        Architecture: iphoneos-arm64
        Description: dlzqv server - frida-server with the spawn fix. Installer re-signs \
        with com.apple.private.set-exception-port (EXC_GUARD spawn fix). Port \(port), \
        rename tag \(magic.isEmpty ? "none" : magic).
        Depends: firmware (>= 14.0), ldid, sed, grep, awk
        Maintainer: lab
        Section: Tools

        """
        let postinst = """
        #!/bin/sh
        set -e
        JB=$(ls -d /private/var/containers/Bundle/Application/.jbroot-* 2>/dev/null | head -1)
        ENTS=/var/mobile/tmp/dlzqv_ents.xml
        mkdir -p /var/mobile/tmp
        ldid -e /usr/sbin/dlzqv-server > "$ENTS" 2>/dev/null || \
          echo '<?xml version="1.0"?><plist version="1.0"><dict></dict></plist>' > "$ENTS"
        grep -q set-exception-port "$ENTS" || \
          awk '{l[NR]=$0} END{last=0; for(i=NR;i>=1;i--) if(l[i]~/<\\/dict>/){last=i;break}; \
          for(i=1;i<=NR;i++){ if(i==last){print "<key>com.apple.private.set-exception-port</key>";print "<true/>"} print l[i]}}' \
          "$ENTS" > "$ENTS.new"
        cp /usr/sbin/dlzqv-server /var/mobile/tmp/dlzqv-server.bak
        ldid -S"$ENTS.new" /usr/sbin/dlzqv-server
        jb=$(ls -d /private/var/containers/Bundle/Application/.jbroot-* 2>/dev/null | head -1)
        [ -n "$jb" ] && "$jb/usr/bin/jbctl" trustcache add /usr/sbin/dlzqv-server 2>/dev/null || true
        cat > /Library/LaunchDaemons/re.dlzqv.server.plist <<PLIST
        <?xml version="1.0"?><plist version="1.0"><dict>
        <key>Label</key><string>re.dlzqv.server</string>
        <key>ProgramArguments</key><array>
        <string>/usr/sbin/dlzqv-server</string><string>-l</string><string>0.0.0.0:\(port)</string>
        </array>
        <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
        </dict></plist>
        PLIST
        launchctl bootout system/re.dlzqv.server 2>/dev/null || true
        launchctl load /Library/LaunchDaemons/re.dlzqv.server.plist
        echo "installed - port \(port)"
        exit 0
        """
        var dataEntries: [(path: String, data: Data, mode: String, type: UInt8)] = []
        dataEntries.append(("./DEBIAN/control", Data(control.utf8), "644", 0x30))
        dataEntries.append(("./DEBIAN/postinst", Data(postinst.utf8), "755", 0x30))
        dataEntries.append(("./usr/sbin/dlzqv-server", bin, "755", 0x30))
        if let a = agent { dataEntries.append(("./usr/sbin/dlzqv-agent.dylib", a, "755", 0x30)) }
        let prefs = """
        <?xml version="1.0"?><plist version="1.0"><dict>
        <key>port</key><integer>\(port)</integer>
        <key>magicName</key><string>\(magic)</string>
        </dict></plist>
        """
        dataEntries.append(("./var/mobile/Library/Preferences/dlzqv.plist", Data(prefs.utf8), "644", 0x30))
        guard let controlGz = gzip(tar(entries: [dataEntries[0], dataEntries[1]])),
              let dataGz = gzip(tar(entries: Array(dataEntries.dropFirst(2))))
        else { return nil }
        let debianBinary = Data("2.0\n".utf8)
        return ar([
            ("debian-binary", debianBinary),
            ("control.tar.gz", controlGz),
            ("data.tar.gz", dataGz),
        ])
    }
}

struct ContentView: View {
    @State private var port = "8899"
    @State private var magic = ""
    @State private var status = ""
    @State private var debURL: URL?
    @State private var serverData: Data?
    @State private var agentData: Data?
    @State private var showShare = false
    @State private var probe = NWConnection(host: "127.0.0.1", port: 8899, using: .tcp)

    var body: some View {
        NavigationStack {
            Form {
                Section("server") {
                    TextField("port", text: $port).keyboardType(.numberPad)
                    TextField("magic name (5 letters, empty = none)", text: $magic)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section("probe") {
                    Text(status).font(.footnote.monospaced())
                    Button("probe 127.0.0.1:\(port)") { probePort(Int(port) ?? 8899) }
                }
                Section("package") {
                    Button("load bundled server binary") { loadBundled() }
                    Button("build .deb") { buildDeb() }
                    .disabled(serverData == nil)
                    if let u = debURL { ShareLink(item: u) { Text("share .deb (open in Filza)") } }
                }
                Section {
                    Text("install flow: share the .deb -> Filza -> install. The root installer "
                       + "re-signs the binary with com.apple.private.set-exception-port "
                       + "(the spawn fix) and registers launchd on your port.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("dlzqv")
        }
    }

    func probePort(_ p: Int) {
        status = "probing…"
        let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(p)) ?? 8899, using: .tcp)
        c.stateUpdateHandler = { st in
            switch st {
            case .ready: status = "port \(p): OPEN (frida-server answering)"
            case .failed(let e): status = "port \(p): closed (\(e))"
            case .waiting: status = "port \(p): filtered/no answer"
            default: break
            }
            c.cancel()
        }
        c.start(queue: .main)
    }

    func loadBundled() {
        if let u = Bundle.main.url(forResource: "frida-server", withExtension: "bin") {
            serverData = try? Data(contentsOf: u)
        }
        if let u = Bundle.main.url(forResource: "frida-agent", withExtension: "dylib.bin") {
            agentData = try? Data(contentsOf: u)
        }
        status = serverData != nil
            ? "loaded server binary (\(serverData!.count) bytes)"
            : "no bundled binary in this IPA - paste a binaryPath in the deb flow"
    }

    func buildDeb() {
        guard let srv = serverData else { status = "load a server binary first"; return }
        status = "building deb…"
        DispatchQueue.global().async {
            let deb = DebBuilder.buildDeb(port: Int(port) ?? 8899, magic: magic,
                                          serverBinary: srv, agentBinary: agentData)
            DispatchQueue.main.async {
                if let d = deb {
                    let url = FileManager.default
                        .urls(for: .documentDirectory, in: .userDomainMask)[0]
                        .appendingPathComponent("dlzqv-server.deb")
                    try? d.write(to: url)
                    debURL = url
                    status = "deb ready (\(d.count) bytes)"
                    showShare = true
                } else { status = "deb build failed" }
            }
        }
    }
}
