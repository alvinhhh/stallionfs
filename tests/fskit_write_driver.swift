// Direct real-core callbacks on owned disposable images; no installed routing.
import Foundation
@preconcurrency import FSKit
import SFSImage
import Darwin

@_silgen_name("sfs_diag_fault") func fault(_ kind: Int32, _ nth: Int32)
@_silgen_name("sfs_diag_hit") func hits() -> Int32
@_silgen_name("sfs_diag_fences") func fences() -> Int32
func need(_ condition: @autoclosure () -> Bool, _ message: String, file: StaticString = #fileID, line: UInt = #line) {
    if !condition() { fatalError(message, file: file, line: line) }
}
#if STALLION_CONTEXT_HANDLERS && STALLION_RESULT_MASK_TRACE
func resultMaskTrace(_ text: String) {
    let bytes = Array(("RESULT_MASK " + text + "\n").utf8)
    bytes.withUnsafeBytes { buffer in
        var offset = 0
        while offset < buffer.count {
            let written = Darwin.write(STDERR_FILENO, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
            if written < 0 && errno == EINTR { continue }
            need(written > 0, "result mask trace write failed")
            offset += written
        }
    }
}
#endif
func code(_ error: Error?) -> Int { (error as NSError?)?.code ?? 0 }
let fixtureFileSystemIdentity = try! StallionFileSystemIdentity(extensionAttributes: ["FSShortName": "sfsro27"])
func fixtureFileSystem(accessPolicy: StallionFileSystem.AccessPolicy = .readOnly, identity: StallionFileSystemIdentity = fixtureFileSystemIdentity) -> StallionFileSystem {
    StallionFileSystem(identity: .success(identity), accessPolicy: accessPolicy)
}
func checkVolumeStatistics(_ volume: StallionVolume, identity: StallionFileSystemIdentity = fixtureFileSystemIdentity) {
    for _ in 0..<32 {
        let s = volume.volumeStatistics
        need(s.fileSystemTypeName == identity.rawValue && s.blockSize == 4096 && s.ioSize == 4096,
             "constant statistics retain the admitted package identity and block sizes")
        need(s.totalBlocks == 0 && s.availableBlocks == 0 && s.freeBlocks == 0 && s.usedBlocks == 0 &&
             s.totalBytes == 0 && s.availableBytes == 0 && s.freeBytes == 0 && s.usedBytes == 0 &&
             s.totalFiles == 0 && s.freeFiles == 0 && s.fileSystemSubType == 0 &&
             volume.supportedVolumeCapabilities.doesNotSupportVolumeSizes,
             "unsupported capacity fields retain their defaults")
        s.totalBlocks = 123; s.blockSize = 8192
    }
}
func wait<T>(_ operation: (@escaping (T) -> Void) -> Void) -> T {
    let done = DispatchSemaphore(value: 0); var result: T?
    operation { result = $0; done.signal() }
    need(done.wait(timeout: .now() + 20) == .success, "callback timed out")
    return result!
}
func uuid(_ r: sfs_result) -> UUID {
    let b = rawBytes(r.uuid)
    return UUID(uuid: (b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]))
}
struct Fixture {
    let url: URL
    let id: UInt64
    let identity: UUID
    init(_ parent: URL, _ name: String, mode: UInt32 = 0o600, acl: Bool = false, owner: uid_t = geteuid(), extra: Bool = false, sourceFlags: UInt32 = 0, rootFlags: UInt32 = 0, rootMode: UInt32 = 0o700, rootACL: Bool = false, directory: Bool = false, capacity: UInt64 = 16 * 1024 * 1024, xattrProfile: Bool = false) throws {
        fault(0, 0); url = parent.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        var h: OpaquePointer?, r = sfs_result(), m = sfs_metadata_initial(), inode: UInt64 = 0
        m.mode = UInt32(S_IFDIR) | (xattrProfile ? mode : rootMode); m.uid = xattrProfile ? owner : geteuid(); m.gid = getegid(); m.flags = xattrProfile ? sourceFlags : rootFlags
        need(sfs_image_create_metadata_version(url.path, "image.sfs", capacity, 6, &m, &h, &r) == SFS_OK, "create disposable")
        need(sfs_image_begin(h, &r) == SFS_OK, "begin producer")
        m.mode = UInt32(S_IFREG) | mode; m.uid = owner; m.flags = sourceFlags
        need(sfs_image_add_metadata(h, 1, "file", 4, SFS_FILE, &m, &inode, &r) == SFS_OK, "create regular")
        let fileID = inode; id = fileID
        need(sfs_image_link(h, inode, 1, "alias", 5, &r) == SFS_OK, "create alias")
        need(sfs_image_set_xattr(h, fileID, "note", 4, "value", 5, &r) == SFS_OK, "regular opaque xattr")
        if extra { need(sfs_image_add_metadata(h, 1, "extra", 5, SFS_FILE, &m, &inode, &r) == SFS_OK, "extra capacity operand") }
        m.mode = UInt32(S_IFLNK) | (xattrProfile ? mode : 0o700); m.uid = xattrProfile ? owner : geteuid(); m.flags = xattrProfile ? sourceFlags : 0
        need(sfs_image_symlink_metadata(h, 1, "link", 4, "file", 4, &m, &inode, &r) == SFS_OK, "create symlink")
        var xattrOwners = [UInt64(1), inode]
        if directory {
            m.mode = UInt32(S_IFDIR) | (xattrProfile ? mode : 0o700)
            need(sfs_image_add_metadata(h, 1, "dir", 3, SFS_DIRECTORY, &m, &inode, &r) == SFS_OK, "namespace fixture directory")
            xattrOwners.append(inode)
        }
        if xattrProfile { for target in xattrOwners {
            need(sfs_image_set_xattr(h,target,"note",4,"value",5,&r) == SFS_OK,"nonregular opaque xattr fixture")
            need(sfs_image_set_xattr(h,target,"com.apple.ResourceFork",22,"inherited",9,&r) == SFS_OK,"inherited nonregular opaque resource fork")
            if acl { need(sfs_image_set_xattr(h,target,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"nonregular ACL fixture") }
        } }
        if rootACL { need(sfs_image_set_xattr(h, 1, "com.apple.system.Security", 25, nil, 0, &r) == SFS_OK, "parent security descriptor") }
        if acl {
            let key = Data("com.apple.system.Security".utf8)
            need(key.withUnsafeBytes { sfs_image_set_xattr(h, fileID, $0.baseAddress, $0.count, nil, 0, &r) } == SFS_OK, "create security descriptor")
        }
        need(sfs_image_write(h, id, 0, "original", 8, &r) == SFS_OK, "producer data")
        need(sfs_image_commit(h, &r) == SFS_OK, "producer commit"); identity = uuid(r)
        need(sfs_image_close(h, &r) == SFS_OK, "producer close")
    }
    func contents() -> Data {
        fault(0, 0); var h: OpaquePointer?, r = sfs_result(), m = sfs_metadata_entry()
        need(sfs_image_open_readonly(url.path, "image.sfs", &h, &r) == SFS_OK, "reopen selected image")
        need(sfs_image_stat_metadata(h, 0, id, &m, &r) == SFS_OK && m.entry.size <= 2 * 1024 * 1024, "reopened size")
        var bytes = Data(count: Int(m.entry.size)), offset = 0
        while offset < bytes.count {
            var count = 0; let length = min(65536, bytes.count - offset)
            let status = bytes.withUnsafeMutableBytes { sfs_image_read(h, 0, id, UInt64(offset), $0.baseAddress!.advanced(by: offset), length, &count, &r) }
            need(status == SFS_OK && count == length, "reopened bytes"); offset += count
        }
        need(sfs_image_close(h, &r) == SFS_OK, "reopen close"); return bytes
    }
}
#if STALLION_CONTEXT_HANDLERS
func seekAccess(_ volume: StallionVolume, _ item: FSItem, offset: off_t, region: FSVolume.SeekRegion,
                expected: off_t? = nil, error: Int32 = 0, caller: CallerIdentity? = nil, caseLine: UInt = #line) {
    let before = volume.anchor
    let identity = caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    var supplied: off_t?, replies = 0
    let _: Bool = wait { done in volume.enqueue { volume.preparedSeekOffsetForTesting = { supplied = $0 }; done(true) } }
    let result: (FSSeekRegionResult?,Error?) = wait { done in
        volume.seekResultForTesting(item,offset:offset,region:region,caller:identity) {
            replies += 1; done(($0,$1))
        }
    }
    let _: Bool = wait { done in volume.enqueue { volume.preparedSeekOffsetForTesting = nil; done(true) } }
    let regionName = region == .data ? "data" : region == .hole ? "hole" : "unknown"
    let details = "line=\(caseLine) offset=\(offset) region=\(regionName) uid=\(identity.uid) gid=\(identity.gid) expected_errno=\(error) actual_errno=\(code(result.1)) expected_offset=\(expected.map { String($0) } ?? "nil") supplied_offset=\(supplied.map { String($0) } ?? "nil") result_present=\(result.0 != nil) replies=\(replies)"
    need(replies == 1 && code(result.1) == Int(error) && (result.0 != nil) == (error == 0),"seek real SDK result/error and one reply: \(details)")
    if error == 0 { need(expected != nil && supplied == expected,"checked offset passed to the real opaque SDK constructor: \(details)") }
    need(anchorMatches(before,volume.anchor),"seek never changes committed anchor: \(details)")
}
#endif

@MainActor func factoryPolicyChecks(_ parent: URL) throws {
    for identity in [StallionFileSystemIdentity.production, .privateDiagnostic] {
        let directory = parent.appendingPathComponent(identity.rawValue, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        try factoryPolicyChecks(directory, identity: identity)
    }
}
@MainActor func factoryPolicyChecks(_ parent: URL, identity: StallionFileSystemIdentity) throws {
    let fixture = try Fixture(parent,"factory-readonly",mode:0o700)
    let image = fixture.url.appendingPathComponent("image.sfs"), before = try Data(contentsOf:image)
#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
    let modes = [1,2]
#else
    let modes = [0,1,2]
#endif
    let fs = StallionExtension.fileSystemForTesting(extensionAttributes: ["FSShortName": identity.rawValue])
    for mode in modes {
        let resource = FSPathURLResource(url:fixture.url,writable:mode != 2)
        let loaded: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:resource,arguments:mode == 1 ? ["--rdonly"] : []) { done(($0,$1)) } }
        need(loaded.0 != nil && loaded.1 == nil,"public factory readonly load")
        let volume = loaded.0 as! StallionVolume
        checkVolumeStatistics(volume, identity: identity)
        let coreRO: Bool = wait { done in volume.enqueue { done(volume.coreReadOnlyForTesting()) } }
        need(coreRO && volume.requestedMountOptions.contains(.readOnly),"public factory readonly core and mount request")
        let active: (FSItem?,Error?) = wait { done in volume.activate { done(($0,$1)) } };need(active.1 == nil,"public factory readonly activation")
        let mounted: Error? = wait { volume.mount(arguments:[],replyHandler:$0) };need(mounted == nil,"public factory readonly mount")
        let found: (FSItem?,Error?) = wait { done in volume.lookupItem(named:FSFileName(string:"file"),inDirectory:active.0!) { done(($0,$2)) } }
        need(found.0 != nil && found.1 == nil,"public readonly executable fixture lookup")
#if STALLION_CONTEXT_HANDLERS
        seekAccess(volume,found.0!,offset:0,region:.hole,expected:8)
#endif
        let access: (FSCheckAccessResult?,Error?) = wait { done in volume.accessForTesting(found.0!,access:.execute,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(access.0 == nil && code(access.1) == Int(EACCES),"readonly selection and missing production flags never grant file execution")
        let written: Error? = wait { done in volume.write(contents:Data([1]),to:active.0!,at:0) { done($1) } }
        need(code(written)==Int(EROFS),"public factory readonly mutation denied")
        let _: Bool = wait { done in volume.unmount { done(true) } }
        let deactivated: Error? = wait { volume.deactivate(options:[],replyHandler:$0) };need(deactivated == nil,"public factory readonly deactivation")
        let unloaded: Error? = wait { fs.unloadResource(resource:resource,replyHandler:$0) };need(unloaded == nil,"public factory readonly unload")
        checkVolumeStatistics(volume, identity: identity)
        let again: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:resource,arguments:mode == 1 ? ["--rdonly"] : []) { done(($0,$1)) } }
        need(again.1 == nil && again.0 !== volume,"same public factory and resource reopen with new ownership")
        let fresh = again.0 as! StallionVolume
        let freshRO: Bool = wait { done in fresh.enqueue { done(fresh.coreReadOnlyForTesting()) } }
        need(freshRO && fresh.requestedMountOptions.contains(.readOnly),"reopened factory retains readonly selection")
        checkVolumeStatistics(fresh, identity: identity)
        let freshClose: Error? = wait { fs.unloadResource(resource:resource,replyHandler:$0) };need(freshClose == nil,"fresh readonly ownership consumed")
        let after = try Data(contentsOf:image);need(after==before,"public factory denied mutation preserves image")
    }
    let revoked = FSPathURLResource(url:fixture.url,writable:true);revoked.revoke()
    let denied: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:revoked,arguments:[]) { done(($0,$1)) } }
    need(denied.0 == nil && code(denied.1)==Int(EACCES),"public factory revoked resource denied")
    let after = try Data(contentsOf:image);need(after==before,"revoked load preserves image")

#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
    let configurationResource = FSPathURLResource(url:fixture.url,writable:true)
    fs.setLoadConfigurationHookForTesting { configurationResource.revoke() }
    let failedConfiguration: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:configurationResource,arguments:[]) { done(($0,$1)) } }
    fs.setLoadConfigurationHookForTesting(nil)
    need(failedConfiguration.0 == nil && code(failedConfiguration.1)==Int(EACCES),"failed writable configuration consumes fresh handle")
    let healthy = FSPathURLResource(url:fixture.url,writable:true)
    let recovered: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:healthy,arguments:[]) { done(($0,$1)) } }
    need(recovered.1 == nil && recovered.0 != nil,"same factory recovers after configuration failure")
    let recoveredClose: Error? = wait { fs.unloadResource(resource:healthy,replyHandler:$0) };need(recoveredClose == nil,"recovered fresh handle closes")
    try accessPolicyChecks(parent,factory:true,identity:identity)
#endif
}

// Permission regressions use an explicit scope/intent fixture double. The
// producer-to-consumer suite separately exercises the Python request producer.
func activateManagedFixture(_ volume: StallionVolume, _ directory: URL, caseLine: UInt = #line) throws -> (FSItem?, Error?) {
    let operation = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
    let attempt = directory.appendingPathComponent("native-operations/" + operation + "/activation-" + nonce)
    try FileManager.default.createDirectory(at: attempt, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    var st = stat(); need(stat(directory.path, &st) == 0, "request parent identity")
    let r = volume.anchor
    let fields = ["stallionfs-activation-v1", "native-mount", operation, operation, directory.lastPathComponent, nonce,
                  String(st.st_dev), String(st.st_ino), String(r.device), String(r.inode),
                  rawBytes(r.uuid).map { String(format:"%02x",$0) }.joined(), String(r.generation),
                  rawBytes(r.root_digest).map { String(format:"%02x",$0) }.joined(),
                  String(r.committed_end), String(r.physical_end), "rw", "owners", "pending"]
    let data = Data((fields.joined(separator:"\n") + "\n").utf8)
    let request = attempt.appendingPathComponent("request")
    try data.write(to:request); need(chmod(request.path,0o600) == 0,"private request")
    let gate = open(attempt.appendingPathComponent("gate").path,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0o600)
    let lease = open(attempt.appendingPathComponent("lease").path,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC,0o600)
    need(gate >= 0 && lease >= 0 && flock(lease,LOCK_EX|LOCK_NB) == 0,"owned fixture lease")
    defer { need(Darwin.close(lease) == 0 && Darwin.close(gate) == 0,"fixture lease checked close") }
    let _: Bool = wait { done in volume.enqueue { volume.managedScopeForTesting = true; done(true) } }
    var replies = 0
    let active: (FSItem?, Error?) = wait { done in volume.activateArgumentsForTesting(["-o","rw,owners,sfs_activation=" + operation + "." + nonce]) {
        replies += 1; done(($0,$1))
    } }
    need(replies == 1,"managed activation reply count line=\(caseLine) replies=\(replies) errno=\(code(active.1)) root_present=\(active.0 != nil)")
    return active
}

@MainActor func accessPolicyChecks(_ parent: URL, factory: Bool = false, identity: StallionFileSystemIdentity = fixtureFileSystemIdentity) throws {
    func makeFileSystem() -> StallionFileSystem {
        factory ? StallionExtension.fileSystemForTesting(extensionAttributes: ["FSShortName": identity.rawValue]) : fixtureFileSystem(accessPolicy:.contextualWrites)
    }
    let f = try Fixture(parent,UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased()), resource = FSPathURLResource(url: f.url,writable: true)
    let image = f.url.appendingPathComponent("image.sfs"), before = try Data(contentsOf:image)
    func load(_ fs: StallionFileSystem, _ args: [String] = []) -> (FSVolume?,Error?) {
        wait { done in fs.loadResource(resource:resource,arguments:args) { done(($0,$1)) } }
    }
    func close(_ fs: StallionFileSystem, _ volume: StallionVolume, _ root: FSItem? = nil, _ file: FSItem? = nil, expectedError: Int = 0) {
        let _: Bool = wait { done in volume.unmount { done(true) } }
#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
        if let file {
            let error: Error? = wait { volume.reclaimForTesting(file,eligible:true,replyHandler:$0) }
            need(error == nil,"admission operand reclaimed")
        }
#endif
        let error: Error? = wait { volume.deactivate(options:[],replyHandler:$0) }
        need(code(error) == expectedError,"admission deactivation preserves delivery outcome")
        let unloaded: Error? = wait { fs.unloadResource(resource:resource,replyHandler:$0) }
        need(code(unloaded) == expectedError,"admission unload consumes handle and preserves outcome")
        checkVolumeStatistics(volume, identity: factory ? identity : fixtureFileSystemIdentity)
    }
#if STALLION_CONTEXT_HANDLERS && STALLION_WRITE_DIAGNOSTIC
    func privilegedAdmission(_ volume: StallionVolume, _ item: FSItem) {
        need(volume.owner == 501, "admitted handler captured owner501")
        let principal = CallerIdentity(uid: 0, gid: 80), before = volume.anchor
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = .type
        let result: (FSGetAttributesResult?, Error?) = wait { done in
            volume.attributesResultForTesting(request, item: item, caller: principal) { done(($0,$1)) }
        }
        need(result.0 != nil && result.1 == nil, "actual selected admission permits privileged metadata")
        for rights: FSVolume.AccessMask in [.readAttributes, [.readAttributes,.writeData], [.readAttributes,.writeAttributes], [.readAttributes,.writeXattr], [.readAttributes,.writeSecurity]] {
            let check: (FSCheckAccessResult?, Error?) = wait { done in
                volume.accessForTesting(item, access: rights, caller: principal) { done(($0,$1)) }
            }
            let expected = rights == .readAttributes ? 0 : Int(EACCES)
            need(code(check.1) == expected && (check.0 != nil) == (expected == 0), "selected admission mixed rights refusal")
        }
        need(anchorMatches(volume.anchor, before), "admission policy never mutates anchor")
    }
#endif
    // SDK FSTaskOptions.init is unavailable. Exercise its exact shared decoder;
    // installed task delivery is a separate qualification requirement.
    for mode in 0..<3 {
        let fs = mode == 0 ? fixtureFileSystem(identity: identity) : makeFileSystem()
#if STALLION_WRITE_DIAGNOSTIC
        if mode == 2 { fs.diagnosticUUID = f.identity }
#endif
        let reply = load(fs,["--rdonly"])
        need(reply.1 == nil && reply.0 != nil,"explicit readonly dominates every opt-in")
        let volume = reply.0 as! StallionVolume
        checkVolumeStatistics(volume, identity: factory ? identity : fixtureFileSystemIdentity)
        let coreRO: Bool = wait { done in volume.enqueue { done(volume.coreReadOnlyForTesting()) } }
        need(coreRO && volume.requestedMountOptions.contains(.readOnly),"readonly core policy and mount request")
#if STALLION_WRITE_DIAGNOSTIC || (STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES)
        do { try volume.enableAdmittedWrites(); fatalError("readonly load promoted") }
        catch { need(code(error)==Int(EACCES),"immutable admission rejects promotion") }
#endif
        let activated: (FSItem?,Error?) = wait { done in volume.activate { done(($0,$1)) } }
        need(activated.1 == nil,"readonly activation")
        let mounted: Error? = wait { volume.mount(arguments:[],replyHandler:$0) };need(mounted == nil,"readonly mount")
#if STALLION_CONTEXT_HANDLERS && STALLION_WRITE_DIAGNOSTIC
        privilegedAdmission(volume, activated.0!)
#endif
        let write: Error? = wait { done in
#if STALLION_CONTEXT_HANDLERS
            volume.write(contents:Data([1]),to:activated.0!,at:0) { done($1) }
#else
            volume.write(contents:Data([1]),to:activated.0!,at:0) { done($1) }
#endif
        }
        need(code(write)==Int(EROFS),"readonly data callback refused")
        close(fs,volume)
        let after = try Data(contentsOf:image)
        need(after==before,"readonly load unchanged through unload")
    }
    let force = load(makeFileSystem(),["--rdonly","-f"])
    need(force.0 == nil && code(force.1)==Int(ENOTSUP),"force remains refused before any open")
    let revoked = FSPathURLResource(url:f.url,writable:true);revoked.revoke()
    let revokedReply: (FSVolume?,Error?)=wait { done in makeFileSystem().loadResource(resource:revoked,arguments:["--rdonly"]) { done(($0,$1)) } }
    need(revokedReply.0 == nil && code(revokedReply.1)==Int(EACCES),"revoked resource refuses even explicit readonly")
#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
    let roResource=FSPathURLResource(url:f.url,writable:false), roFS=makeFileSystem()
    let roReply: (FSVolume?,Error?)=wait { done in roFS.loadResource(resource:roResource,arguments:[]) { done(($0,$1)) } }
    need(roReply.1 == nil && (roReply.0 as! StallionVolume).requestedMountOptions.contains(.readOnly),"nonwritable production resource falls back to readonly")
    let roUnload: Error?=wait { roFS.unloadResource(resource:roResource,replyHandler:$0) };need(roUnload == nil,"nonwritable resource unload")
#endif
    let fs = makeFileSystem(), reply = load(fs)
#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
    need(reply.1 == nil && reply.0 != nil,"explicit contextual mutation admission")
    let v = reply.0 as! StallionVolume
    need(v.volumeID.uuid==f.identity && v.requestedMountOptions.contains(.readOnly),"stored volume identity and pending readonly mode")
    let _: Bool = wait { done in v.enqueue { checkVolumeStatistics(v, identity: factory ? identity : fixtureFileSystemIdentity); done(true) } }
    let coreRO: Bool = wait { done in v.enqueue { done(v.coreReadOnlyForTesting()) } }
    need(coreRO,"pending admission uses actual readonly core")
    var competing: OpaquePointer?, receipt = sfs_result()
    need(sfs_image_open(f.url.path,"image.sfs",&competing,&receipt)==SFS_BUSY && competing == nil,"same-inode exclusive ownership retained")
    let active = try activateManagedFixture(v,f.url)
    need(active.1 == nil,"mutation activation errno=\(code(active.1)) root_present=\(active.0 != nil) factory=\(factory) identity=\(identity.rawValue)")
    need(!v.requestedMountOptions.contains(.readOnly),"managed activation selects writable mount")
    let admittedRO: Bool = wait { done in v.enqueue { done(v.coreReadOnlyForTesting()) } }
    need(!admittedRO,"managed activation uses actual writable core")
    let mounted: Error? = wait { v.mount(arguments:[],replyHandler:$0) };need(mounted == nil,"mutation mount")
    let found: (FSItem?,FSFileName?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:"file"),inDirectory:active.0!) { done(($0,$1,$2)) } }
    need(found.2 == nil,"mutation file lookup")
#if STALLION_WRITE_DIAGNOSTIC
    privilegedAdmission(v, found.0!)
#endif
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    let newAttributes=FSItem.SetAttributesRequest();newAttributes.mode=UInt32(S_IFREG)|0o600;newAttributes.uid=geteuid();newAttributes.gid=getegid()
    let created: (FSCreateItemResult?,Error?)=wait { done in v.createResultForTesting(FSFileName(string:"created-no-grant"),directory:active.0!,attributes:newAttributes,caller:caller) { done(($0,$1)) } }
    need(created.0 != nil && created.1 == nil,"contextual creation succeeds")
    let createdLookup: (FSItem?,FSFileName?,Error?)=wait { done in v.lookupItem(named:FSFileName(string:"created-no-grant"),inDirectory:active.0!) { done(($0,$1,$2)) } }
    let createdModes: FSVolume.OpenModes=wait { done in v.enqueue { done(try! v.retainedModesForTesting(createdLookup.0!)) } }
    need(createdModes.isEmpty,"create and lookup do not mint write authority")
    let createdRelease: Error?=wait { v.reclaimForTesting(createdLookup.0!,eligible:true,replyHandler:$0) };need(createdRelease == nil,"unopened create pin reclaimed")
    let createdAgain: (FSItem?,FSFileName?,Error?)=wait { done in v.lookupItem(named:FSFileName(string:"created-no-grant"),inDirectory:active.0!) { done(($0,$1,$2)) } }
    need(createdAgain.0 !== createdLookup.0,"reclaimed canonical item is replaced")
    let staleOpen: Error?=wait { v.openForTesting(createdLookup.0!,modes:.write,caller:caller,reply:$0) }
    let recreatedModes: FSVolume.OpenModes=wait { done in v.enqueue { done(try! v.retainedModesForTesting(createdAgain.0!)) } }
    need(code(staleOpen)==Int(EINVAL) && recreatedModes.isEmpty,"stale item cannot grant authority to replacement")
    let createdAgainRelease: Error?=wait { v.reclaimForTesting(createdAgain.0!,eligible:true,replyHandler:$0) };need(createdAgainRelease == nil,"replacement create pin reclaimed")
    let changed: (FSSetXattrResult?,Error?) = wait { done in v.setXattrResultForTesting(FSFileName(string:"vendor.admission"),value:Data([0,255]),item:found.0!,policy:.mustCreate,caller:caller) { done(($0,$1)) } }
    need(changed.0 != nil && changed.1 == nil && v.anchor.generation>2,"contextual xattr mutation commits")
    let item = found.0!, foreign = CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid())+1)
    func modes() -> FSVolume.OpenModes {
        wait { done in v.enqueue { done(try! v.retainedModesForTesting(item)) } }
    }
    need(modes().isEmpty,"lookup never grants open modes")
    let checked: (FSCheckAccessResult?,Error?)=wait { done in v.accessForTesting(item,access:.writeData,caller:caller) { done(($0,$1)) } }
    need(checked.0 != nil && checked.1 == nil && modes().isEmpty,"successful access check never grants open modes")
    let deniedOpen: Error?=wait { v.openForTesting(item,modes:[.read,.write],caller:foreign,reply:$0) }
    need(code(deniedOpen)==Int(EACCES) && modes().isEmpty,"foreign mixed open fails without partial grant")
    let opened: Error?=wait { v.openForTesting(item,modes:[.read,.write],caller:caller,reply:$0) }
    need(opened == nil && modes()==[.read,.write],"authorized open grants all modes only on success")
    let foreignExisting: Error?=wait { v.openForTesting(item,modes:[.read,.write],caller:foreign,reply:$0) }
    need(code(foreignExisting)==Int(EACCES) && modes()==[.read,.write],"failed foreign acquisition preserves existing writer grant")
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
    v.enqueue { held.signal(); need(release.wait(timeout: .now() + 10) == .success,"statistics release pending writer") }
    need(held.wait(timeout: .now() + 10) == .success,"writer queue held")
    let written: (FSWriteFileResult?,Error?)=wait { done in
        v.write(contents:Data("changed!".utf8),to:item,at:0) {
            checkVolumeStatistics(v, identity: factory ? identity : fixtureFileSystemIdentity); done(($0,$1))
        }
        checkVolumeStatistics(v, identity: factory ? identity : fixtureFileSystemIdentity)
        release.signal()
    }
    need(written.0 != nil && written.1 == nil,"retained write admission uses shared real-core commit")
    let reduced: Error?=wait { v.closeForTesting(item,modes:.write,caller:foreign,reply:$0) }
    need(reduced == nil && modes() == .write,"different closing caller may reduce retained modes")
    let increased: Error?=wait { v.closeForTesting(item,modes:[.read,.write],caller:foreign,reply:$0) }
    need(code(increased)==Int(EINVAL) && modes() == .write,"close cannot add a mode")
    let readBack: Data=wait { done in v.enqueue { done(try! v.diagnosticReadForTesting(item,length:8)) } }
    need(readBack==Data("changed!".utf8),"existing contextless read remains usable for write-only retained mode")
    let readOpen: Error?=wait { v.openForTesting(item,modes:.read,caller:caller,reply:$0) }
    need(readOpen == nil && modes()==[.read,.write],"later authorized open unions modes")
    let readOnlyClose: Error?=wait { v.closeForTesting(item,modes:.read,caller:foreign,reply:$0) }
    need(readOnlyClose == nil && modes() == .read,"last write grant removed before later data")
    let durable = v.anchor
    let refused: (FSWriteFileResult?,Error?) = wait { done in v.write(contents:Data([1]),to:item,at:0) { done(($0,$1)) } }
    need(refused.0 == nil && code(refused.1)==Int(EACCES) && anchorMatches(v.anchor,durable),"write without retained write fails before mutation")
    let finalClose: Error?=wait { v.closeForTesting(item,modes:[],caller:foreign,reply:$0) }
    need(finalClose == nil && modes().isEmpty,"final close clears retained authority despite delivery failure")
#if STALLION_WRITE_DIAGNOSTIC
    need(v.diagnosticSnapshot().1.isEmpty,"production policy does not allocate diagnostic trace")
#endif
    let trace: [StallionVolume.Record]=wait { done in v.enqueue { done(v.capturedRecords()) } }
    need(trace.isEmpty,"nonfixture policy leaves optional trace empty")
    close(fs,v,active.0,found.0,expectedError:Int(EACCES))
    let reopened = fs
    let probe: (FSProbeResult?,Error?) = wait { done in reopened.probeResource(resource:resource) { done(($0,$1)) } }
    need(probe.1 == nil && probe.0?.containerID?.uuid==f.identity,"persistent container identity after commit")
    let again = load(reopened,["--rdonly"]);need(again.1 == nil,"read-only reopen after mutation")
    let rv = again.0 as! StallionVolume
    need(rv.volumeID.uuid==f.identity && anchorMatches(rv.anchor,durable),"reopened committed identity and generation")
    let reopenedRoot: (FSItem?,Error?) = wait { done in rv.activate { done(($0,$1)) } }
    need(reopenedRoot.1 == nil,"reopened activation")
    let reopenedMount: Error? = wait { rv.mount(arguments:[],replyHandler:$0) };need(reopenedMount == nil,"reopened mount")
    let persisted: (FSItem?,FSFileName?,Error?) = wait { done in rv.lookupItem(named:FSFileName(string:"created-no-grant"),inDirectory:reopenedRoot.0!) { done(($0,$1,$2)) } }
    need(persisted.0 != nil && persisted.2 == nil,"created entry persists through unload and reopen")
    close(reopened,rv,reopenedRoot.0,persisted.0)
    need(f.contents()==Data("changed!".utf8),"retained write persists through unload and reopen")
    let deniedFixture=try Fixture(parent,UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased(),mode:0o400)
    let deniedFS=makeFileSystem(), deniedResource=FSPathURLResource(url:deniedFixture.url,writable:true)
    let deniedLoad: (FSVolume?,Error?)=wait { done in deniedFS.loadResource(resource:deniedResource,arguments:[]) { done(($0,$1)) } }
    need(deniedLoad.1 == nil,"readonly inode in writable volume admitted")
    let deniedVolume=deniedLoad.0 as! StallionVolume
    let deniedRoot = try activateManagedFixture(deniedVolume,deniedFixture.url)
    let deniedMount: Error?=wait { deniedVolume.mount(arguments:[],replyHandler:$0) };need(deniedMount == nil,"denied-open model mount")
    let deniedFile: (FSItem?,FSFileName?,Error?)=wait { done in deniedVolume.lookupItem(named:FSFileName(string:"file"),inDirectory:deniedRoot.0!) { done(($0,$1,$2)) } }
    let readGranted: Error?=wait { deniedVolume.openForTesting(deniedFile.0!,modes:.read,caller:caller,reply:$0) };need(readGranted == nil,"read acquisition authorized")
    let mixed: Error?=wait { deniedVolume.openForTesting(deniedFile.0!,modes:[.read,.write],caller:caller,reply:$0) }
    let stillRead: FSVolume.OpenModes=wait { done in deniedVolume.enqueue { done(try! deniedVolume.retainedModesForTesting(deniedFile.0!)) } }
    need(code(mixed)==Int(EACCES) && stillRead == .read,"mixed-mode authorization failure retains exact old grant")
    let deniedClose: Error?=wait { deniedVolume.closeForTesting(deniedFile.0!,modes:[],caller:foreign,reply:$0) };need(deniedClose == nil,"read grant cleared")
    let _: Bool=wait { done in deniedVolume.unmount { done(true) } }
    let released: Error?=wait { deniedVolume.reclaimForTesting(deniedFile.0!,eligible:true,replyHandler:$0) };need(released == nil,"denied-open item reclaimed")
    let deactivated: Error?=wait { deniedVolume.deactivate(options:[],replyHandler:$0) };need(deactivated == nil,"denied-open model deactivated")
    let deniedUnload: Error?=wait { deniedFS.unloadResource(resource:deniedResource,replyHandler:$0) };need(deniedUnload == nil,"denied-open model consumed")
    need(deniedFixture.contents()==Data("original".utf8),"denied opens preserve file bytes")
    let partial=try Fixture(parent,UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased(),mode:0o200)
    let partialFS=makeFileSystem(), partialResource=FSPathURLResource(url:partial.url,writable:true)
    let partialLoad: (FSVolume?,Error?)=wait { done in partialFS.loadResource(resource:partialResource,arguments:[]) { done(($0,$1)) } };need(partialLoad.1 == nil,"partly authorized fixture load")
    let partialVolume=partialLoad.0 as! StallionVolume
    let partialRoot = try activateManagedFixture(partialVolume,partial.url)
    let partialMount: Error?=wait { partialVolume.mount(arguments:[],replyHandler:$0) };need(partialMount == nil,"partly authorized model mount")
    let partialFile: (FSItem?,FSFileName?,Error?)=wait { done in partialVolume.lookupItem(named:FSFileName(string:"file"),inDirectory:partialRoot.0!) { done(($0,$1,$2)) } }
    let writeCheck: (FSCheckAccessResult?,Error?)=wait { done in partialVolume.accessForTesting(partialFile.0!,access:.writeData,caller:caller) { done(($0,$1)) } }
    need(writeCheck.0 != nil && writeCheck.1 == nil,"write part independently authorized")
    let partialOpen: Error?=wait { partialVolume.openForTesting(partialFile.0!,modes:[.read,.write],caller:caller,reply:$0) }
    let partialModes: FSVolume.OpenModes=wait { done in partialVolume.enqueue { done(try! partialVolume.retainedModesForTesting(partialFile.0!)) } }
    need(code(partialOpen)==Int(EACCES) && partialModes.isEmpty,"failed read check after successful write check never publishes partial grant")
    let _: Bool=wait { done in partialVolume.unmount { done(true) } }
    let partialRelease: Error?=wait { partialVolume.reclaimForTesting(partialFile.0!,eligible:true,replyHandler:$0) };need(partialRelease == nil,"partly authorized item reclaimed")
    let partialDeactivate: Error?=wait { partialVolume.deactivate(options:[],replyHandler:$0) };need(partialDeactivate == nil,"partly authorized model deactivated")
    let partialClose: Error?=wait { partialFS.unloadResource(resource:partialResource,replyHandler:$0) };need(partialClose == nil,"partly authorized model consumed")
    need(partial.contents()==Data("original".utf8),"partly authorized open preserves bytes")
    let other = try Fixture(parent,UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased())
    need(other.identity != f.identity,"independent image has its own stored identity")
    let otherFS=makeFileSystem(), otherResource=FSPathURLResource(url:other.url,writable:true)
    let otherReply: (FSVolume?,Error?)=wait { done in otherFS.loadResource(resource:otherResource,arguments:[]) { done(($0,$1)) } }
    need(otherReply.1 == nil && (otherReply.0 as! StallionVolume).volumeID.uuid==other.identity,"second image needs no fixture-specific rebuild")
    let otherVolume=otherReply.0 as! StallionVolume
    let otherRoot = try activateManagedFixture(otherVolume,other.url)
    let otherMount: Error?=wait { otherVolume.mount(arguments:[],replyHandler:$0) };need(otherMount == nil,"second image model mount")
    let otherFile: (FSItem?,FSFileName?,Error?)=wait { done in otherVolume.lookupItem(named:FSFileName(string:"file"),inDirectory:otherRoot.0!) { done(($0,$1,$2)) } }
    let otherBefore=otherVolume.anchor
    let neverOpened: (FSWriteFileResult?,Error?)=wait { done in otherVolume.write(contents:Data([1]),to:otherFile.0!,at:0) { done(($0,$1)) } }
    need(neverOpened.0 == nil && code(neverOpened.1)==Int(EACCES) && anchorMatches(otherVolume.anchor,otherBefore),"lookup alone cannot authorize data write")
    let _: Bool=wait { done in otherVolume.unmount { done(true) } }
    let otherRelease: Error?=wait { otherVolume.reclaimForTesting(otherFile.0!,eligible:true,replyHandler:$0) };need(otherRelease == nil,"unopened item reclaimed after refusal")
    let otherDeactivate: Error?=wait { otherVolume.deactivate(options:[],replyHandler:$0) };need(code(otherDeactivate)==Int(EACCES),"never-opened failure retained through deactivate")
    let otherClose: Error?=wait { otherFS.unloadResource(resource:otherResource,replyHandler:$0) };need(code(otherClose)==Int(EACCES),"second image consuming close preserves first delivery failure")
    need(other.contents()==Data("original".utf8),"never-opened data write leaves bytes unchanged")
    try contextualExecutionAccess(parent,factory:factory,identity:identity)
#else
    need(reply.0 == nil && code(reply.1)==Int(ENOTSUP),"missing contextual mutation build cannot enable production policy")
#endif
}

#if STALLION_CONTEXT_HANDLERS && STALLION_CONTEXT_WRITES
// A supplied-state fixture only: this does not model deployed resource changes.
final class ExecutionResource: FSPathURLResource {
    var permitsWrites = true
    override var isWritable: Bool { permitsWrites && super.isWritable }
}
func executionAccess(_ volume: StallionVolume, _ item: FSItem, _ rights: FSVolume.AccessMask = .execute,
                     expected: Int32 = 0, caller: CallerIdentity? = nil) {
    let own = item as? StallionItem, before = volume.anchor, pin = own?.pin.map { rawBytes($0) }
    let modes = own?.retainedModes, witness = own?.lastKnownParent
    let count: Int = wait { done in volume.enqueue { done(volume.activeItemCount()) } }
    var replies = 0
    let result: (FSCheckAccessResult?,Error?) = wait { done in
        volume.accessForTesting(item,access:rights,caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) {
            replies += 1; done(($0,$1))
        }
    }
    need(code(result.1) == Int(expected) && (result.0 != nil) == (expected == 0),"execution access result matches independent rights")
    let _: Bool = wait { done in volume.enqueue {
        need(replies == 1 && anchorMatches(before,volume.anchor) && volume.activeItemCount() == count &&
             own?.pin.map { rawBytes($0) } == pin && own?.retainedModes == modes &&
             own?.lastKnownParent?.item == witness?.item && own?.lastKnownParent?.parent == witness?.parent,
             "execution access replies once without changing anchor, canonical items, pins, modes or parent witness")
        done(true)
    } }
}
@MainActor func contextualExecutionAccess(_ parent: URL, factory: Bool, identity: StallionFileSystemIdentity = fixtureFileSystemIdentity) throws {
    func exercise(_ name: String, mode: UInt32 = 0o700, acl: Bool = false, flags: UInt32 = 0,
                  owner: uid_t = geteuid(), writable: Bool = true, endError: Int32 = 0, persistedMode: UInt32? = nil,
                  body: (StallionVolume,FSItem,StallionItem,ExecutionResource,([StallionItem]) -> Void) throws -> Void) throws {
        let f = try Fixture(parent,UUID().uuidString.replacingOccurrences(of:"-",with:"").lowercased(),mode:mode,acl:acl,owner:owner,extra:true,sourceFlags:flags)
        let fs = factory ? StallionExtension.fileSystemForTesting(extensionAttributes: ["FSShortName": identity.rawValue]) : fixtureFileSystem(accessPolicy:.contextualWrites)
        let resource = ExecutionResource(url:f.url,writable:writable)
        let loaded: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:resource,arguments:[]) { done(($0,$1)) } }
        need(loaded.1 == nil && loaded.0 != nil,"execution uses actual contextual resource admission")
        let v = loaded.0 as! StallionVolume
        let active: (FSItem?,Error?) = writable ? try activateManagedFixture(v,f.url) : wait { done in v.activate { done(($0,$1)) } }
        need(active.1 == nil && active.0 != nil,"execution activation")
        need(wait { v.mount(arguments:[],replyHandler:$0) } == nil,"execution mount callback")
        let found: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:"file"),inDirectory:active.0!) { done(($0,$2)) } }
        need(found.1 == nil && found.0 != nil,"execution canonical item")
        let file = found.0 as! StallionItem
        var held = [file]
        try body(v,active.0!,file,resource,{ held.append(contentsOf:$0) })
        let _: Bool = wait { done in v.unmount { done(true) } }
        for item in held {
            let owned: Bool = wait { done in v.enqueue { done(v.ownsForTesting(item)) } }
            if owned && item.pin != nil { need(wait { v.reclaimForTesting(item,eligible:true,replyHandler:$0) } == nil,"execution fixture pin reclaimed") }
        }
        let deactivated: Error? = wait { v.deactivate(options:[],replyHandler:$0) }
        need(code(deactivated) == Int(endError),"execution deactivation preserves expected failure")
        let unloaded: Error? = wait { fs.unloadResource(resource:resource,replyHandler:$0) }
        need(code(unloaded) == Int(endError),"execution factory consumes exact resource")
        if let persistedMode {
            var h: OpaquePointer?, r = sfs_result(), metadata = sfs_metadata_entry()
            need(sfs_image_open_readonly(f.url.path,"image.sfs",&h,&r) == SFS_OK,"execution mode readonly reopen")
            need(sfs_image_stat_metadata(h,0,f.id,&metadata,&r) == SFS_OK && metadata.mode & 0o777 == persistedMode,"execution mode persists in core image")
            need(sfs_image_close(h,&r) == SFS_OK && f.contents() == Data("original".utf8),"execution checks preserve stored file contents")
        }
    }
    func lookup(_ v: StallionVolume, _ root: FSItem, _ name: String) -> StallionItem {
        let found: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:name),inDirectory:root) { done(($0,$2)) } }
        need(found.1 == nil && found.0 != nil,"execution alias lookup"); return found.0 as! StallionItem
    }
    func setMode(_ v: StallionVolume, _ item: FSItem, _ mode: UInt32) {
        let request = FSItem.SetAttributesRequest(); request.mode = mode
        let result: (FSItem.Attributes?,Error?) = wait { done in v.setAttributesValueForTesting(request,on:item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(result.0 != nil && result.1 == nil && request.consumedAttributes == [.mode],"execution mode uses actual contextual setter")
    }
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    try exercise("rights",persistedMode:0o755) { v,root,file,resource,keep in
        seekAccess(v,file,offset:0,region:.hole,expected:8)
        for mode: UInt32 in [0,0o100,0o400,0o500,0o600,0o700,0o755] {
            setMode(v,file,mode)
            let allowed = mode & 0o500 == 0o500
            executionAccess(v,file,expected:allowed ? 0 : EACCES)
            executionAccess(v,file,[.execute,.readData],expected:allowed ? 0 : EACCES)
            executionAccess(v,file,[.execute,.writeData],expected:allowed && mode & 0o200 != 0 ? 0 : EACCES)
            executionAccess(v,file,[.execute,.writeSecurity],expected:allowed ? 0 : EACCES)
        }
        executionAccess(v,file,[.execute,.takeOwnership],expected:EACCES)
        executionAccess(v,file,[.execute,FSVolume.AccessMask(rawValue:1<<30)],expected:EACCES)
        for identity in [CallerIdentity(uid:caller.uid+1,gid:caller.gid),CallerIdentity(uid:-1,gid:caller.gid),CallerIdentity(uid:caller.uid,gid:-1)] {
            executionAccess(v,file,expected:EACCES,caller:identity)
        }
        if geteuid() != 0 { executionAccess(v,file,expected:EACCES,caller:CallerIdentity(uid:0,gid:0)) }
        executionAccess(v,file,caller:CallerIdentity(uid:caller.uid,gid:caller.gid+1))
        need(lookup(v,root,"alias") === file,"hardlink access uses the same current inode")
        let link = lookup(v,root,"link"); keep([link]); executionAccess(v,link,expected:EACCES)
        executionAccess(v,root,.search)
        let before = v.anchor
        let _: Bool = wait { done in v.enqueue { v.rejectResultForTesting = { $0 == "FSCheckAccessResult" }; done(true) } }
        executionAccess(v,file,expected:EIO)
        let _: Bool = wait { done in v.enqueue { v.rejectResultForTesting = nil; done(true) } }
        executionAccess(v,file); need(anchorMatches(before,v.anchor),"access result construction failure is recoverable and observational")
        let _: Bool = wait { done in v.enqueue { resource.permitsWrites = false; done(true) } }
        executionAccess(v,file); executionAccess(v,file,.readData); executionAccess(v,root,.search)
        // Getter changes do not revoke an admitted managed mode; actual resource
        // revocation remains covered by the revoked-resource cases.
        let _: Bool = wait { done in v.enqueue { resource.permitsWrites = true; done(true) } }
        executionAccess(v,file)
        let _: Bool = wait { done in v.unmount { done(true) } }
        executionAccess(v,file,expected:ENXIO)
        need(wait { v.mount(arguments:[],replyHandler:$0) } == nil,"execution remount callback")
        executionAccess(v,file)
    }
    for (name,mode,acl,flags,owner,expected) in [
        ("acl",UInt32(0o700),true,UInt32(0),geteuid(),ENOTSUP),
        ("special",UInt32(0o4700),false,UInt32(0),geteuid(),EACCES),
        ("owner",UInt32(0o700),false,UInt32(0),geteuid()+1,EACCES)] {
        try exercise(name,mode:mode,acl:acl,flags:flags,owner:owner) { v,_,file,_,_ in
            executionAccess(v,file,expected:expected)
            if name == "special" { executionAccess(v,file,.readData) }
        }
    }
    for flags in [UInt32(UF_NODUMP), UInt32(UF_HIDDEN), supportedBSDFlags] {
        try exercise("supported-flags-\(flags)",flags:flags) { v,_,file,_,_ in executionAccess(v,file,[.readData,.execute]) }
    }
    try exercise("readonly",writable:false) { v,_,file,_,_ in executionAccess(v,file,expected:EACCES) }
    try exercise("revoked",endError:EACCES) { v,_,file,resource,_ in
        executionAccess(v,file); resource.revoke(); executionAccess(v,file,expected:EACCES); executionAccess(v,file,expected:EACCES)
    }
    try exercise("retained") { v,root,file,_,keep in
        let source = lookup(v,root,"extra"); keep([source])
        setMode(v,file,0o500); setMode(v,source,0o400)
        let removed: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(file,name:FSFileName(string:"alias"),directory:root,caller:caller) { done(($0,$1)) } }
        need(removed.0 != nil && removed.1 == nil,"remove one held executable alias")
        executionAccess(v,file)
        let replaced: (FSRenameItemResult?,Error?) = wait { done in v.renameResultForTesting(source,sourceDirectory:root,sourceName:FSFileName(string:"extra"),destinationName:FSFileName(string:"file"),destinationDirectory:root,overItem:file,caller:caller) { done(($0,$1)) } }
        need(replaced.0 != nil && replaced.1 == nil && lookup(v,root,"file") === source,"replacement publishes source without substituting held victim")
        executionAccess(v,file); executionAccess(v,source,expected:EACCES)
        let token = file.pin!, witness = file.lastKnownParent
        let _: Bool = wait { done in v.enqueue {
            need(try! v.diagnosticReadForTesting(file,length:8) == Data("original".utf8) && (try! v.diagnosticReadForTesting(source,length:8)).isEmpty,"held victim and replacement retain distinct contents")
            file.lastKnownParent = nil; done(true)
        } }
        executionAccess(v,file)
        let _: Bool = wait { done in v.enqueue { file.lastKnownParent = witness; done(true) } }
        setMode(v,file,0o400); setMode(v,source,0o500)
        executionAccess(v,file,expected:EACCES); executionAccess(v,source)
        need(sameBytes(token,file.pin!),"held mode change preserves exact full pin")
        setMode(v,file,0o500)
        let _: Bool = wait { done in v.enqueue {
            try! v.diagnosticMutationForTesting { h,r in
                need(sfs_image_pin_set_xattr(h,token,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"set detached ACL through exact pin fixture")
            }; done(true)
        } }
        executionAccess(v,file,expected:ENOTSUP); executionAccess(v,source)
        let _: Bool = wait { done in v.enqueue {
            try! v.diagnosticMutationForTesting { h,r in
                need(sfs_image_pin_remove_xattr(h,token,"com.apple.system.Security",25,&r) == SFS_OK,"remove detached ACL fixture")
            }; done(true)
        } }
        executionAccess(v,file); setMode(v,file,0o400)
        let finalRemoval: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(source,name:FSFileName(string:"file"),directory:root,caller:caller) { done(($0,$1)) } }
        need(finalRemoval.0 != nil && finalRemoval.1 == nil,"final unlink holds independent source pin")
        executionAccess(v,source); executionAccess(v,file,expected:EACCES)
        let absent: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:"file"),inDirectory:root) { done(($0,$2)) } }
        need(absent.0 == nil && code(absent.1) == Int(ENOENT),"held execution access does not restore a pathname")
        need(wait { v.reclaimForTesting(source,eligible:false,replyHandler:$0) } == nil,"false reclaim keeps execution target")
        executionAccess(v,source)
        need(wait { v.reclaimForTesting(source,eligible:true,replyHandler:$0) } == nil,"true reclaim retires execution target")
        executionAccess(v,source,expected:EINVAL)
    }
    try exercise("stale") { v,root,file,_,keep in
        let oldPin = file.pin!
        executionAccess(v,StallionItem(file.inode),expected:EINVAL)
        need(wait { v.reclaimForTesting(file,eligible:true,replyHandler:$0) } == nil,"retire linked execution item")
        let fresh = lookup(v,root,"file"), freshPin = fresh.pin!; keep([fresh])
        executionAccess(v,file,expected:EINVAL)
        let _: Bool = wait { done in v.enqueue { fresh.pin = oldPin; done(true) } }
        executionAccess(v,fresh,expected:EINVAL)
        let _: Bool = wait { done in v.enqueue { fresh.pin = freshPin; done(true) } }
        executionAccess(v,fresh)
        try exercise("other-volume") { other,_,otherFile,_,_ in
            executionAccess(v,otherFile,expected:EINVAL); executionAccess(other,fresh,expected:EINVAL)
            let _: Bool = wait { done in v.enqueue { fresh.pin = otherFile.pin; done(true) } }
            executionAccess(v,fresh,expected:EINVAL)
            let _: Bool = wait { done in v.enqueue { fresh.pin = freshPin; done(true) } }
            executionAccess(v,fresh)
        }
    }
    try exercise("wrong-pin",endError:EIO) { v,root,file,_,_ in
        let token = file.pin!
        let _: Bool = wait { done in v.enqueue { file.pin = (root as! StallionItem).pin; done(true) } }
        executionAccess(v,file,expected:EIO)
        let _: Bool = wait { done in v.enqueue { file.pin = token; done(true) } }
        executionAccess(v,file,expected:EIO)
    }
}
#endif

#if STALLION_WRITE_DIAGNOSTIC
final class Mounted {
    let volume: StallionVolume, root: FSItem, file: FSItem, alias: FSItem, link: FSItem
    let coreHandle: OpaquePointer
    let resource: FSPathURLResource
    init(_ fixture: Fixture, writable: Bool = true, itemLimit: Int = ReadOnlyLimits.activeItems, suppliedResource: FSPathURLResource? = nil) throws {
        fault(0, 0); var h: OpaquePointer?, r = sfs_result()
        let opened = writable ? sfs_image_open(fixture.url.path, "image.sfs", &h, &r) : sfs_image_open_readonly(fixture.url.path, "image.sfs", &h, &r)
        need(opened == SFS_OK, "open adapter")
        coreHandle = h!
        resource = suppliedResource ?? FSPathURLResource(url: fixture.url, writable: writable)
        volume = StallionVolume(identity: fixtureFileSystemIdentity, admission: .forTesting(handle: h!, anchor: r, writable: writable), resource: resource, scope: false, queue: DispatchQueue(label: "sfs.write.test"), itemLimit: itemLimit)
        if writable { try volume.enableWriteDiagnostic(expectedUUID: fixture.identity) }
        let v = volume
        let activated: (FSItem?, Error?) = wait { done in v.activate { done(($0, $1)) } }
        need(activated.1 == nil, "activate"); root = activated.0!
        let mounted: Error? = wait { v.mount(arguments: [], replyHandler: $0) }; need(mounted == nil, "mount callback")
        func lookup(_ name: String, _ parent: FSItem) -> FSItem {
            let result: (FSItem?, Error?) = wait { done in v.lookupItem(named: FSFileName(string: name), inDirectory: parent) { done(($0, $2)) } }
            need(result.1 == nil, "lookup"); return result.0!
        }
        file = lookup("file", root); alias = lookup("alias", root); link = lookup("link", root)
        need(file === alias, "aliases share canonical item")
    }
    func write(_ data: Data, at offset: off_t = 0, alias: Bool = false) -> (Int, Error?) {
        checkVolumeStatistics(volume)
        let result: (Int, Error?) = wait { done in volume.writeCountForTesting(contents: data, to: alias ? self.alias : file, at: offset) {
            checkVolumeStatistics(self.volume); done(($0, $1))
        } }
        checkVolumeStatistics(volume)
        return result
    }
    func set(_ request: FSItem.SetAttributesRequest, item: FSItem? = nil) -> (FSItem.Attributes?, Error?) {
        wait { done in volume.setAttributesValueForTesting(request, on: item ?? file, caller: CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { done(($0, $1)) } }
    }
    func size(_ value: UInt64, item: FSItem? = nil) -> (FSItem.Attributes?, Error?) {
        let a = FSItem.SetAttributesRequest(); a.size = value; return set(a, item: item)
    }
    func sync(_ flags: FSSyncFlags = .wait) -> Error? { wait { volume.synchronize(flags: flags, replyHandler: $0) } }
    func serial(_ body: @escaping () -> Void) {
        let _: Bool = wait { done in volume.enqueue { body(); done(true) } }
    }
    func close() {
        fault(0, 0)
        let _: Bool = wait { done in volume.unmount { done(true) } }
        if volume.diagnosticWritable {
            for item in [file, link] {
                let owned: Bool = wait { done in volume.enqueue { done(self.volume.ownsForTesting(item)) } }
                if owned { let error: Error? = wait { volume.reclaimForTesting(item, eligible: true, replyHandler: $0) }; need(error == nil, "controlled item cleanup") }
            }
            let _: Error? = wait { volume.deactivate(options: [], replyHandler: $0) }
        }
        let consumed: Bool = wait { done in volume.enqueue { done(self.volume.unload().consumed) } }
        need(consumed, "quiescent unload consumes ownership")
        checkVolumeStatistics(volume)
    }
}

#if STALLION_CONTEXT_HANDLERS
// Supplied-state cancellation only, not a model of native FSKit revocation.
final class SeekResource: FSPathURLResource {
    var observationsBeforeRevocation: Int?
    override var isRevoked: Bool {
        if let left = observationsBeforeRevocation {
            if left == 0 { return true }
            observationsBeforeRevocation = left - 1
        }
        return super.isRevoked
    }
}
func contextualSeeks(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    for writable in [false,true] {
        let f = try Fixture(parent,"seek-\(writable)",extra:true,directory:true)
        // Produce a sparse regular file through the existing committed core.
        var h: OpaquePointer?, r = sfs_result()
        need(sfs_image_open(f.url.path,"image.sfs",&h,&r) == SFS_OK,"seek producer open")
        need(sfs_image_begin(h,&r) == SFS_OK && sfs_image_resize(h,f.id,5*4096+7,&r) == SFS_OK,"seek producer sparse length")
        need(sfs_image_write(h,f.id,2*4096,"",1,&r) == SFS_OK && sfs_image_write(h,f.id,5*4096,"",1,&r) == SFS_OK,"seek allocated zeros")
        need(sfs_image_commit(h,&r) == SFS_OK && sfs_image_close(h,&r) == SFS_OK,"seek producer commit")
        let image = f.url.appendingPathComponent("image.sfs"), bytes = try Data(contentsOf:image)
        let m = try Mounted(f,writable:writable), v = m.volume
        let own = m.file as! StallionItem, pin = own.pin.map { rawBytes($0) }, modes = own.retainedModes
        let table: [(off_t,off_t?,off_t?)] = [(0,0,4096),(100,100,4096),(4096,8192,4096),(8193,8193,12288),
                                           (12288,20480,12288),(20486,20486,20487),(20487,nil,nil),(25000,nil,nil)]
        for (offset,data,hole) in table {
            seekAccess(v,m.file,offset:offset,region:.data,expected:data,error:data == nil ? ENXIO : 0)
            seekAccess(v,m.alias,offset:offset,region:.hole,expected:hole,error:hole == nil ? ENXIO : 0)
        }
        seekAccess(v,m.file,offset:-1,region:.data,error:EINVAL)
        // The SDK declares NSUInteger storage; construct an unknown callback
        // value without relying on an imported enum initializer's validation.
        need(MemoryLayout<FSVolume.SeekRegion>.size == MemoryLayout<UInt>.size,"SDK seek region storage")
        seekAccess(v,m.file,offset:0,region:unsafeBitCast(UInt(99),to:FSVolume.SeekRegion.self),error:EINVAL)
        seekAccess(v,FSItem(),offset:0,region:.data,error:EINVAL)
        let directory: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:"dir"),inDirectory:m.root) { done(($0,$2)) } }
        need(directory.1 == nil && directory.0 != nil,"seek directory lookup")
        for item in [m.root,m.link,directory.0!] { seekAccess(v,item,offset:0,region:.hole,error:EINVAL); seekAccess(v,item,offset:25000,region:.data,error:EINVAL) }
        for identity in [CallerIdentity(uid:caller.uid+1,gid:caller.gid),CallerIdentity(uid:-1,gid:caller.gid),CallerIdentity(uid:caller.uid,gid:-1)] {
            seekAccess(v,m.file,offset:0,region:.data,error:EACCES,caller:identity)
        }
        if geteuid() != 0 { seekAccess(v,m.file,offset:0,region:.data,expected:0,caller:CallerIdentity(uid:0,gid:0)) }
        m.serial { var limited = sfs_image_seek_budget(); limited.checks = 1; v.seekBudgetForTesting = limited }
        seekAccess(v,m.file,offset:0,region:.hole,error:EAGAIN)
        m.serial { v.seekBudgetForTesting = nil; v.rejectResultForTesting = { $0 == "FSSeekRegionResult" } }
        seekAccess(v,m.file,offset:0,region:.hole,error:EIO)
        m.serial { v.rejectResultForTesting = nil }
        seekAccess(v,m.file,offset:0,region:.hole,expected:4096)
        need(own.pin.map { rawBytes($0) } == pin && own.retainedModes == modes,"layout grants no pin or open modes")
        if writable { need(wait { v.reclaimForTesting(directory.0!,eligible:true,replyHandler:$0) } == nil,"seek directory pin cleanup") }
        let _: Bool = wait { done in v.unmount { done(true) } }
        seekAccess(v,m.file,offset:0,region:.data,error:ENXIO)
        m.close(); let after = try Data(contentsOf:image); need(after == bytes,"all read-only queries preserve image bytes")
    }
    for mode: UInt32 in [0,0o200,0o400] {
        let f = try Fixture(parent,"seek-mode-\(mode)",mode:mode), m = try Mounted(f)
        if mode != 0 { need(wait { m.volume.openForTesting(m.file,modes:mode == 0o200 ? .write : .read,caller:caller,reply:$0) } == nil,"seek fixture retained mode") }
        let modes = (m.file as! StallionItem).retainedModes
        seekAccess(m.volume,m.file,offset:0,region:.hole,expected:8)
        need((m.file as! StallionItem).retainedModes == modes,"seek accepts metadata policy without upgrading descriptor modes")
        m.close()
    }
    let acl = try Fixture(parent,"seek-acl",acl:true), aclMount = try Mounted(acl)
    seekAccess(aclMount.volume,aclMount.file,offset:0,region:.data,error:ENOTSUP); aclMount.close()
    let foreign = try Fixture(parent,"seek-owner",owner:geteuid()+1), foreignMount = try Mounted(foreign)
    seekAccess(foreignMount.volume,foreignMount.file,offset:0,region:.data,error:EACCES); foreignMount.close()
    let identity = try Fixture(parent,"seek-held",extra:true), held = try Mounted(identity), hv = held.volume
    let other: (FSItem?,Error?) = wait { done in hv.lookupItem(named:FSFileName(string:"extra"),inDirectory:held.root) { done(($0,$2)) } }
    need(other.1 == nil && other.0 != nil,"held victim lookup")
    let victim = other.0 as! StallionItem, fileID = (held.file as! StallionItem).inode
    held.serial { do { try hv.diagnosticMutationForTesting { h,r in
        need(sfs_image_resize(h,victim.inode,8192,&r) == SFS_OK && sfs_image_write(h,victim.inode,4096,"x",1,&r) == SFS_OK,"victim distinct layout")
        need(sfs_image_rename_replace(h,1,"file",4,fileID,1,"extra",5,victim.inode,&r) == SFS_OK,"replace held victim")
    } } catch { fatalError("seek replacement fixture: \(error)") } }
    seekAccess(hv,victim,offset:0,region:.data,expected:4096)
    seekAccess(hv,held.file,offset:0,region:.data,expected:0)
    held.serial { do { try hv.diagnosticMutationForTesting { h,r in
        need(sfs_image_unlink(h,1,"extra",5,&r) == SFS_OK && sfs_image_unlink(h,1,"alias",5,&r) == SFS_OK,"final unlink of held file")
    } } catch { fatalError("seek unlink fixture: \(error)") } }
    seekAccess(hv,held.file,offset:0,region:.hole,expected:8)
    // Core-only unlink supplies no adapter parent witness for a full setter result.
    // Update this layout fixture through its exact pin, then exercise the real seek callback.
    let heldItem = held.file as! StallionItem, heldPin = heldItem.pin!, heldModes = heldItem.retainedModes
    held.serial { do {
        need(heldItem.lastKnownParent == nil,"core-only detached fixture has no parent witness")
        try hv.diagnosticMutationForTesting { h,r in
            var update = sfs_metadata_update(); update.fields = UInt32(SFS_META_MODE.rawValue); update.mode = UInt32(S_IFREG)
            need(sfs_image_pin_set_metadata(h,heldPin,&update,&r) == SFS_OK,"held seek fixture zero-mode update")
        }
        var value = sfs_pin_stat(), r = sfs_result()
        need(sfs_image_pin_stat(held.coreHandle,heldPin,&value,&r) == SFS_OK,"held seek fixture current exact-pin metadata")
        need(value.metadata.entry.inode == fileID && value.metadata.entry.kind == SFS_FILE && value.metadata.mode == UInt32(S_IFREG) &&
             value.linked == 0 && value.metadata.link_count == 0 && value.metadata.entry.parent == 0 && value.metadata.entry.name_length == 0,
             "zero-mode update preserves detached file identity")
        need(heldItem.inode == fileID && sameBytes(heldPin,heldItem.pin!) && heldItem.retainedModes == heldModes && heldItem.lastKnownParent == nil,
             "fixture update preserves full pin and supplies no parent witness or open rights")
    } catch { fatalError("seek mode fixture: \(error)") } }
    seekAccess(hv,held.file,offset:0,region:.data,expected:0)
    held.serial { do { try hv.diagnosticMutationForTesting { h,r in
        need(sfs_image_pin_set_xattr(h,(held.file as! StallionItem).pin!,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"held ACL update")
    } } catch { fatalError("seek ACL fixture: \(error)") } }
    seekAccess(hv,held.file,offset:0,region:.data,error:ENOTSUP)
    let exact = victim.pin!
    held.serial { var stale = exact; stale.incarnation += 1; victim.pin = stale }
    seekAccess(hv,victim,offset:0,region:.data,error:EINVAL)
    held.serial { victim.pin = exact }
    need(wait { hv.reclaimForTesting(victim,eligible:true,replyHandler:$0) } == nil,"held victim reclaimed")
    seekAccess(hv,victim,offset:0,region:.data,error:EINVAL); held.close()
    for final in [false,true] {
        let f = try Fixture(parent,"seek-revoked-\(final)")
        let resource = SeekResource(url:f.url,writable:true), m = try Mounted(f,suppliedResource:resource)
        if final { m.serial { m.volume.rejectResultForTesting = { name in if name == "FSSeekRegionResult" { resource.revoke() }; return false } } }
        else { m.serial { resource.observationsBeforeRevocation = 8 } }
        seekAccess(m.volume,m.file,offset:0,region:.hole,error:EACCES); m.close()
    }
}

func nativeSeekOracle(_ parent: URL) throws -> String {
    var rows: [[String:Int64]] = []
    for size: off_t in [0,12295] {
        let path = parent.appendingPathComponent("seek-apfs-\(size)").path
        let producer = Darwin.open(path,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0o600)
        need(producer >= 0 && ftruncate(producer,size) == 0,"APFS seek oracle setup")
        var filesystem = statfs()
        need(fstatfs(producer,&filesystem) == 0,"APFS seek oracle filesystem")
        let kind = withUnsafeBytes(of:filesystem.f_fstypename) { String(decoding:$0.prefix { $0 != 0 },as:UTF8.self) }
        need(kind == "apfs","native oracle requires actual APFS")
        if size != 0 { var byte: UInt8 = 1; need(pwrite(producer,&byte,1,4096) == 1,"APFS sparse oracle byte") }
        need(Darwin.close(producer) == 0,"APFS oracle producer close")
        for mode in [O_RDONLY,O_WRONLY] {
            let fd = Darwin.open(path,mode|O_CLOEXEC); need(fd >= 0,"APFS oracle existing descriptor")
            for changed in [false,true] {
                if changed { need(chmod(path,0) == 0,"APFS oracle mode removal") }
                for offset: off_t in [-1,0,4096,8192,size,size+1] { for region in [SEEK_DATA,SEEK_HOLE] {
                    need(lseek(fd,1,SEEK_SET) == 1,"APFS oracle initial descriptor offset")
                    errno = 0; let value = lseek(fd,offset,region), error = value == -1 ? errno : 0
                    let position = lseek(fd,0,SEEK_CUR)
                    need(value != -1 || position == 1,"failed native seek preserves descriptor position")
                    if value >= 0 { need(value >= offset && value <= size,"native oracle bounded successful offset") }
                    rows.append(["size":Int64(size),"mode":Int64(mode),"changed":changed ? 1 : 0,"from":Int64(offset),"region":Int64(region),"value":Int64(value),"errno":Int64(error),"position":Int64(position)])
                } }
                if changed { need(chmod(path,0o600) == 0,"APFS oracle restore mode") }
            }
            need(Darwin.close(fd) == 0,"APFS oracle descriptor close")
        }
    }
    let constructors: [[String:Int64]] = [-1,0,Int64.max].map { value in
        // The header documents nil on validation failure but imports as nonoptional.
        let result: FSSeekRegionResult? = FSSeekRegionResult(returnedOffset:off_t(value))
        return ["offset":value,"accepted":result == nil ? 0 : 1]
    }
    let report: [String:Any] = ["os":ProcessInfo.processInfo.operatingSystemVersionString,"rows":rows,"constructors":constructors]
    return String(data:try JSONSerialization.data(withJSONObject:report,options:[.sortedKeys]),encoding:.utf8)!
}
#endif

func executionProfileRefusals(_ parent: URL) throws {
    for mode: UInt32 in [0o500,0o700,0o755] { for writable in [false,true] {
        let f = try Fixture(parent,"execution-disabled-\(mode)-\(writable)",mode:mode), m = try Mounted(f,writable:writable)
        let before = m.volume.anchor
        let denied: (FSCheckAccessResult?,Error?) = wait { done in m.volume.accessForTesting(m.file,access:.execute,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(denied.0 == nil && code(denied.1) == Int(EACCES) && anchorMatches(before,m.volume.anchor),"fixture-writable and readonly admission cannot enable regular execution")
        m.close(); need(f.contents() == Data("original".utf8),"disabled execution preserves fixture bytes")
    } }
}

func synchronizeCompatibility(_ parent: URL) throws {
    let f = try Fixture(parent, "sync-compatibility"), m = try Mounted(f), v = m.volume
    let flags = [1, 2, 4, 0x10001, 0x10002, 0x10004]
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), replies = DispatchGroup()
    v.enqueue { held.signal(); need(release.wait(timeout: .now()+20) == .success, "release synchronization queue") }
    need(held.wait(timeout: .now()+20) == .success, "hold preceding write and synchronization")
    let before = v.anchor.generation
    var written = false, synchronized = 0, durable = sfs_result(), committedFences: Int32 = 0
    replies.enter()
    v.writeCountForTesting(contents: Data("synced!!".utf8), to: m.file, at: 0) { count, error in
        need(count == 8 && error == nil, "preceding queued write succeeds")
        durable = v.anchor; committedFences = fences(); written = true
        let counts = v.diagnosticSnapshot().0
        need(durable.generation == before + 1 && counts.commits == 1 &&
             counts.recordSuccess == 1 && counts.commitSuccess == 1, "write completes both durability fences")
        replies.leave()
    }
    for raw in flags {
        replies.enter()
        v.synchronize(flags: FSSyncFlags(rawValue: raw)!) { error in
            need(written && error == nil, "sync \(String(raw, radix: 16)) follows successful write")
            let counts = v.diagnosticSnapshot().0
            need(anchorMatches(v.anchor,durable) && counts.commits == 1 && counts.recordSuccess == 1 &&
                 counts.commitSuccess == 1 && fences() == committedFences, "sync preserves generation and existing fences")
            synchronized += 1; replies.leave()
        }
    }
    need(!written && synchronized == 0, "all sync selectors submit asynchronously behind preceding work")
    release.signal(); need(replies.wait(timeout: .now()+20) == .success, "ordered synchronization replies")
    need(synchronized == flags.count, "every timing selector and vnode origin combination succeeds")
    let trace = v.diagnosticSnapshot().1
    for raw in flags {
        need(trace.contains { $0.operation == 2005 && $0.mask == UInt64(raw) } &&
             trace.contains { $0.operation == 1005 && $0.mask == UInt64(raw) && $0.code == 0 }, "sync traces preserve raw flags")
    }
    for raw in [0, 0x10000, -1, Int.min, 3, 5, 6, 7, 0x10003, 0x10005, 0x10006, 0x10007,
                8, 0x10009, 0x20001, 0x80010001] {
        need(code(m.sync(FSSyncFlags(rawValue: raw)!)) == Int(EINVAL), "invalid synchronization flags \(raw)")
    }
    need(anchorMatches(v.anchor,durable) && v.diagnosticSnapshot().0.commits == 1 && fences() == committedFences,
         "rejected synchronization changes no durable state")
    m.close(); need(f.contents() == Data("synced!!".utf8), "preceding acknowledged write persists on reopen")
}

func successfulWrites(_ parent: URL) throws {
    let f = try Fixture(parent, "writes"), m = try Mounted(f), v = m.volume
    let generation = v.anchor.generation
    var cookie = FSDirectoryCookie.initial
    let old: (FSDirectoryVerifier, Error?) = wait { done in
        v.enumerateDirectory(m.root, startingAt: .initial, verifier: .initial, attributes: nil,
            pack: { _, _, _, next, _ in cookie = next; return false }) { done(($0, $1)) }
    }
    let data = Data((0..<150_003).map { UInt8($0 % 251) })
    let result = m.write(data, at: 13, alias: true)
    need(result.0 == data.count && result.1 == nil, "streamed delivered callback")
    let counts = v.diagnosticSnapshot().0
    need(counts.chunks == 3 && counts.commits == 1 && counts.recordSuccess == 1 && counts.commitSuccess == 1, "one commit with two real fences")
    need(v.anchor.generation == generation + 1 && m.file === m.alias, "commit transition and identity")
    let stale: (FSDirectoryVerifier, Error?) = wait { done in v.enumerateDirectory(m.root, startingAt: cookie, verifier: old.0, attributes: nil, pack: { _,_,_,_,_ in false }) { done(($0,$1)) } }
    need(stale.1 != nil, "data commit invalidates verifier")
    for flags in [FSSyncFlags.wait, .dWait, .noWait] { need(m.sync(flags) == nil, "ordered synchronization") }
    need(v.diagnosticSnapshot().0.commits == 1, "sync makes no empty commit")
    m.serial { v.diagnosticCloseForTesting(m.file) }
    need(m.write(Data([9]), at: 3).1 == nil, "delivered write remains valid after retained modes close")
    let same = FSItem.SetAttributesRequest(); same.size = UInt64(data.count + 13)
    let before = v.anchor.generation
    need(m.set(same).1 == nil && same.consumedAttributes == [.size] && v.anchor.generation == before, "same-size no-op")
    need(m.size(19).1 == nil && m.size(35).1 == nil, "shrink and sparse regrow")
    m.close()
    var expected = Data("original".utf8); expected[3] = 9
    expected.append(Data(repeating: 0, count: 5)); expected.append(data.prefix(6)); expected.append(Data(repeating: 0, count: 16))
    need(f.contents() == expected, "reopened exact bytes and zero tail")
    let ro = try Mounted(f, writable: false)
    need(code(ro.write(Data([1])).1) == Int(EROFS), "unbound diagnostic build stays read-only")
    ro.close()
}

func attributes(_ parent: URL) throws -> [Int] {
    typealias Setter = (FSItem.SetAttributesRequest) -> Void
    let fields: [(FSItem.Attribute, Setter, Int)] = [
        (.type, { $0.type = .file }, Int(EINVAL)), (.mode, { $0.mode = 0o600 }, Int(ENOTSUP)),
        (.linkCount, { $0.linkCount = 2 }, Int(EINVAL)), (.uid, { $0.uid = geteuid() }, Int(ENOTSUP)),
        (.gid, { $0.gid = getegid() }, Int(ENOTSUP)), (.flags, { $0.flags = 0 }, Int(ENOTSUP)),
        (.size, { $0.size = 17 }, 0), (.allocSize, { $0.allocSize = 0 }, Int(EINVAL)),
        (.fileID, { $0.fileID = FSItem.Identifier(rawValue: 3)! }, Int(EINVAL)),
        (.parentID, { $0.parentID = FSItem.Identifier(rawValue: 2)! }, Int(EINVAL)),
        (.accessTime, { $0.accessTime = timespec(tv_sec: 1, tv_nsec: 0) }, Int(ENOTSUP)),
        (.modifyTime, { $0.modifyTime = timespec(tv_sec: 1, tv_nsec: 0) }, Int(ENOTSUP)),
        (.changeTime, { $0.changeTime = timespec(tv_sec: 1, tv_nsec: 0) }, Int(EINVAL)),
        (.birthTime, { $0.birthTime = timespec(tv_sec: 1, tv_nsec: 0) }, Int(ENOTSUP)),
        (.backupTime, { $0.backupTime = timespec(tv_sec: 1, tv_nsec: 0) }, 0),
        (.addedTime, { $0.addedTime = timespec(tv_sec: 1, tv_nsec: 0) }, 0),
        (.supportsLimitedXAttrs, { $0.supportsLimitedXAttrs = true }, Int(EINVAL)),
        (.inhibitKernelOffloadedIO, { $0.inhibitKernelOffloadedIO = true }, Int(EINVAL))
    ]
    need(fields.count == 18, "SDK27 finite attribute table")
#if STALLION_CONTEXT_HANDLERS
    let metadataAllowed = true
#else
    let metadataAllowed = false
#endif
    let metadataFields: [FSItem.Attribute] = [.mode,.flags,.accessTime,.modifyTime,.birthTime]
    var unavailable = Set<Int>()
    let f = try Fixture(parent, "attributes")
    let direct = try Mounted(f)
    for n in [18, 61, 62, 63] {
        let request = FSItem.GetAttributesRequest()
        request.wantedAttributes = FSItem.Attribute(rawValue: Int(bitPattern: UInt(1) << n))
        let result: (FSItem.Attributes?, Error?) = wait { done in
            direct.volume.getAttributes(request, of: direct.file) { done(($0, $1)) }
        }
        need(result.0 == nil && code(result.1) == Int(ENOTSUP), "direct GET retains strict unknown refusal")
    }
    direct.close()
    for (field, set, error) in fields {
        let policyError = metadataAllowed && metadataFields.contains(field) ? 0 : error
        need(code(StallionVolume.sizeRequestError(valid: [field],metadata:metadataAllowed)) == policyError, "finite policy covers every SDK field")
        need(code(StallionVolume.sizeRequestError(valid: [.size, field],metadata:metadataAllowed)) == policyError, "finite policy covers every mixed request")
        for mixed in [false, true] {
            let m = try Mounted(f), a = FSItem.SetAttributesRequest(), before = m.volume.anchor.generation
            if mixed { a.size = before + 40 }; set(a)
            if field == .size { a.size = before + 40 }
            var previous = sfs_metadata_entry()
            m.serial { var r = sfs_result(); need(sfs_image_stat_metadata(m.coreHandle,0,(m.file as! StallionItem).inode,&previous,&r) == SFS_OK,"attribute table original metadata") }
            let constructed = a.isValid(field)
            if !constructed {
                need([FSItem.Attribute.supportsLimitedXAttrs, .inhibitKernelOffloadedIO].contains(field), "unexpected unconstructible SDK field")
                unavailable.insert(field.rawValue)
            }
            let expectedError = constructed ? policyError : 0
            let result = m.set(a), usesSize = expectedError == 0 && (mixed || field == .size)
            let usesMetadata = expectedError == 0 && metadataAllowed && constructed && metadataFields.contains(field)
            var consumed: FSItem.Attribute = usesSize ? [.size] : []
            if usesMetadata { consumed.insert(field) }
            let changedMetadata = usesMetadata && (field == .mode ? previous.mode & 0o777 != 0o600 :
                field == .flags ? previous.flags != a.flags :
                field == .accessTime ? previous.access.seconds != 1 || previous.access.nanoseconds != 0 :
                field == .modifyTime ? previous.modification.seconds != 1 || previous.modification.nanoseconds != 0 :
                previous.birth.seconds != 1 || previous.birth.nanoseconds != 0)
            let changed = (usesSize && a.size != previous.entry.size) || changedMetadata
            let valid = fields.filter { a.isValid($0.0) }.map { $0.0.rawValue }
            need(code(result.1) == expectedError, "attribute field=\(field.rawValue) mixed=\(mixed) valid=\(valid) expected=\(expectedError) actual=\(code(result.1))")
            need(a.consumedAttributes == consumed, "exact consumed fields")
            need(m.volume.anchor.generation == before + (changed ? 1 : 0), "no mutation on rejected mask or all-value no-op")
            need(m.volume.diagnosticSnapshot().0.commits == (changed ? 1 : 0), "attribute commit count")
            if mixed && expectedError != 0 { need(code(m.sync()) == expectedError, "recognized size failure sticks") }
            m.close()
        }
    }
    let m = try Mounted(f), before = m.volume.anchor
    for item in [m.root, m.link] {
        let a = FSItem.SetAttributesRequest(); a.size = UInt64.max
        let result = m.set(a, item: item)
        need(result.0 != nil && result.1 == nil && a.consumedAttributes.isEmpty, "nonregular size ignored with prepared result")
        need(anchorMatches(m.volume.anchor, before) && m.volume.diagnosticSnapshot().0.commits == 0, "ignored nonregular size leaves anchor and commit count unchanged")
    }
    need(m.set(FSItem.SetAttributesRequest()).1 == nil && anchorMatches(m.volume.anchor, before), "empty checked no-op")
    m.close()
    let oversized = try Mounted(f)
    need(code(oversized.size(UInt64.max).1) == Int(EFBIG) && code(oversized.sync()) == Int(EFBIG), "size bound sticky")
    oversized.close()
    let precedence = try Mounted(f), combined = FSItem.SetAttributesRequest()
    combined.size = 20; combined.mode = 0o600; combined.type = .file
    need(code(precedence.set(combined).1) == Int(EINVAL) && combined.consumedAttributes.isEmpty, "computed field precedes disabled field")
    precedence.close()
    return unavailable.sorted()
}

func failures(_ parent: URL) throws {
    // Actual append/short/zero/fence/slot I/O failures, not LIMIT substitutes.
    let cases: [(Int32, Int32, Int, sfs_status, sfs_phase)] = [
        (1,1,Int(ENOSPC),SFS_IO,SFS_PHASE_RECORDS), (2,1,Int(ENOSPC),SFS_IO,SFS_PHASE_RECORDS),
        (3,1,Int(EIO),SFS_IO,SFS_PHASE_RECORDS), (4,1,Int(ENOSPC),SFS_IO,SFS_PHASE_RECORD_BARRIER),
        (5,1,Int(ENOSPC),SFS_OUTCOME_UNKNOWN,SFS_PHASE_SLOT1),
        (4,2,Int(ENOSPC),SFS_OUTCOME_UNKNOWN,SFS_PHASE_COMMIT_BARRIER)
    ]
    for (index, test) in cases.enumerated() {
        let f = try Fixture(parent, "failure-\(index)"), m = try Mounted(f)
        let before = m.volume.anchor.generation
        fault(test.0, test.1); let result = m.write(Data(repeating: 3, count: 70000))
        need(hits() > 0 && result.0 == 0 && code(result.1) == test.2, "injected host errno")
        let sticky = m.volume.diagnosticSnapshot().2!
        need(sticky.result.status == test.3 && sticky.result.phase == test.4 && sticky.result.system_errno == test.2, "original terminal disposition")
        need(sticky.result.poisoned != 0 && sticky.durableGeneration == before, "old known receipt retained")
        fault(0,0)
        need(code(m.write(Data([1])).1) == test.2 && code(m.sync()) == test.2, "later operations retain first failure")
        m.serial { try! m.volume.diagnosticCloseModesForTesting(m.file, modes: []) }
        m.close()
        if test.3 == SFS_IO { need(f.contents() == Data("original".utf8), "definitely unpublished image remains old") }
        else {
            var handle: OpaquePointer?, receipt = sfs_result()
            let status = sfs_image_open_readonly(f.url.path, "image.sfs", &handle, &receipt)
            if status == SFS_OK {
                need(sfs_image_close(handle, &receipt) == SFS_OK, "unknown reopen close")
                let actual = f.contents()
                need(actual == Data("original".utf8) || actual == Data(repeating: 3, count: 70000), "unknown publication selects whole old/new")
            } else { need(status == SFS_RECOVERY_REQUIRED && handle == nil, "unknown publication requires explicit recovery") }
        }
    }
    for atCommit in [false, true] {
        let f = try Fixture(parent, atCommit ? "commit-memory" : "second-clock"), m = try Mounted(f)
        need(m.write(Data("accepted".utf8)).1 == nil, "earlier callback accepted")
        let before = m.volume.anchor.generation
        m.serial {
            // Target the real cold reconciliation allocation, independent of
            // whether a warm commit can reuse its metadata cache storage.
            if atCommit { m.volume.diagnosticBeforeCommit = { [coreHandle = m.coreHandle] in
                sfs_image_clear_read_cache(coreHandle); fault(7,1)
            } }
            else { m.volume.diagnosticAfterChunk = { _ in fault(6,1) } }
        }
        let result = m.write(Data(repeating: 2, count: 150000))
        need(result.0 == 0 && code(result.1) == Int(atCommit ? ENOMEM : ENXIO), "whole callback rejected")
        let original = m.volume.diagnosticSnapshot().2!.result
        need(original.transaction_active == (atCommit ? 0 : 1) && original.poisoned == 0, "discarded and active abort branches")
        need(m.volume.anchor.generation == before && code(m.sync()) == code(result.1), "prior committed receipt survives")
        m.close(); need(f.contents() == Data("accepted".utf8), "earlier acknowledgment survives rejected callback")
    }
    let f = try Fixture(parent, "postcommit"), m = try Mounted(f)
    m.serial { m.volume.diagnosticAfterSizeCommit = { fault(8,1) } }
    let a = FSItem.SetAttributesRequest(); a.size = 70
    let before = m.volume.anchor.generation, result = m.set(a)
    need(result.0?.size == 70 && result.1 == nil && hits() == 0 && a.consumedAttributes == [.size] && m.volume.anchor.generation == before + 1, "prebuilt size reply needs no postcommit fetch")
    m.close(); need(f.contents().count == 70, "prepared reply matches committed resize")
    let rolloverFixture = try Fixture(parent, "rollover"), rollover = try Mounted(rolloverFixture)
    need(rollover.write(Data("accepted".utf8)).1 == nil, "rollover prior callback")
    rollover.serial { rollover.volume.diagnosticAfterChunk = { bytes in if bytes == 1024 * 1024 { fault(1,1) } } }
    let failedRollover = rollover.write(Data(repeating: 5, count: 1024 * 1024 + 65536))
    need(failedRollover.0 == 0 && code(failedRollover.1) == Int(ENOSPC) && hits() != 0, "rollover append error rejects whole callback")
    rollover.close(); need(rolloverFixture.contents() == Data("accepted".utf8), "rollover preserves prior acknowledgment")
    let shortFixture = try Fixture(parent, "short-success"), short = try Mounted(shortFixture)
    fault(9,0); need(short.write(Data("complete".utf8)).1 == nil && hits() > 0, "short writes completed exactly")
    short.close(); need(shortFixture.contents() == Data("complete".utf8), "short-write exact data")
    let unsupportedFixture = try Fixture(parent, "unexpected-unsupported"), unsupported = try Mounted(unsupportedFixture)
    unsupported.serial { unsupported.volume.diagnosticBeforeCommit = { fault(10,1) } }
    need(code(unsupported.write(Data([1])).1) == Int(ENOTSUP) && hits() > 0, "unexpected core unsupported")
    let terminal = unsupported.volume.diagnosticSnapshot().2!
    need(terminal.result.status == SFS_UNSUPPORTED && terminal.result.poisoned != 0 && code(unsupported.sync()) == Int(ENOTSUP), "unsupported is terminal with original receipt")
    let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size]
    let blocked: (FSItem.Attributes?, Error?) = wait { done in unsupported.volume.getAttributes(request, of: unsupported.file) { done(($0,$1)) } }
    need(blocked.0 == nil && code(blocked.1) == Int(ENOTSUP), "terminal unsupported closes ordinary core access")
    unsupported.close(); need(unsupportedFixture.contents() == Data("original".utf8), "unexpected unsupported never publishes")
}

func admission(_ parent: URL) throws {
    let f = try Fixture(parent, "admission"), m = try Mounted(f), v = m.volume
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
    v.enqueue { held.signal(); need(release.wait(timeout: .now() + 20) == .success, "release held owner") }
    need(held.wait(timeout: .now() + 20) == .success, "held serial queue")
    let a = FSItem.GetAttributesRequest(); a.wantedAttributes = [.fileID]
    let replies = DispatchGroup()
    for _ in 0..<ReadOnlyLimits.callbacks { replies.enter(); v.getAttributes(a, of: m.file) { _, _ in replies.leave() } }
    var rejected = 0
    v.writeCountForTesting(contents: Data([1]), to: m.file, at: 0) { count, error in
        need(count == 0 && code(error) == Int(EAGAIN), "prequeue failure")
        rejected += 1
        // Reentrant sync must see the error before the rejection callback.
        v.synchronize(flags: .wait) { need(code($0) == Int(EAGAIN), "sync cannot overtake failure latch") }
    }
    need(rejected == 1 && v.diagnosticSnapshot().2?.code == Int(EAGAIN), "exact immediate refusal")
    release.signal(); need(replies.wait(timeout: .now() + 20) == .success, "accepted work drains")
    for flag in [FSSyncFlags.wait, .dWait, .noWait] { need(code(m.sync(flag)) == Int(EAGAIN), "later sync preserves prequeue error") }
    let observed = v.diagnosticSnapshot()
    need(observed.0.syncs == 4 && observed.1.filter { $0.operation == 1005 && $0.code == Int(EAGAIN) }.count == 4, "rejected sync arrivals/outcomes observed")
    for flag in [FSSyncFlags.wait, .dWait, .noWait] {
        need(observed.1.contains { $0.operation == 2005 && $0.mask == UInt64(flag.rawValue) } && observed.1.contains { $0.operation == 1005 && $0.mask == UInt64(flag.rawValue) && $0.code == Int(EAGAIN) }, "every sticky sync flag has entry/completion")
    }
    m.close(); need(f.contents() == Data("original".utf8), "saturation retains no writes")
    let overflow = try Mounted(f)
    for _ in 0..<4097 { need(overflow.write(Data()).1 == nil, "zero write trace operand") }
    let snapshot = overflow.volume.diagnosticSnapshot()
    need(snapshot.1.count == 4096 && snapshot.0.overflow && snapshot.0.commits == 0, "bounded trace overflow")
    overflow.close()
    let bytes = try Mounted(f)
    need(code(bytes.write(Data(count: ReadOnlyLimits.retainedBytes)).1) == Int(EAGAIN), "whole payload budget before retention")
    need(bytes.volume.diagnosticSnapshot().0.commits == 0, "oversized payload never reaches core")
    bytes.close()
    let racing = try Mounted(f), completed = DispatchGroup()
    for offset in [off_t(-1), off_t.max] {
        completed.enter()
        DispatchQueue.global().async(execute: DispatchWorkItem {
            racing.volume.writeCountForTesting(contents: Data([1]), to: racing.file, at: offset) { count, error in
                need(count == 0 && [Int(EINVAL), Int(EFBIG)].contains(code(error)), "concurrent prequeue failure"); completed.leave()
            }
        })
    }
    need(completed.wait(timeout: .now() + 20) == .success, "first-error race finishes")
    let first = racing.volume.diagnosticSnapshot().2!
    need([Int(EINVAL), Int(EFBIG)].contains(first.code) && code(racing.sync()) == first.code, "first observed error survives concurrent refusal")
    racing.close()
}

func lifetimeAndBinding(_ parent: URL) throws {
    let f = try Fixture(parent, "lifetime")
    let resource = FSPathURLResource(url: f.url, writable: true)
    let unbound = fixtureFileSystem()
    let loaded: (FSVolume?, Error?) = wait { done in unbound.loadResource(resource: resource, force: false) { done(($0,$1)) } }
    need(loaded.1 == nil && (loaded.0 as! StallionVolume).requestedMountOptions.contains(.readOnly), "public default resource remains read-only")
#if STALLION_CONTEXT_HANDLERS
    let unboundVolume = loaded.0 as! StallionVolume
    let refusedLink: (FSCreateLinkResult?, Error?) = wait { done in
        unboundVolume.linkResultForTesting(StallionItem(2), name: FSFileName(string: "new-name"), directory: StallionItem(1),
            caller: CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { done(($0,$1)) }
    }
    need(refusedLink.0 == nil && code(refusedLink.1) == Int(EROFS), "writable generic resource without UUID cannot link")
#endif
    let unloaded: Error? = wait { unbound.unloadResource(resource: resource, replyHandler: $0) }; need(unloaded == nil, "unbound unload")
    let wrong = fixtureFileSystem(); wrong.diagnosticUUID = UUID()
    let denied: (FSVolume?, Error?) = wait { done in wrong.loadResource(resource: resource, force: false) { done(($0,$1)) } }
    need(denied.0 == nil && code(denied.1) == Int(EACCES), "wrong UUID binding refused")
    let bound = fixtureFileSystem(); bound.diagnosticUUID = f.identity
    let readonlyResource = FSPathURLResource(url: f.url, writable: false)
    let deniedMode: (FSVolume?, Error?) = wait { done in bound.loadResource(resource: readonlyResource, force: false) { done(($0,$1)) } }
    need(deniedMode.0 == nil && code(deniedMode.1) == Int(EACCES), "resource writable gate")
    let m = try Mounted(f), v = m.volume
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), drained = DispatchSemaphore(value: 0)
    v.enqueue { held.signal(); need(release.wait(timeout: .now() + 20) == .success, "lifecycle release") }
    need(held.wait(timeout: .now() + 20) == .success, "hold lifecycle owner")
    var written = false
    v.writeCountForTesting(contents: Data("durable!".utf8), to: m.file, at: 0) { count, error in
        need(count == 8 && error == nil, "accepted write completes before unmount")
        let busy = v.unload(); need(!busy.consumed && code(busy.error) == Int(EBUSY), "write reply keeps handle ownership")
        written = true
    }
    v.unmount { need(written, "unmount drains accepted write"); drained.signal() }
    release.signal(); need(drained.wait(timeout: .now() + 20) == .success, "drain write lifecycle")
    let ordered = v.diagnosticSnapshot().1
    let writeRecord = ordered.last { $0.operation == 1 }!, unmountRecord = ordered.last { $0.operation == 1003 }!
    need(writeRecord.sequence < unmountRecord.sequence && writeRecord.finished <= unmountRecord.finished, "shared write/lifecycle sequence and timestamps")
    need(m.sync() == nil, "maintenance sync after unmount")
    let trace = v.diagnosticSnapshot().1
    let busy = trace.last { $0.operation == 1006 && $0.code == Int(EBUSY) }!
    let syncEntry = trace.last { $0.operation == 2005 }!, syncDone = trace.last { $0.operation == 1005 }!
    need(writeRecord.sequence < busy.sequence && busy.sequence < unmountRecord.sequence && unmountRecord.sequence < syncEntry.sequence && syncEntry.sequence < syncDone.sequence, "write busy-unload unmount sync causal trace")
    let reclaim: Error? = wait { v.reclaimForTesting(m.file, eligible: true, replyHandler: $0) }
    need(reclaim == nil, "post-unmount controlled reclaim")
    let remounted: Error? = wait { v.mount(arguments: [], replyHandler: $0) }; need(remounted == nil, "remount after completed drain")
    m.close(); need(f.contents() == Data("durable!".utf8), "lifetime retains durable callback")
}

func retainedTraceSnapshot(_ parent: URL) throws {
    let f = try Fixture(parent, "trace-snapshot"), m = try Mounted(f), v = m.volume
    func values(_ records: [StallionVolume.WriteRecord]) -> [[UInt64]] {
        records.map { record in
            let r = record.result
            let fields: [UInt64] = [record.sequence, record.operation, record.inode, record.offset, record.length, record.mask,
                record.started, record.finished, record.generation, UInt64(bitPattern: Int64(record.count)), UInt64(bitPattern: Int64(record.code)),
                UInt64(r.status.rawValue), UInt64(r.phase.rawValue), UInt64(bitPattern: Int64(r.system_errno)),
                r.generation, r.committed_end, r.physical_end, r.device, r.inode,
                UInt64(r.coverage.rawValue), UInt64(r.incomplete_reason.rawValue), UInt64(r.limit_reason.rawValue),
                UInt64(r.fence_attempted), UInt64(r.fence_succeeded), UInt64(bitPattern: Int64(r.transaction_active)), UInt64(bitPattern: Int64(r.poisoned))]
            return fields + rawBytes(r.uuid).map(UInt64.init) + rawBytes(r.root_digest).map(UInt64.init)
        }
    }
    let live = v.diagnosticTraceStorageForTesting(), saved = v.diagnosticSnapshot()
    let savedValues = values(saved.1), savedCallbacks = saved.0.callbacks, savedCommits = saved.0.commits
    let exportedAddress = saved.1.withUnsafeBufferPointer { UInt(bitPattern: UnsafeRawPointer($0.baseAddress!)) }
    need(live.count > 0 && live.capacity >= 4096 && exportedAddress != live.address, "snapshot owns storage independent of reserved live trace")
    withExtendedLifetime(saved) {
        need(m.write(Data("snapshot".utf8)).1 == nil, "write while exported snapshot remains retained")
        need(m.size(13).1 == nil, "resize while same snapshot remains retained")
        let after = v.diagnosticTraceStorageForTesting(), current = v.diagnosticSnapshot()
        need(after.address == live.address && after.capacity == live.capacity && after.count == live.count + 2, "postcommit appends keep original reserved trace buffer")
        need(values(saved.1) == savedValues && saved.0.callbacks == savedCallbacks && saved.0.commits == savedCommits, "retained snapshot contents stay unchanged")
        need(current.1.count == after.count && values(current.1).starts(with: savedValues), "new trace preserves complete old records")
        need(current.1.suffix(2).map(\.operation) == [1, 2] && current.1.suffix(2).allSatisfy { $0.code == 0 }, "write and resize trace outcomes remain correct")
        need(current.0.commits == savedCommits + 2 && current.0.callbacks == savedCallbacks + 2, "live counters reflect both commits")
    }
    m.close()
    need(f.contents() == Data("snapshot".utf8) + Data(repeating: 0, count: 5), "retained trace does not change saved file contents")
}

func preparedReplyFailure(_ parent: URL) throws {
    let f = try Fixture(parent, "prepare-failure"), m = try Mounted(f)
    need(m.write(Data("accepted".utf8)).1 == nil, "preparation baseline accepted")
    let before = m.volume.anchor.generation
    // A throwing preparation seam models a fallible conversion/admission step;
    // it is not evidence of a recoverable Swift allocator or SDK constructor OOM.
    m.serial { m.volume.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) } }
    let a = FSItem.SetAttributesRequest(); a.size = 128
    let result = m.set(a)
    need(result.0 == nil && code(result.1) == Int(ENOMEM) && a.consumedAttributes.isEmpty, "precommit preparation error consumes no fields")
    need(m.volume.anchor.generation == before && code(m.sync()) == Int(ENOMEM), "preparation preserves committed anchor and first error")
    m.serial {
        var r = sfs_result(), info = sfs_image_information()
        need(sfs_image_get_information(m.coreHandle, &info, &r) == SFS_OK && r.transaction_active == 0 && r.generation == before, "preparation abort completed")
        try! m.volume.diagnosticCloseModesForTesting(m.file, modes: [])
    }
    m.close(); need(f.contents() == Data("accepted".utf8), "preparation never publishes resize")
}

func detachedTokenRoutes(_ parent: URL) throws {
    let f = try Fixture(parent, "detached-routes"), m = try Mounted(f), v = m.volume
    let originalToken = (m.file as! StallionItem).pin!
    // Only this direct helper edits names through C; no adapter namespace
    // callback is enabled and no installed unlink routing is claimed.
    m.serial {
        try! v.diagnosticMutationForTesting { h, r in
            need(sfs_image_unlink_expected(h, 1, "file", 4, f.id, &r) == SFS_OK, "drop first alias")
            need(sfs_image_unlink_expected(h, 1, "alias", 5, f.id, &r) == SFS_OK, "drop final alias")
            need(sfs_image_unlink_expected(h, 1, "link", 4, (m.link as! StallionItem).inode, &r) == SFS_OK, "drop symlink name")
        }
        need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("original".utf8), "adapter shared read helper uses detached token")
    }
    let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size, .linkCount, .fileID]
    let st: (FSItem.Attributes?, Error?) = wait { done in v.getAttributes(request, of: m.alias) { done(($0,$1)) } }
    need(st.1 == nil && st.0?.size == 8 && st.0?.linkCount == 0 && m.alias === m.file, "detached aliases retain canonical object and metadata")
    let parentRequest = FSItem.GetAttributesRequest(); parentRequest.wantedAttributes = [.parentID]
    let unavailable: (FSItem.Attributes?, Error?) = wait { done in v.getAttributes(parentRequest, of: m.file) { done(($0,$1)) } }
    need(unavailable.0 == nil && code(unavailable.1) == Int(ENOTSUP), "detached parent is unavailable")
    let value: (Data?, Error?) = wait { done in v.getXattr(named: FSFileName(string: "note"), of: m.file) { done(($0,$1)) } }
    let names: ([FSFileName]?, Error?) = wait { done in v.listXattrs(of: m.alias) { done(($0,$1)) } }
    need(value.1 == nil && value.0 == Data("value".utf8) && names.1 == nil && names.0?.map(\.data) == [Data("note".utf8)], "detached xattr token routes")
    let target: (FSFileName?, Error?) = wait { done in v.readSymbolicLink(m.link) { done(($0,$1)) } }
    need(target.1 == nil && target.0?.data == Data("file".utf8), "detached symlink token route")
#if STALLION_CONTEXT_HANDLERS
    if FSWriteFileResult.requestedAttributes.isAttributeWanted(.parentID) || FSSetAttributesResult.requestedAttributes.isAttributeWanted(.parentID) {
        let before = v.anchor
        let denied = FSWriteFileResult.requestedAttributes.isAttributeWanted(.parentID) ? m.write(Data("detached".utf8)).1 : m.size(11).1
        need(code(denied) == Int(ENOTSUP) && anchorMatches(v.anchor, before), "required detached parent refuses before commit")
        m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("original".utf8), "detached preparation refusal preserves bytes") }
        m.close(); return
    }
#endif
    need(m.write(Data("detached".utf8), alias: true).1 == nil, "detached write through alias")
    let resized = m.size(11); need(resized.1 == nil && resized.0?.size == 11, "detached precommit size reply")
    m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("detached".utf8) + Data(repeating: 0, count: 3), "detached resize/read bytes") }
    for name in ["file", "alias", "link"] {
        let missing: (FSItem?, Error?) = wait { done in v.lookupItem(named: FSFileName(string: name), inDirectory: m.root) { done(($0,$2)) } }
        need(missing.0 == nil && code(missing.1) == Int(ENOENT), "no namespace resurrection")
    }
#if STALLION_CONTEXT_HANDLERS
    // Pure refusal body; actual contextual selectors require a kernel FSContext.
    let refused: Error? = wait { v.refusedMutationForTesting(replyHandler: $0) }
    let xattrRefused: Error? = wait { v.refusedMutationForTesting(replyHandler: $0) }
#else
    let refused: Error? = wait { v.removeItem(m.file, named: FSFileName(string: "file"), fromDirectory: m.root, replyHandler: $0) }
    let xattrRefused: Error? = wait { v.setXattr(named: FSFileName(string: "note"), to: Data(), on: m.file, policy: .alwaysSet, replyHandler: $0) }
#endif
    need(code(refused) == Int(EROFS) && code(xattrRefused) == Int(EROFS), "contextless and pure refusal paths remain read-only")
    let no: Error? = wait { v.reclaimForTesting(m.file, eligible: false, replyHandler: $0) }; need(no == nil, "false reclaim replies nil")
    m.serial { need(v.ownsForTesting(m.file) && (m.file as! StallionItem).pin != nil, "false reclaim retains ownership") }
    let yes: Error? = wait { v.reclaimForTesting(m.file, eligible: true, replyHandler: $0) }; need(yes == nil, "controlled successful detached reclaim")
    m.serial {
        var r = sfs_result(), st = sfs_pin_stat()
        need(!v.ownsForTesting(m.file) && (m.file as! StallionItem).pin == nil && sfs_image_pin_stat(m.coreHandle, originalToken, &st, &r) == SFS_INVALID, "successful reclaim releases exactly one core token")
    }
    m.close()
    var h: OpaquePointer?, r = sfs_result(), entry = sfs_entry()
    need(sfs_image_open_readonly(f.url.path, "image.sfs", &h, &r) == SFS_OK, "detached reopen")
    need(sfs_image_stat(h, 0, f.id, &entry, &r) == SFS_NOT_FOUND, "detached inode remains outside committed namespace")
    need(sfs_image_close(h, &r) == SFS_OK, "detached reopen close")
}

func pinOwnershipLimits(_ parent: URL) throws {
    let f = try Fixture(parent, "pin-capacity", extra: true), m = try Mounted(f, itemLimit: 3), v = m.volume
    let full: (FSItem?, Error?) = wait { done in v.lookupItem(named: FSFileName(string: "extra"), inDirectory: m.root) { done(($0,$2)) } }
    need(full.0 == nil && code(full.1) == Int(ENFILE), "finite canonical and core pin capacity")
    let alias: (FSItem?, Error?) = wait { done in v.lookupItem(named: FSFileName(string: "alias"), inDirectory: m.root) { done(($0,$2)) } }
    need(alias.1 == nil && alias.0 === m.file, "full capacity still reuses canonical alias")
    let before = (m.file as! StallionItem).pin!
    let retained: Error? = wait { v.reclaimForTesting(m.file, eligible: false, replyHandler: $0) }; need(retained == nil, "lookup/reclaim false boundary")
    let released: Error? = wait { v.reclaimForTesting(m.file, eligible: true, replyHandler: $0) }; need(released == nil, "capacity release")
    let again: (FSItem?, Error?) = wait { done in v.lookupItem(named: FSFileName(string: "file"), inDirectory: m.root) { done(($0,$2)) } }
    need(again.1 == nil && again.0 !== m.file, "lookup after reclaim has new canonical owner")
    let next = (again.0 as! StallionItem).pin!
    need(next.slot == before.slot && next.incarnation > before.incarnation, "new ownership cannot reuse old token")
    let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size]
    let stale: (FSItem.Attributes?, Error?) = wait { done in v.getAttributes(request, of: m.file) { done(($0,$1)) } }
    need(stale.0 == nil && code(stale.1) == Int(EINVAL), "stale FSItem cannot resolve new owner")
    let done: Error? = wait { v.reclaimForTesting(again.0!, eligible: true, replyHandler: $0) }; need(done == nil, "new owner cleanup")
    let _: Bool = wait { signal in v.unmount { signal(true) } }
    let busy: Error? = wait { v.deactivate(options: [], replyHandler: $0) }; need(code(busy) == Int(EBUSY), "deactivate retains root while nonroot survives")
    let busyUnload: Bool = wait { done in v.enqueue { done(v.unload().consumed) } }; need(!busyUnload, "busy unload retains handle and pins")
    m.close()
    let allocation = try Fixture(parent, "pin-allocation")
    var h: OpaquePointer?, r = sfs_result()
    need(sfs_image_open(allocation.url.path, "image.sfs", &h, &r) == SFS_OK, "allocation fixture open")
    let volume = StallionVolume(identity: fixtureFileSystemIdentity, admission: .forTesting(handle: h!, anchor: r, writable: true), resource: FSPathURLResource(url: allocation.url, writable: true), scope: false, queue: DispatchQueue(label: "sfs.pin.allocation"))
    fault(7, 1)
    do { try volume.enableWriteDiagnostic(expectedUUID: allocation.identity); fatalError("pin allocation should fail before exposure") }
    catch { need(code(error) == Int(ENOMEM) && hits() == 1 && !volume.diagnosticWritable, "pin configuration NOMEM stays unexposed") }
    fault(0, 0)
    let consumed: Bool = wait { done in volume.enqueue { done(volume.unload().consumed) } }; need(consumed, "failed configuration handle consumed")
}

func reclaimErrorAndRoot(_ parent: URL) throws {
    let f = try Fixture(parent, "reclaim-error"), m = try Mounted(f), v = m.volume
    // Corrupt only the adapter's private test token; no SDK state is fabricated.
    m.serial { (m.file as! StallionItem).pin = sfs_pin() }
    let error: Error? = wait { v.reclaimForTesting(m.file, eligible: true, replyHandler: $0) }
    need(code(error) == Int(EINVAL), "release failure is retained as terminal evidence")
    m.serial {
        need(!v.ownsForTesting(m.file), "failed release never reinserts reclaimed item")
        try! v.diagnosticCloseModesForTesting(m.link, modes: [])
    }
    need(code(m.sync()) == Int(EINVAL), "release error sticks")
    m.close()
    let rootFixture = try Fixture(parent, "root-lifetime"), rootMount = try Mounted(rootFixture), rootVolume = rootMount.volume
    let token = (rootMount.root as! StallionItem).pin!
    let rejected: Error? = wait { rootVolume.reclaimForTesting(rootMount.root, eligible: false, replyHandler: $0) }; need(rejected == nil, "false root reclaim")
    rootMount.serial { need(rootVolume.ownsForTesting(rootMount.root), "false root reclaim keeps activation token") }
    let accepted: Error? = wait { rootVolume.reclaimForTesting(rootMount.root, eligible: true, replyHandler: $0) }; need(accepted == nil, "successful root reclaim consumes activation owner")
    let activated: (FSItem?, Error?) = wait { done in rootVolume.activate { done(($0,$1)) } }
    need(activated.0 == nil && code(activated.1) == Int(EBUSY), "root reclaim does not renew activation")
    rootMount.serial {
        var r = sfs_result(), st = sfs_pin_stat()
        need(sfs_image_pin_stat(rootMount.coreHandle, token, &st, &r) == SFS_INVALID, "old root token stays invalid")
    }
    rootMount.close()
    let retainedFixture = try Fixture(parent, "activation-root"), retained = try Mounted(retainedFixture), rv = retained.volume
    let retainedToken = (retained.root as! StallionItem).pin!
    let _: Bool = wait { done in rv.unmount { done(true) } }
    for item in [retained.file, retained.link] {
        let error: Error? = wait { rv.reclaimForTesting(item, eligible: true, replyHandler: $0) }; need(error == nil, "nonroot reclaim before deactivate")
    }
    let deactivated: Error? = wait { rv.deactivate(options: [], replyHandler: $0) }; need(deactivated == nil, "deactivate releases activation-owned root")
    retained.serial {
        var r = sfs_result(), st = sfs_pin_stat()
        need(!rv.ownsForTesting(retained.root) && sfs_image_pin_stat(retained.coreHandle, retainedToken, &st, &r) == SFS_INVALID, "activation root released without data access")
    }
    let next: (FSItem?, Error?) = wait { done in rv.activate { done(($0,$1)) } }
    need(next.0 == nil && code(next.1) == Int(EBUSY), "deactivated instance requires a fresh load")
    let mounted: Error? = wait { rv.mount(arguments: [], replyHandler: $0) }; need(code(mounted) == Int(EINVAL), "deactivated instance remains inactive")
    retained.close()
}

#if STALLION_CONTEXT_HANDLERS
func metadataValue(_ m: CreationMount, _ item: StallionItem) -> sfs_metadata_entry {
    var value = sfs_pin_stat()
    m.serial { var r = sfs_result(); need(sfs_image_pin_stat(m.coreHandle,item.pin!,&value,&r) == SFS_OK,"metadata setter exact held token") }
    return value.metadata
}
func metadataSet(_ m: CreationMount, _ item: FSItem, _ request: FSItem.SetAttributesRequest,
                 caller: CallerIdentity? = nil) -> (FSItem.Attributes?,Error?) {
    wait { done in m.volume.setAttributesValueForTesting(request,on:item,caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
}
func metadataReopened(_ m: CreationMount, _ inode: UInt64, _ expected: sfs_metadata_entry) {
    var h: OpaquePointer?, r = sfs_result(), current = sfs_metadata_entry()
    need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK && sfs_image_stat_metadata(h,0,inode,&current,&r) == SFS_OK,"metadata readonly reopen")
    need(current.mode == expected.mode && current.uid == expected.uid && current.gid == expected.gid && current.flags == expected.flags &&
         current.entry.inode == expected.entry.inode && current.entry.kind == expected.entry.kind && current.entry.parent == expected.entry.parent &&
         current.entry.name_length == expected.entry.name_length && sameBytes(current.entry.name,expected.entry.name) && current.link_count == expected.link_count &&
         current.entry.size == expected.entry.size && current.referenced_data_bytes == expected.referenced_data_bytes,"reopened metadata and unselected identity/data fields")
    for (a,b) in [(current.access,expected.access),(current.modification,expected.modification),(current.birth,expected.birth),(current.change,expected.change)] {
        need(a.seconds == b.seconds && a.nanoseconds == b.nanoseconds,"reopened exact nanosecond timestamp")
    }
    need(sfs_image_close(h,&r) == SFS_OK,"metadata inspection close")
}
func metadataRequest() -> FSItem.SetAttributesRequest {
    let a = FSItem.SetAttributesRequest(); a.mode = 0o700; a.flags = supportedBSDFlags
    a.accessTime = timespec(tv_sec:-3,tv_nsec:999_999_999)
    a.modifyTime = timespec(tv_sec:1,tv_nsec:1)
    a.birthTime = timespec(tv_sec:-10,tv_nsec:123_456_789)
    return a
}
func contextualMetadata(_ parent: URL) throws {
    let required = FSSetAttributesResult.requestedAttributes.wantedAttributes.union(.flags)
    let fields: FSItem.Attribute = [.mode,.flags,.accessTime,.modifyTime,.birthTime]
    for kind in 0..<4 {
        let m = try CreationMount(parent,"metadata-values-\(kind)",directory:true,limit:6), v = m.volume
        let item: StallionItem
        if kind == 0 { item = m.create("file").2! }
        else if kind == 1 { item = m.directory as! StallionItem }
        else if kind == 2 { item = createSymlink(m,FSFileName(string:"target"),name:"link").2! }
        else { item = m.root as! StallionItem }
        if kind == 0 { m.serial { try! v.diagnosticMutationForTesting { h,r in
            need(sfs_image_write(h,item.inode,0,"original",8,&r) == SFS_OK && sfs_image_link(h,item.inode,1,"alias",5,&r) == SFS_OK,"metadata file bytes and real alias")
        } } }
        let before = metadataValue(m,item), token = item.pin!, anchor = v.anchor, a = metadataRequest()
        a.size = kind == 0 ? 13 : UInt64.max
        var snapshot: FSItem.Attributes?, constructed = false, committing = false
        m.serial {
            v.preparedAttributesForTesting = { name,value in if name == "FSSetAttributesResult" { need(!committing && a.consumedAttributes.isEmpty,"metadata snapshot and consumption precede commit"); snapshot = value } }
            v.rejectResultForTesting = { name in if name == "FSSetAttributesResult" { constructed = true; need(snapshot != nil && !committing && a.consumedAttributes.isEmpty,"real metadata constructor before commit") }; return false }
            v.diagnosticBeforeCommit = { need(a.consumedAttributes.isEmpty,"no metadata consumption before verified commit"); committing = true }
        }
        let result = metadataSet(m,item,a), after = metadataValue(m,item)
        need(result.0 != nil && result.1 == nil && constructed && committing && snapshot != nil && v.anchor.generation == anchor.generation+1,"actual full-mask atomic metadata result succeeds")
        need(a.consumedAttributes == fields.union(kind == 0 ? [.size] : []) && sameBytes(token,item.pin!),"exact supported metadata consumption and unchanged owned token")
        checkPreparedAttributes(snapshot!,after,required:required)
        need(after.mode == ((before.mode & UInt32(S_IFMT)) | 0o700) && after.access.seconds == -3 && after.access.nanoseconds == 999_999_999 &&
             after.modification.seconds == 1 && after.modification.nanoseconds == 1 && after.birth.seconds == -10 && after.birth.nanoseconds == 123_456_789,"exact explicit mode and signed nanosecond times")
        need(after.uid == before.uid && after.gid == before.gid && after.flags == supportedBSDFlags && after.link_count == before.link_count && after.entry.parent == before.entry.parent,"selected flags and unselected ownership/links/parent")
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil }
        if kind == 0 {
            need(m.lookup("alias") === item,"mode/time update preserves canonical alias")
            m.serial { need(try! v.diagnosticReadForTesting(item,length:20) == Data("original".utf8)+Data(repeating:0,count:5),"combined resize preserves data and zero extension") }
        }
        if kind == 2 { symlinkReadback(m,item,Data("target".utf8)) }
        let noOp = metadataRequest(); noOp.size = kind == 0 ? 13 : UInt64.max
        let sameAnchor = v.anchor, commits = v.diagnosticSnapshot().0.commits
        m.serial { v.diagnosticBeforePrepare = { need(false,"all-value metadata no-op must not begin") }; v.diagnosticBeforeCommit = { need(false,"metadata no-op must not commit") } }
        need(metadataSet(m,item,noOp).1 == nil && noOp.consumedAttributes == a.consumedAttributes && anchorMatches(sameAnchor,v.anchor) && v.diagnosticSnapshot().0.commits == commits,"all-request same-value success has no commit")
        m.close(); metadataReopened(m,item.inode,after)
        if kind == 0 { m.reopened("file",inode:item.inode,bytes:Data("original".utf8)+Data(repeating:0,count:5)); m.reopened("alias",inode:item.inode) }
    }
    // Equal-to-original requested mtime must be restored after resize changes it.
    let m = try CreationMount(parent,"metadata-resize-original-time"), item = m.create().2!, before = metadataValue(m,item), a = FSItem.SetAttributesRequest()
    a.size = 19; a.modifyTime = try checkedTime(before.modification)
    let result = metadataSet(m,item,a), after = metadataValue(m,item)
    need(result.0 != nil && result.1 == nil && a.consumedAttributes == [.size,.modifyTime] && after.entry.size == 19 &&
         after.modification.seconds == before.modification.seconds && after.modification.nanoseconds == before.modification.nanoseconds,"explicit original mtime wins over changed resize mtime")
    checkPreparedAttributes(result.0!,after,required:required); m.close(); metadataReopened(m,item.inode,after)
    try metadataAccessChecks(parent); try metadataRefusals(parent); try metadataDetached(parent,required:required)
    try metadataFailures(parent,required:required); try metadataQueued(parent); try supportedFlags(parent)
}
func supportedFlags(_ parent: URL) throws {
    let values: [UInt32] = [0, UInt32(UF_NODUMP), UInt32(UF_HIDDEN), supportedBSDFlags]
    need(supportedBSDFlags == 0x8001,"SDK named flags match exact SFS_FLAGS_SUPPORTED core mask")
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    // Unsupported existing values are pure policy inputs, never corrupt image fixtures.
    for flags in values + [UInt32(UF_IMMUTABLE), UInt32(UF_APPEND), UInt32(SF_IMMUTABLE), UInt32.max,
                           supportedBSDFlags | UInt32(UF_COMPRESSED)] {
        for kind in [SFS_FILE,SFS_DIRECTORY,SFS_SYMLINK] {
            var m = sfs_metadata_entry(); m.uid = geteuid(); m.mode = 0o700; m.flags = flags; m.entry.kind = kind; m.link_count = 1
            var checks: [() throws -> Void] = [
                { try checkMetadataOwnerPolicy(m,owner:geteuid(),caller:caller) },
                { try checkXattrOwnerPolicy(m,owner:geteuid(),caller:caller) }]
            if kind == SFS_DIRECTORY { checks.append { try checkLinkParentPolicy(m,owner:geteuid(),caller:caller) } }
            if kind == SFS_FILE { checks.append { try checkOwnerPolicy(m,owner:geteuid(),caller:caller,access:.execute,writable:true,hasACL:false,allowFileExecution:true) } }
            for check in checks {
                do { try check(); need(values.contains(flags),"unsupported existing flags must refuse") }
                catch { need(!values.contains(flags) && code(error) == Int(ENOTSUP),"exact existing flags policy without stripping") }
            }
        }
    }
    for kind in 0..<4 {
        let m = try CreationMount(parent,"flags-values-\(kind)",directory:true,limit:6), v = m.volume
        let item = kind == 0 ? m.create("item").2! : kind == 1 ? m.directory as! StallionItem :
            kind == 2 ? createSymlink(m,FSFileName(string:"target"),name:"item").2! : m.root as! StallionItem
        for flags in [UInt32(0),0,UInt32(UF_NODUMP),UInt32(UF_NODUMP),0,UInt32(UF_HIDDEN),UInt32(UF_HIDDEN),0,supportedBSDFlags,supportedBSDFlags,0] {
            let a = FSItem.SetAttributesRequest(); a.flags = flags
            let before = metadataValue(m,item), anchor = v.anchor, commits = v.diagnosticSnapshot().0.commits
            var prepared = false
            m.serial { v.preparedAttributesForTesting = { name,value in if name == "FSSetAttributesResult" {
                need(a.consumedAttributes.isEmpty && value.isValid(.flags) && value.flags == flags,"flags result prepared before consumption"); prepared = true
            } } }
            let result = metadataSet(m,item,a), after = metadataValue(m,item), changed = flags != before.flags
            need(result.0 != nil && result.1 == nil && prepared && a.consumedAttributes == [.flags],"flags-only exact consumption")
            checkPreparedAttributes(result.0!,after,required:FSSetAttributesResult.requestedAttributes.wantedAttributes.union(.flags))
            need(after.flags == flags && after.mode == before.mode && sameBytes(after.access,before.access) && sameBytes(after.modification,before.modification) && sameBytes(after.birth,before.birth),"flags-only preserves unrelated metadata")
            need(v.anchor.generation == anchor.generation + (changed ? 1 : 0) && v.diagnosticSnapshot().0.commits == commits + (changed ? 1 : 0),"flags-only commits only real changes")
            if !changed { need(anchorMatches(anchor,v.anchor) && sameBytes(after.change,before.change),"same-value flags preserve anchor and ctime") }
            m.serial { v.preparedAttributesForTesting = nil }
        }
        let flagged = FSItem.SetAttributesRequest(); flagged.flags = supportedBSDFlags
        need(metadataSet(m,item,flagged).1 == nil,"set flags before omitted request")
        let omitted = FSItem.SetAttributesRequest(); omitted.mode = 0o700
        need(metadataSet(m,item,omitted).1 == nil && omitted.consumedAttributes == [.mode] && metadataValue(m,item).flags == supportedBSDFlags,"omitted flags preserve current value")
        let after = metadataValue(m,item); m.close(); metadataReopened(m,item.inode,after)
    }
    // These bits were persisted before adapter admission, as with imported metadata.
    for flags in values.dropFirst() {
        let f = try Fixture(parent,"flags-imported-\(flags)",sourceFlags:flags), m = try Mounted(f)
        let a = FSItem.SetAttributesRequest(); a.flags = 0
        need(namespaceMetadata(m,m.file).flags == flags && m.file === m.alias,"persisted flags on shared hardlink identity")
        let result = m.set(a,item:m.alias)
        need(result.0?.isValid(.flags) == true && result.0?.flags == 0 && result.1 == nil && a.consumedAttributes == [.flags] && namespaceMetadata(m,m.file).flags == 0,"owner clears persisted flags through alias")
        m.close(); need(reopenedXattrMetadata(f,inode:f.id).flags == 0 && f.contents() == Data("original".utf8),"cleared imported flags and original bytes persist after reopen")
    }
    for kind in 0..<3 { for flags in values {
        let m = try CreationMount(parent,"flags-create-\(kind)-\(flags)",rootFlags:supportedBSDFlags), v = m.volume
        let a = timedCreationAttributes(kind == 0 ? 0o600 : 0o700); a.flags = flags
        var snapshots: [FSItem.Attributes] = [], committing = false
        m.serial {
            v.preparedAttributesForTesting = { name,value in if name == (kind == 2 ? "FSCreateSymlinkResult" : "FSCreateItemResult") {
                need(!committing && a.consumedAttributes.isEmpty && value.isValid(.flags),"create returns valid flags in both roles before commit"); snapshots.append(value)
            } }
            v.diagnosticBeforeCommit = { need(a.consumedAttributes.isEmpty,"create flags consumed after commit"); committing = true }
        }
        let result = createTimedKind(m,kind:kind,request:a)
        need(result.0 && result.1 == nil && result.2 != nil && snapshots.count == 2 && committing && a.consumedAttributes == [.mode,.uid,.gid,.flags,.accessTime,.modifyTime,.birthTime],"flagged create succeeds with exact consumption")
        let item = result.2!, after = metadataValue(m,item)
        need(after.flags == flags && snapshots[0].flags == flags && snapshots[1].flags == supportedBSDFlags,"created and parent flags reported independently")
        m.serial { v.preparedAttributesForTesting = nil; v.diagnosticBeforeCommit = nil }
        m.close(); metadataReopened(m,item.inode,after)
    } }
    for flags in [UInt32(UF_IMMUTABLE), UInt32(UF_APPEND), UInt32(UF_COMPRESSED), UInt32(SF_IMMUTABLE), UInt32.max, supportedBSDFlags | UInt32(UF_IMMUTABLE)] {
        let m = try CreationMount(parent,"flags-mixed-invalid-\(flags)"), v = m.volume, item = m.create("item").2!
        m.serial { try! v.diagnosticMutationForTesting { h,r in need(sfs_image_write(h,item.inode,0,"original",8,&r) == SFS_OK,"flags refusal baseline bytes") } }
        let before = metadataValue(m,item), anchor = v.anchor, a = metadataRequest(); a.flags = flags; a.size = 13
        need(code(metadataSet(m,item,a).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty && anchorMatches(anchor,v.anchor),"unsupported mixed flags refuse entire update")
        let create = timedCreationAttributes(); create.flags = flags
        need(code(m.create(request:create).1) == Int(ENOTSUP) && create.consumedAttributes.isEmpty && anchorMatches(anchor,v.anchor),"invalid create flags publish no child")
        m.absent(); m.close(); metadataReopened(m,item.inode,before); m.reopened("item",inode:item.inode,bytes:Data("original".utf8))
    }
    for sameValue in [false,true] { for policy in 0..<6 {
        let m = try CreationMount(parent,"flags-authority-\(sameValue)-\(policy)",writable:policy != 4), v = m.volume
        let item = policy == 4 ? m.root as! StallionItem : m.create().2!
        if [1,2,3].contains(policy) { m.serial { try! v.diagnosticMutationForTesting { h,r in
            if policy == 2 { need(sfs_image_set_xattr(h,item.inode,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"flags original ACL") }
            else {
                var update = sfs_metadata_update(); update.fields = UInt32(policy == 1 ? SFS_META_UID.rawValue : SFS_META_MODE.rawValue)
                update.uid = geteuid()+1; update.mode = UInt32(S_IFREG)|0o4600
                need(sfs_image_set_metadata(h,item.inode,&update,&r) == SFS_OK,"flags original owner/special mode")
            }
        } } }
        let anchor = v.anchor, original = m.metadata(item), a = FSItem.SetAttributesRequest(); a.flags = sameValue ? 0 : supportedBSDFlags
        if policy == 5 { m.resource.revoke() }
        let result = metadataSet(m,item,a,caller:policy == 0 ? CallerIdentity(uid:caller.uid+1,gid:caller.gid) : caller)
        let expected = policy == 2 ? ENOTSUP : policy == 4 ? EROFS : EACCES
        need(result.0 == nil && code(result.1) == Int(expected) && a.consumedAttributes.isEmpty && anchorMatches(anchor,v.anchor),"changed and same-value flags require original owner/ACL/mode/resource authority")
        m.close(); metadataReopened(m,item.inode,original)
    } }

}
func metadataAccessChecks(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    let m = try CreationMount(parent,"metadata-access-mode-zero"), item = m.create().2!, v = m.volume
    m.serial { try! v.diagnosticMutationForTesting { h,r in var a = sfs_metadata_update(); a.fields = UInt32(SFS_META_MODE.rawValue); a.mode = UInt32(S_IFREG); need(sfs_image_set_metadata(h,item.inode,&a,&r) == SFS_OK,"original owner mode0000") } }
    func access(_ rights: FSVolume.AccessMask, _ identity: CallerIdentity? = nil) -> (FSCheckAccessResult?,Error?) {
        wait { done in v.accessForTesting(item,access:rights,caller:identity ?? caller) { done(($0,$1)) } }
    }
    for rights: FSVolume.AccessMask in [[.writeAttributes],[.writeSecurity],[.writeAttributes,.writeSecurity,.readAttributes]] {
        let result = access(rights); need(result.0 != nil && result.1 == nil,"real access result allows owner metadata/security without data permission")
    }
    for rights: FSVolume.AccessMask in [[.writeAttributes,.writeData],[.writeSecurity,.readData],[.writeAttributes,.writeSecurity,.writeXattr],[.writeAttributes,.writeSecurity,.takeOwnership],FSVolume.AccessMask(rawValue:1<<30)] {
        need(code(access(rights).1) == Int(EACCES),"combined rights checked against original state; no ownership/unknown grant")
    }
    need(code(access(.writeSecurity,CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid()))).1) == Int(EACCES),"owner-scoped security access")
    let flagOnly = FSItem.SetAttributesRequest(); flagOnly.flags = supportedBSDFlags
    need(metadataSet(m,item,flagOnly).1 == nil && flagOnly.consumedAttributes == [.flags],"owner flags use security authority even at mode0000")
    let chmod = FSItem.SetAttributesRequest(); chmod.mode = 0o600
    need(metadataSet(m,item,chmod).1 == nil && chmod.consumedAttributes == [.mode],"owner restores mode0000 through actual setter")
    need(!v.supportedVolumeCapabilities.doesNotSupportSettingFilePermissions,"writable profile advertises implemented owner permission setting")
    m.close()
    for policy in 0..<3 {
        let m = try CreationMount(parent,"metadata-access-policy-\(policy)"), item = m.create().2!, v = m.volume
        m.serial { try! v.diagnosticMutationForTesting { h,r in
            if policy == 0 { need(sfs_image_set_xattr(h,item.inode,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"metadata access ACL fixture") }
            else { var a = sfs_metadata_update(); a.fields = UInt32(policy == 1 ? SFS_META_FLAGS.rawValue : SFS_META_MODE.rawValue); a.flags = 1; a.mode = UInt32(S_IFREG)|0o4600; need(sfs_image_set_metadata(h,item.inode,&a,&r) == SFS_OK,"metadata access flags/special-mode fixture") }
        } }
        if policy == 1 {
            for rights: FSVolume.AccessMask in [[.writeAttributes],[.writeSecurity],[.writeAttributes,.writeSecurity]] {
                let result: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(item,access:rights,caller:caller) { done(($0,$1)) } }
                need(result.0 != nil && result.1 == nil,"supported existing flags allow metadata/security rights")
            }
            let clear = FSItem.SetAttributesRequest(); clear.flags = 0
            need(metadataSet(m,item,clear).1 == nil && clear.consumedAttributes == [.flags] && metadataValue(m,item).flags == 0,"owner clears supported existing flag")
            m.close(); continue
        }
        for rights: FSVolume.AccessMask in [[.writeAttributes],[.writeSecurity],[.writeAttributes,.writeSecurity]] {
            let result: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(item,access:rights,caller:caller) { done(($0,$1)) } }
            need(result.0 == nil && code(result.1) == Int(policy == 2 ? EACCES : ENOTSUP),"actual metadata access retains ACL/flags/special-mode policy")
        }
        let before = v.anchor, request = metadataRequest()
        need(code(metadataSet(m,item,request).1) == Int(policy == 2 ? EACCES : ENOTSUP) && request.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"setter independently enforces original policy")
        m.close()
    }
    for writable in [false,true] {
        let m = try CreationMount(parent,"metadata-access-disabled-\(writable)",writable:writable,enable:false), v = m.volume
        let before = v.anchor
        need(!v.supportedVolumeCapabilities.doesNotSupportSettingFilePermissions,
             "contextual build implements permission setting independently of mount mode")
        need(v.requestedMountOptions.contains(.readOnly),"disabled metadata fixture requests read-only mounting")
        let result: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(m.root,access:[.writeAttributes,.writeSecurity],caller:caller) { done(($0,$1)) } }
        need(result.0 == nil && code(result.1) == Int(EACCES),"read-only or disabled factory keeps metadata access refusal")
        let a = metadataRequest(), changed = metadataSet(m,m.root,a)
        need(changed.0 == nil && code(changed.1) == Int(EROFS) && a.consumedAttributes.isEmpty &&
             anchorMatches(before,v.anchor) && v.diagnosticSnapshot().0.commits == 0,"disabled setter refuses before mutation")
        m.close()
    }
    let revoked = try CreationMount(parent,"metadata-access-revoked"), rv = revoked.volume, revokedItem = revoked.create().2!; revoked.resource.revoke()
    for rights: FSVolume.AccessMask in [[.writeSecurity],[.writeXattr,.writeAttributes,.writeSecurity]] {
        let denied: (FSCheckAccessResult?,Error?) = wait { done in rv.accessForTesting(revokedItem,access:rights,caller:caller) { done(($0,$1)) } }
        need(denied.0 == nil && code(denied.1) == Int(EACCES),"revoked metadata and combined xattr access")
    }
    revoked.close()
    // Access authorization is not an unsupported security mutation implementation.
    for name in ["com.apple.system.Security","com.apple.acl.text","com.apple.macl"] {
        let f = try Fixture(parent,"metadata-security-xattr-\(name)"), m = try Mounted(f), v = m.volume
        let allowed: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(m.file,access:[.writeXattr,.writeAttributes,.writeSecurity],caller:caller) { done(($0,$1)) } }
        need(allowed.0 != nil && allowed.1 == nil,"combined owner xattr and metadata/security rights before denied security mutation")
        let before = v.anchor, result = setXattr(m,name:FSFileName(string:name),value:Data([1]),policy:.alwaysSet)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && anchorMatches(before,v.anchor),"security access cannot enable unsupported ACL xattr mutation"); m.close()
    }
}
func metadataRefusals(_ parent: URL) throws {
    for scenario in 0..<8 {
        let m = try CreationMount(parent,"metadata-refusal-\(scenario)"), item = m.create().2!, v = m.volume
        if scenario == 0 { m.serial { try! v.diagnosticMutationForTesting { h,r in var a = sfs_metadata_update(); a.fields = UInt32(SFS_META_MODE.rawValue); a.mode = UInt32(S_IFREG)|0o400; need(sfs_image_set_metadata(h,item.inode,&a,&r) == SFS_OK,"original denied data-write bit") } } }
        let before = v.anchor, original = metadataValue(m,item), a = metadataRequest()
        if scenario == 0 { a.mode = 0o600; a.size = 9 }
        if scenario == 1 { a.mode = UInt32(S_IFDIR)|0o700 }
        if scenario == 2 { a.mode = 0o4700 }
        if scenario == 3 { a.accessTime = timespec(tv_sec:0,tv_nsec:-1) }
        if scenario == 4 { a.modifyTime = timespec(tv_sec:0,tv_nsec:1_000_000_000) }
        if scenario == 5 { a.uid = geteuid() }
        if scenario == 6 { a.gid = getegid() }
        if scenario == 7 { a.flags = supportedBSDFlags | UInt32(UF_IMMUTABLE); a.size = 9 }
        let result = metadataSet(m,item,a), expected = scenario == 0 ? EACCES : [1,3,4].contains(scenario) ? EINVAL : ENOTSUP
        need(result.0 == nil && code(result.1) == Int(expected) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"metadata original permission/type/mode/time/ownership/flags refusal")
        m.close(); metadataReopened(m,item.inode,original)
    }
    for seconds in [Int.min,0,Int.max] { for nanoseconds in [0,999_999_999] {
        let value = try metadataTime(timespec(tv_sec:seconds,tv_nsec:nanoseconds))
        need(value.seconds == Int64(seconds) && value.nanoseconds == UInt32(nanoseconds),"exact host/core time conversion without floating point")
    } }
    for foreign in [false,true] {
        let m = try CreationMount(parent,"metadata-identity-\(foreign)"), item = m.create().2!, before = m.volume.anchor, a = metadataRequest()
        if !foreign { need(m.reclaim(item) == nil,"metadata reclaimed item fixture") }
        let result = metadataSet(m,foreign ? StallionItem(item.inode) : item,a)
        need(result.0 == nil && code(result.1) == Int(EINVAL) && a.consumedAttributes.isEmpty && anchorMatches(before,m.volume.anchor),"foreign/reclaimed setter object refusal"); m.close()
    }
    for (index,caller) in [CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid())),CallerIdentity(uid:Int(geteuid()),gid:-1)].enumerated() {
        let m = try CreationMount(parent,"metadata-caller-\(index)"), item = m.create().2!, before = m.volume.anchor, a = metadataRequest()
        let result = metadataSet(m,item,a,caller:caller)
        need(result.0 == nil && code(result.1) == Int(EACCES) && a.consumedAttributes.isEmpty && anchorMatches(before,m.volume.anchor),"actual setter rejects foreign or invalid caller identity"); m.close()
    }
}
func metadataDetached(_ parent: URL, required: FSItem.Attribute) throws {
    let supported: FSItem.Attribute = [.mode,.flags,.accessTime,.modifyTime,.birthTime]
    for kind in 0..<3 {
        let m = try CreationMount(parent,"metadata-detached-\(kind)",limit:4), v = m.volume
        let item = kind == 2 ? createSymlink(m,FSFileName(string:"target"),name:"item").2! : m.create("item",request:creationAttributes(kind == 1 ? 0o700 : 0o600),type:kind == 1 ? .directory : .file).2!
        if kind == 0 { m.serial { item.retainedModes = [.read,.write]; try! v.diagnosticMutationForTesting { h,r in need(sfs_image_write(h,item.inode,0,"original",8,&r) == SFS_OK,"detached metadata original bytes") } } }
        let removed: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(item,name:FSFileName(string:"item"),directory:m.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(removed.0 != nil && removed.1 == nil && item.lastKnownParent != nil,"real final unlink before held metadata setter")
        let token = item.pin!, witness = item.lastKnownParent!, a = metadataRequest(); a.size = kind == 0 ? 13 : UInt64.max
        let result = metadataSet(m,item,a), actual = metadataValue(m,item)
        need(result.0 != nil && result.1 == nil && actual.link_count == 0 && actual.entry.parent == 0 && actual.entry.name_length == 0 && sameBytes(token,item.pin!),"actual held metadata setter preserves detached token and namespace state")
        need(actual.flags == supportedBSDFlags && actual.mode & 0o777 == 0o700 && actual.access.seconds == -3 && actual.access.nanoseconds == 999_999_999 && actual.modification.seconds == 1 && actual.modification.nanoseconds == 1 && actual.birth.seconds == -10 && actual.birth.nanoseconds == 123_456_789 && a.consumedAttributes == supported.union(kind == 0 ? [.size] : []),"held update stores and acknowledges actual requested fields")
        need(item.lastKnownParent?.item == witness.item && item.lastKnownParent?.parent == witness.parent && sameBytes(item.lastKnownParent!.pin,witness.pin),"metadata change cannot replace or transfer historical relationship")
        checkPreparedAttributes(result.0!,actual,required:required,retainedParent:1)
        if kind == 0 { m.serial { need(try! v.diagnosticReadForTesting(item,length:20) == Data("original".utf8)+Data(repeating:0,count:5),"held metadata/resize keeps original bytes"); _ = try! v.readResultConstructorForTesting(item) } }
        if kind == 2 { symlinkReadback(m,item,Data("target".utf8),heldPin:token) }
        if kind == 1 { need(code(m.create("forbidden",parent:item).1) == Int(ENOENT),"metadata result does not grant detached-parent authority") }
        need(wait { v.reclaimForTesting(item,eligible:false,replyHandler:$0) } == nil && item.lastKnownParent != nil,"false reclaim retains metadata witness")
        need(m.reclaim(item) == nil,"metadata true reclaim")
        m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(item.lastKnownParent == nil && item.pin == nil && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"metadata reclaim retires token and witness") }
        m.close(); m.reopened("item",inode:nil)
    }
}
func metadataFailures(_ parent: URL, required: FSItem.Attribute) throws {
    need(!required.isEmpty,"actual SDK metadata result requirements")
    for directory in [false,true] { for scenario in 0..<8 {
        let m = try CreationMount(parent,"metadata-failure-\(directory)-\(scenario)",limit:4), v = m.volume
        let item = m.create("item",request:creationAttributes(directory ? 0o700 : 0o600),type:directory ? .directory : .file).2!
        if !directory { m.serial { try! v.diagnosticMutationForTesting { h,r in need(sfs_image_write(h,item.inode,0,"original",8,&r) == SFS_OK,"metadata failure baseline bytes") } } }
        let before = v.anchor, original = metadataValue(m,item), token = item.pin!, a = metadataRequest(), commits = v.diagnosticSnapshot().0.commitSuccess
        if !directory { a.size = 13 }
        var reached = false, originalCommit = sfs_result(), committedMetadata = original
        m.serial {
            v.preparedAttributesForTesting = { name,value in if name == "FSSetAttributesResult" { reached = true; need(a.consumedAttributes.isEmpty,"no metadata consumption while preparing"); if scenario == 0 { value.invalidateAllProperties() } } }
            if scenario == 1 { v.rejectResultForTesting = { name in name == "FSSetAttributesResult" } }
            if scenario == 2 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 3 { v.diagnosticBeforeCommit = { sfs_image_clear_read_cache(m.coreHandle); fault(7,1) } }
            if scenario == 7 {
                v.diagnosticBeforeCommit = { var value = sfs_pin_stat(), r = sfs_result(); need(sfs_image_pin_stat_transaction(m.coreHandle,token,&value,&r) == SFS_OK && r.transaction_active != 0,"capture actual pending metadata for durable malformed-receipt outcome"); committedMetadata = value.metadata }
                v.attributesCommitReceiptForTesting = { original,receipt in originalCommit = original; receipt.fence_succeeded = 0 }
            }
        }
        if scenario == 4 { fault(1,1) }; if scenario == 5 || scenario == 6 { fault(4,Int32(scenario-4)) }
        let result = metadataSet(m,item,a), expected = scenario == 0 ? ENOTSUP : scenario == 2 ? EACCES : scenario == 3 ? ENOMEM : [4,5,6].contains(scenario) ? ENOSPC : EIO
        need(result.0 == nil && code(result.1) == Int(expected) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"metadata failure keeps original error/no consumption/no acknowledged anchor")
        if scenario < 4 || scenario == 7 { need(reached,"metadata snapshot preparation reached before injected refusal") }
        if (3...6).contains(scenario) { need(hits() > 0,"actual metadata core fault hit") }
        if scenario == 4 || scenario == 5 || scenario == 6 { let failure = v.diagnosticSnapshot().2!
            need(failure.result.status == (scenario == 6 ? SFS_OUTCOME_UNKNOWN : SFS_IO) && failure.result.poisoned != 0,"metadata poison and unknown outcome retain original core disposition")
        }
        if scenario == 7 { need(originalCommit.status == SFS_OK && originalCommit.fence_succeeded == 3 && originalCommit.transaction_active == 0 && v.diagnosticSnapshot().0.commitSuccess == commits+1,"actual successful C commit retained despite malformed receipt rejection") }
        fault(0,0)
        m.serial { need(v.ownsForTesting(item) && sameBytes(item.pin!,token) && item.lastKnownParent == nil,"metadata failure never transfers or retires external pin") }
        let later = metadataRequest(); later.mode = original.mode
        need(code(metadataSet(m,item,later).1) == Int(expected) && later.consumedAttributes.isEmpty,"metadata failure latch also blocks later metadata-only requests")
        m.close()
        if scenario != 6 {
            metadataReopened(m,item.inode,scenario == 7 ? committedMetadata : original)
            if !directory { m.reopened("item",inode:item.inode,bytes:scenario == 7 ? Data("original".utf8)+Data(repeating:0,count:5) : Data("original".utf8)) }
        }
        // Unknown outcome retains its original error and asserts neither durable metadata state.
    } }
    let m = try CreationMount(parent,"metadata-append-capacity",capacity:32768,limit:2), item = m.create("item").2!, v = m.volume
    let before = v.anchor, original = metadataValue(m,item), a = metadataRequest(), result = metadataSet(m,item,a), receipt = v.diagnosticSnapshot().2!.result
    need(result.0 == nil && code(result.1) == Int(ENOSPC) && receipt.status == SFS_LIMIT && receipt.limit_reason == SFS_LIMIT_APPEND_CAPACITY && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"real fixed-image metadata capacity refusal")
    m.close(); metadataReopened(m,item.inode,original)
}
func metadataQueued(_ parent: URL) throws {
    for sameValue in [false,true] {
        let m = try CreationMount(parent,"metadata-queued-\(sameValue)"), v = m.volume, item = m.create().2!, before = v.anchor, original = metadataValue(m,item)
        let first = metadataRequest(), later = FSItem.SetAttributesRequest(); later.mode = sameValue ? original.mode : 0o700
        let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
        var prepared = 0, cleared = false
        v.enqueue {
            v.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) }
            v.preparedAttributesForTesting = { name,_ in if name == "FSSetAttributesResult" { prepared += 1 } }
            held.signal(); need(resume.wait(timeout:.now()+20) == .success,"release metadata queue")
        }
        need(held.wait(timeout:.now()+20) == .success,"hold metadata queue")
        replies.enter(); v.setAttributesValueForTesting(first,on:item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { value,error in
            need(value == nil && code(error) == Int(ENOMEM) && first.consumedAttributes.isEmpty,"first queued metadata preparation failure")
            v.diagnosticBeforePrepare = nil; cleared = true; replies.leave()
        }
        replies.enter(); v.setAttributesValueForTesting(later,on:item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { value,error in
            need(cleared && value == nil && code(error) == Int(ENOMEM) && later.consumedAttributes.isEmpty,"queued changed/same-value metadata preserves original failure"); replies.leave()
        }
        resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"metadata queued replies")
        need(prepared == 0 && anchorMatches(before,v.anchor),"no later result preparation or acknowledged mutation after cleared failure")
        m.close(); metadataReopened(m,item.inode,original)
    }
}
// These values exercise policy only; FSContext.init is unavailable.
func contextualPolicyValues() throws {
    let owner = geteuid(), caller = CallerIdentity(uid: Int(owner), gid: Int(getegid()))
    var m = sfs_metadata_entry(); m.uid = owner; m.gid = getegid(); m.mode = 0o600; m.entry.kind = SFS_FILE
    try checkOwnerPolicy(m, owner: owner, caller: caller, access: [.readData, .writeData], writable: true, hasACL: false)
    try checkOwnerPolicy(m, owner: owner, caller: CallerIdentity(uid: Int(owner), gid: Int(getegid()) + 1), access: .readData, writable: false, hasACL: false)
    func denied(_ expected: Int32, _ body: () throws -> Void) {
        do { try body(); need(false, "policy unexpectedly granted access") }
        catch { need(code(error) == Int(expected), "policy denial code") }
    }
    for foreign in [CallerIdentity(uid: Int(owner) + 1, gid: caller.gid), CallerIdentity(uid: -1, gid: caller.gid), CallerIdentity(uid: caller.uid, gid: -1)] {
        denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: foreign, access: .readAttributes, writable: true, hasACL: false) }
    }
    if owner != 0 { denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: CallerIdentity(uid: 0, gid: 0), access: .readData, writable: true, hasACL: false) } }
    denied(ENOTSUP) { try checkOwnerPolicy(m, owner: owner, caller: caller, access: .readData, writable: false, hasACL: true) }
    denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: caller, access: .writeData, writable: false, hasACL: false) }
    m.mode = 0o6600
    denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: caller, access: .writeData, writable: true, hasACL: false) }
    m.entry.kind = SFS_DIRECTORY; m.mode = 0o400
    denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: caller, access: .search, writable: false, hasACL: false) }
    m.mode = 0o100
    try checkOwnerPolicy(m, owner: owner, caller: caller, access: .search, writable: false, hasACL: false)
    denied(EACCES) { try checkOwnerPolicy(m, owner: owner, caller: caller, access: [.readData, .search], writable: false, hasACL: false) }
    m.mode = 0o500
    try checkOwnerPolicy(m, owner: owner, caller: caller, access: [.readData, .search], writable: false, hasACL: false)
    need(FSVolume.AccessMask.execute == .search,"file execute and directory search are the same SDK bit")
    m.entry.kind = SFS_FILE
    for mode: UInt32 in [0,0o100,0o400,0o500,0o600,0o700,0o755,0o1500,0o2500,0o4500] {
        m.mode = mode
        denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:false) }
        for enabled in [false,true] {
            let expected = enabled && mode & 0o500 == 0o500 && mode & 0o7000 == 0
            if expected { try checkOwnerPolicy(m,owner:owner,caller:caller,access:[.readData,.execute],writable:true,hasACL:false,allowFileExecution:enabled) }
            else { denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:false,allowFileExecution:enabled) } }
        }
    }
    m.mode = 0o700
    for foreign in [CallerIdentity(uid:Int(owner)+1,gid:caller.gid),CallerIdentity(uid:-1,gid:caller.gid),CallerIdentity(uid:caller.uid,gid:-1)] {
        denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:foreign,access:.execute,writable:true,hasACL:false,allowFileExecution:true) }
    }
    if owner != 0 { denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:CallerIdentity(uid:0,gid:0),access:.execute,writable:true,hasACL:false,allowFileExecution:true) } }
    try checkOwnerPolicy(m,owner:owner,caller:CallerIdentity(uid:caller.uid,gid:caller.gid+1),access:.execute,writable:true,hasACL:false,allowFileExecution:true)
    m.uid = owner+1
    denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:false,allowFileExecution:true) }
    m.uid = owner
    denied(ENOTSUP) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:true,allowFileExecution:true) }
    m.flags = UInt32(UF_IMMUTABLE)
    denied(ENOTSUP) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:false,allowFileExecution:true) }
    try checkOwnerPolicy(m,owner:owner,caller:caller,access:.readData,writable:true,hasACL:false,allowFileExecution:true)
    m.entry.kind = SFS_DIRECTORY
    try checkOwnerPolicy(m,owner:owner,caller:caller,access:.search,writable:true,hasACL:false,allowFileExecution:true)
    m.entry.kind = SFS_SYMLINK; m.flags = 0
    denied(EACCES) { try checkOwnerPolicy(m,owner:owner,caller:caller,access:.execute,writable:true,hasACL:false,allowFileExecution:true) }
}
func unknownCallerAttribute() -> FSItem.Attribute {
    for index in 0..<UInt.bitWidth {
        let bit = UInt(1) << index
        if bit & UInt(0x3ffff) == 0 { return FSItem.Attribute(rawValue: Int(bitPattern: bit)) }
    }
    fatalError("an undeclared caller attribute is required for this case")
}
func incompleteSnapshot(_ original: FSItem.Attributes) -> FSItem.Attributes {
    let a = FSItem.Attributes(); a.invalidateAllProperties()
    if original.isValid(.type) { a.type = original.type }
    if original.isValid(.mode) { a.mode = original.mode }
    if original.isValid(.linkCount) { a.linkCount = original.linkCount }
    if original.isValid(.uid) { a.uid = original.uid }
    if original.isValid(.gid) { a.gid = original.gid }
    if original.isValid(.flags) { a.flags = original.flags }
    if original.isValid(.allocSize) { a.allocSize = original.allocSize }
    if original.isValid(.fileID) { a.fileID = original.fileID }
    if original.isValid(.parentID) { a.parentID = original.parentID }
    if original.isValid(.accessTime) { a.accessTime = original.accessTime }
    if original.isValid(.modifyTime) { a.modifyTime = original.modifyTime }
    if original.isValid(.changeTime) { a.changeTime = original.changeTime }
    if original.isValid(.birthTime) { a.birthTime = original.birthTime }
    // Preserve the result policy while deliberately omitting size.
    a.supportsLimitedXAttrs = false
    a.inhibitKernelOffloadedIO = true
    return a
}
func completenessRefused(_ attributes: FSItem.Attributes, required: FSItem.Attribute) {
    do { try StallionVolume.requireValidForTesting(attributes, required: required); need(false, "incomplete snapshot accepted") }
    catch { need(code(error) == Int(ENOTSUP), "incomplete snapshot refusal") }
}
func checkPreparedAttributes(_ a: FSItem.Attributes, _ m: sfs_metadata_entry, required: FSItem.Attribute, exact: Bool = false, retainedParent: UInt64? = nil) {
    let fields: [FSItem.Attribute] = [.type, .mode, .linkCount, .uid, .gid, .flags, .size, .allocSize, .fileID, .parentID,
        .accessTime, .modifyTime, .changeTime, .birthTime, .supportsLimitedXAttrs, .inhibitKernelOffloadedIO]
    try! StallionVolume.requireValidForTesting(a, required: required)
    for field in fields {
        if required.contains(field) { need(a.isValid(field), "required SDK attribute populated") }
        if exact { need(a.isValid(field) == required.contains(field), "only explicit entry attributes populated") }
    }
    if a.isValid(.type) { need(a.type == (m.entry.kind == SFS_FILE ? .file : m.entry.kind == SFS_DIRECTORY ? .directory : .symlink), "type") }
    if a.isValid(.mode) { need(a.mode == m.mode, "mode") }
    if a.isValid(.linkCount) { need(UInt64(a.linkCount) == m.link_count, "link count") }
    if a.isValid(.uid) { need(a.uid == m.uid, "uid") }
    if a.isValid(.gid) { need(a.gid == m.gid, "gid") }
    if a.isValid(.flags) { need(a.flags == m.flags, "flags") }
    if a.isValid(.size) { need(a.size == m.entry.size, "size") }
    if a.isValid(.allocSize) { need(a.allocSize == m.referenced_data_bytes, "allocation") }
    if a.isValid(.fileID) { need(a.fileID == (try! itemIdentifier(m.entry.inode)), "file identifier") }
    if a.isValid(.parentID) {
        if m.link_count > 0 { need(a.parentID == (m.entry.inode == 1 ? .parentOfRoot : try! itemIdentifier(m.entry.parent)), "current namespace parent identifier") }
        else { need(retainedParent != nil && a.parentID == (try! itemIdentifier(retainedParent!)), "verified retained parent identifier distinct from detached core metadata") }
    }
    func time(_ actual: timespec, _ expected: sfs_timestamp) {
        need(actual.tv_sec == expected.seconds && actual.tv_nsec == expected.nanoseconds, "timestamp")
    }
    if a.isValid(.accessTime) { time(a.accessTime, m.access) }
    if a.isValid(.modifyTime) { time(a.modifyTime, m.modification) }
    if a.isValid(.changeTime) { time(a.changeTime, m.change) }
    if a.isValid(.birthTime) { time(a.birthTime, m.birth) }
    if a.isValid(.supportsLimitedXAttrs) { need(!a.supportsLimitedXAttrs, "xattr capability") }
    if a.isValid(.inhibitKernelOffloadedIO) { need(a.inhibitKernelOffloadedIO, "I/O routing attribute") }
}
// Fixed identities keep the policy matrix independent of the test process UID.
func privilegedMetadataPolicyValues() throws {
    var m = sfs_metadata_entry(); m.uid = 501; m.gid = 20
    func policy(_ uid: Int, _ gid: Int, _ rights: FSVolume.AccessMask = .readAttributes,
                writable: Bool = false, owner: uid_t = 501, expected: Int32 = 0) {
        do {
            try checkOwnerPolicy(m, owner: owner, caller: CallerIdentity(uid: uid, gid: gid),
                                 access: rights, writable: writable, hasACL: false, allowFileExecution: true)
            need(expected == 0, "privileged metadata unexpected grant")
        } catch { need(code(error) == Int(expected) && expected != 0, "privileged metadata policy errno") }
    }
    for kind in [SFS_FILE, SFS_DIRECTORY, SFS_SYMLINK] { for mode: UInt32 in [0, 0o777] {
        m.entry.kind = kind; m.mode = mode
        for writable in [false, true] {
            for uid in [0, 501] { for gid in [0, 20, 80, Int(UInt32.max)] { policy(uid, gid, writable: writable) } }
            for uid in [502, Int(UInt32.max), -1, Int.min, Int(UInt32.max) + 1, Int.max] {
                for gid in [0, 20, 80] { policy(uid, gid, writable: writable, expected: EACCES) }
            }
            for gid in [-1, Int.min, Int(UInt32.max) + 1, Int.max] {
                for uid in [0, 501] { policy(uid, gid, writable: writable, expected: EACCES) }
            }
            for bit in [0,1,2,3,4,5,6,8,9,10,11,12,13,31,63] {
                let right = FSVolume.AccessMask(rawValue: UInt(1) << bit)
                for rights in [right, right.union(.readAttributes)] {
                    policy(0, 0, rights, writable: writable, expected: EACCES)
                }
            }
            for rights: FSVolume.AccessMask in [[], [.readAttributes,.readData,.writeData], [.readAttributes,.writeAttributes,.writeXattr,.writeSecurity], .init(rawValue: .max)] {
                policy(0, 0, rights, writable: writable, expected: EACCES)
            }
        }
    } }
    for metadataOwner: UInt32 in [0, 502] {
        m.uid = metadataOwner
        for uid in [0, 501] { policy(uid, 20, expected: EACCES) }
    }
    m.uid = 0; m.entry.kind = SFS_FILE; m.mode = 0o600
    policy(0, 0, [.readData,.writeData], writable: true, owner: 0)
    policy(501, 0, owner: 0, expected: EACCES)
}

func privilegedMetadataHandlers(_ parent: URL) throws {
    // These are injected identities through shared handlers, not real FSContexts.
    need(geteuid() == 501, "handler matrix requires captured owner501; pure policy is host independent")
    let root = CallerIdentity(uid: 0, gid: 0)
    for writable in [false, true] {
        let f = try Fixture(parent, "metadata-principal-\(writable)", directory: true)
        let m = try Mounted(f, writable: writable), v = m.volume, before = m.volume.anchor
        let other = try Mounted(Fixture(parent, "metadata-other-\(writable)"), writable: writable)
        need(v.owner == 501, "actual captured owner retained")
        var constructors = 0
        m.serial { v.rejectResultForTesting = { _ in constructors += 1; return false } }
        func get(_ item: FSItem, expected: Int32 = 0) {
            constructors = 0
            let request = FSItem.GetAttributesRequest(); request.wantedAttributes = .type
            let result: (FSGetAttributesResult?, Error?) = wait { done in
                v.attributesResultForTesting(request, item: item, caller: root) { done(($0,$1)) }
            }
            m.serial {}
            need(code(result.1) == Int(expected) && (result.0 != nil) == (expected == 0), "privileged canonical GET")
            need(constructors == (expected == 0 ? 1 : 0), "canonical refusal before constructor")
        }
        func access(_ item: FSItem, _ rights: FSVolume.AccessMask, expected: Int32) {
            let result: (FSCheckAccessResult?, Error?) = wait { done in
                v.accessForTesting(item, access: rights, caller: root) { done(($0,$1)) }
            }
            need(code(result.1) == Int(expected) && (result.0 != nil) == (expected == 0), "explicit privileged access exact rights")
        }
        for item in [m.file, m.root, m.link] {
            get(item); access(item, .readAttributes, expected: 0)
            for bit in [1,2,3,4,5,6,8,9,10,11,12,13,31,63] {
                let right = FSVolume.AccessMask(rawValue: UInt(1) << bit)
                access(item, right, expected: EACCES)
                access(item, right.union(.readAttributes), expected: EACCES)
            }
            access(item, [], expected: EACCES)
        }
        get(FSItem(), expected: EINVAL)
        get(StallionItem((m.file as! StallionItem).inode), expected: EINVAL)
        need((m.file as! StallionItem).inode == (other.file as! StallionItem).inode, "cross-volume equal inode fixture")
        get(other.file, expected: EINVAL)
        if writable {
            let file = m.file as! StallionItem
            let pin = file.pin
            m.serial { file.pin = nil }; get(file, expected: EINVAL)
            m.serial { file.pin = pin; file.reclaimed = true }; get(file, expected: EINVAL)
            m.serial { file.reclaimed = false }
            // Remove the pin after metadata to exercise the existing access token guard.
            m.serial { v.getAccessBoundaryForTesting = { file.pin = nil; return nil } }
            get(file, expected: EINVAL)
            m.serial { file.pin = pin; v.getAccessBoundaryForTesting = { file.pin = sfs_pin(); return nil } }
            get(file, expected: EINVAL)
            m.serial { file.pin = pin; v.getAccessBoundaryForTesting = nil }
            get(file)
        }
        for modes: FSVolume.OpenModes in [.read, .write, [.read,.write]] {
            let error: Error? = wait { v.openForTesting(m.file, modes: modes, caller: root, reply: $0) }
            need(code(error) == Int(EACCES), "privileged open has no data grant")
        }
        let link: (FSReadSymlinkResult?, Error?) = wait { done in v.readlinkResultForTesting(m.link, caller: root) { done(($0,$1)) } }
        let xattr: (FSGetXattrResult?, Error?) = wait { done in v.xattrResultForTesting(m.file, caller: root) { done(($0,$1)) } }
        let names: (FSListXattrsResult?, Error?) = wait { done in v.xattrsResultForTesting(m.file, caller: root) { done(($0,$1)) } }
        let listing: (FSEnumerateDirectoryResult?, Error?) = wait { done in v.enumerationResultForTesting(m.root, caller: root, pack: { _,_,_,_,_ in need(false,"privileged enumeration packed"); return false }) { done(($0,$1)) } }
        need(link.0 == nil && xattr.0 == nil && names.0 == nil && listing.0 == nil &&
             [link.1,xattr.1,names.1,listing.1].allSatisfy { code($0) == Int(EACCES) }, "metadata does not authorize content or listing")
        if writable {
            need(code(namespaceLink(m, caller: root).1) == Int(EACCES), "privileged namespace remains denied")
            need(code(setXattr(m, value: Data([1]), caller: root).1) == Int(EACCES), "privileged xattr write denied")
            let request = FSItem.SetAttributesRequest(); request.mode = 0o777
            let changed: (FSItem.Attributes?, Error?) = wait { done in v.setAttributesValueForTesting(request, on: m.file, caller: root) { done(($0,$1)) } }
            need(changed.0 == nil && code(changed.1) == Int(EACCES), "privileged metadata write denied")
            m.serial { need((try! v.retainedModesForTesting(m.file)).isEmpty, "no retained data grant") }
        }
        m.serial { need(anchorMatches(v.anchor, before) && v.diagnosticSnapshot().0.commits == 0, "policy checks never mutate anchor") }
        m.serial { v.rejectResultForTesting = nil }
        other.close(); m.close()
        let closed: (FSGetAttributesResult?, Error?) = wait { done in
            let request = FSItem.GetAttributesRequest(); request.wantedAttributes = .type
            v.attributesResultForTesting(request, item: m.file, caller: root) { done(($0,$1)) }
        }
        need(closed.0 == nil && code(closed.1) == Int(ENXIO), "terminal privileged GET denied")
        need(f.contents() == Data("original".utf8), "denied operations preserve data")
    }
}

// Exercise the shared SDK GET handler with literal expectations for SDK 27.
func contextualGetBoundary(_ m: Mounted, principal: CallerIdentity? = nil) {
    let v = m.volume, caller = principal ?? CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    let sdk = FSGetAttributesResult.requestedAttributes.wantedAttributes
    let full = FSItem.Attribute(rawValue: 0x3fff)
    func bit(_ n: Int) -> FSItem.Attribute { FSItem.Attribute(rawValue: Int(bitPattern: UInt(1) << n)) }
    let recorded = full.union(bit(62))
    let fresh = FSItem.Attributes()
    try! StallionVolume.requireValidForTesting(fresh, required: bit(62))
    for n in [18, 61, 63] { completenessRefused(fresh, required: bit(n)) }
    fresh.invalidateAllProperties()
    completenessRefused(fresh, required: bit(62))
    var prepared: FSItem.Attributes?, constructors = 0
    m.serial {
        v.preparedAttributesForTesting = { _, a in prepared = a }
        v.rejectResultForTesting = { _ in constructors += 1; return false }
    }
    func get(_ raw: FSItem.Attribute, expected: Int = 0, stage: Int = 8,
             item: FSItem? = nil, who: CallerIdentity? = nil, mutate: Bool = false) {
#if STALLION_MOUNT_TRACE
        MountTrace.shared.resetForTesting()
#endif
        prepared = nil; constructors = 0
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = raw
        let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        v.enqueue { held.signal(); need(release.wait(timeout: .now()+20) == .success, "boundary release") }
        need(held.wait(timeout: .now()+20) == .success, "boundary hold")
        var replies = 0
        let result: (FSGetAttributesResult?, Error?) = wait { done in
            v.attributesResultForTesting(request, item: item ?? m.file, caller: who ?? caller) {
                replies += 1; done(($0, $1))
            }
            need(replies == 0, "boundary deferred")
            if mutate { request.wantedAttributes = .backupTime }
            release.signal()
        }
        m.serial {
            guard replies != 1 || code(result.1) != expected || (result.0 != nil) != (expected == 0) else { return }
            let validity: String
            if let prepared {
                func missingBits(_ required: FSItem.Attribute) -> [Int] {
                    (0..<UInt.bitWidth).filter { n in
                        required.rawValue & bit(n).rawValue != 0 && !prepared.isValid(bit(n))
                    }
                }
                validity = "missingSDK=\(missingBits(sdk)) missingCaller=\(missingBits(raw))"
            } else {
                validity = "not-prepared"
            }
            let error = result.1 as NSError?
            let line = "boundary result validity: \(validity) constructors=\(constructors) domain=\(error?.domain ?? "none")\n"
            FileHandle.standardError.write(Data(line.utf8))
        }
        var traced = ""
#if STALLION_MOUNT_TRACE
        traced = MountTrace.shared.recordsForTesting().suffix(2).joined(separator: "|")
#endif
        let probe = FSItem.GetAttributesRequest(); probe.wantedAttributes = raw
        let projected = ([.type, .mode, .linkCount, .uid, .gid, .flags, .size, .allocSize, .fileID, .parentID,
                          .accessTime, .modifyTime, .changeTime, .birthTime, .backupTime, .addedTime,
                          .supportsLimitedXAttrs, .inhibitKernelOffloadedIO] as [FSItem.Attribute])
            .filter { probe.isAttributeWanted($0) }.reduce(0) { $0 | $1.rawValue }
        need(replies == 1 && code(result.1) == expected && (result.0 != nil) == (expected == 0),
             "boundary exact atomic outcome: projected=\(projected) sdk=\(sdk.rawValue) trace=\(traced) wanted=\(raw.rawValue) stage=\(stage) mutate=\(mutate) foreignItem=\(item != nil) foreignCaller=\(who != nil) replies=\(replies) code=\(code(result.1)) expected=\(expected) result=\(result.0 != nil)")
        need(constructors == (stage == 7 || expected == 0 ? 1 : 0), "boundary constructor count")
        need(request.wantedAttributes == (mutate ? .backupTime : raw) && FSGetAttributesResult.requestedAttributes.wantedAttributes == sdk, "boundary request ownership")
        if expected == 0 {
            let a = prepared!
            // Independent per-bit assertions over both original obligations.
            for required in [raw, sdk] {
                for n in 0..<64 where UInt(bitPattern: required.rawValue) & (UInt(1) << n) != 0 {
                    need(a.isValid(bit(n)), "boundary raw completeness")
                }
            }
            m.serial {
                var metadata = sfs_metadata_entry(), status = sfs_result()
                need(sfs_image_stat_metadata(m.coreHandle, 0, (m.file as! StallionItem).inode, &metadata, &status) == SFS_OK, "boundary metadata")
                checkPreparedAttributes(a, metadata, required: full)
            }
            need(!a.supportsLimitedXAttrs && a.inhibitKernelOffloadedIO, "boundary truthful policies")
            m.serial {
                need(v.capturedRecords().last!.mask == UInt64(bitPattern: Int64(sdk.union(raw.intersection(full)).rawValue)), "effective operation mask")
            }
        }
#if STALLION_MOUNT_TRACE
        let rows = MountTrace.shared.recordsForTesting().filter { $0.contains(" o=4 ") }
        need(rows.count == 3, "boundary entry body reply")
        for row in rows {
            need(row.contains(" m=\(String(UInt(bitPattern: raw.rawValue), radix: 16)) ") &&
                 row.contains(" k=\(String(UInt(bitPattern: sdk.rawValue), radix: 16)) "), "boundary raw trace masks")
            need(row.split(separator: " ")[7] == rows[0].split(separator: " ")[7], "boundary callback identity")
        }
        need(rows.last!.contains(" s=\(stage) ") && rows.last!.contains(" n=\(expected)"), "boundary exact trace stage")
        let access = MountTrace.shared.accessRecordsForTesting()
        need(access.count == (stage >= 5 ? 1 : 0), "one access observation only after access reached")
        if let a = access.first {
            let effective = who ?? caller
            need(a.contains(" u=\(effective.uid) g=\(effective.gid) w=\(v.owner) m=\(v.owner) "), "trace preserves actual principal and owners")
            need(a.hasPrefix("SMA1 ") && a.utf8.count <= 256, "separate bounded access schema")
            need(a.contains(" l=\(rows[0].split(separator: " ")[6].dropFirst(2)) ") &&
                 a.contains(" c=\(rows[0].split(separator: " ")[7].dropFirst(2)) "), "access association")
            need(a.contains(stage == 5 ? " s=1 r=0 p=0 " : " s=4 r=0 p=1 "), "policy versus actual core success")
        }

#endif
    }
    for raw in [FSItem.Attribute(), .type, full, recorded, bit(62), bit(62).union(.type)] + (0..<14).map(bit) { get(raw) }
    for n in 14...17 {
        for raw in [bit(n), bit(n).union(full), bit(n).union(bit(18)), bit(n).union(bit(62))] { get(raw, expected: Int(ENOTSUP), stage: 2) }
    }
    get(FSItem.Attribute(rawValue: 0x3ffff), expected: Int(ENOTSUP), stage: 2)
    for n in [18, 61, 63] {
        for raw in [bit(n), bit(n).union(.type), bit(n).union(full), bit(n).union(bit(62))] { get(raw, expected: Int(ENOTSUP), stage: 6) }
    }
    let foreign = CallerIdentity(uid: Int(geteuid())+1, gid: Int(getegid()))
    for raw in [full, recorded, bit(18)] {
        get(raw, expected: Int(EINVAL), stage: 3, item: FSItem())
        get(raw, expected: Int(EACCES), stage: 5, who: foreign)
    }
    for who in [CallerIdentity(uid: -1, gid: caller.gid),
                CallerIdentity(uid: Int(UInt32.max) + 1, gid: caller.gid),
                CallerIdentity(uid: caller.uid, gid: -1),
                CallerIdentity(uid: caller.uid, gid: Int(UInt32.max) + 1)] {
        get(full, expected: Int(EACCES), stage: 5, who: who)
    }
    get(full, who: CallerIdentity(uid: 0, gid: caller.gid))
    get(bit(18).union(.backupTime), expected: Int(ENOTSUP), stage: 2, item: FSItem())
    get(bit(18).union(.backupTime), expected: Int(ENOTSUP), stage: 2, who: foreign)
    get(recorded, mutate: true)
    get(bit(18), expected: Int(ENOTSUP), stage: 6, mutate: true)
    m.serial {
        v.preparedAttributesForTesting = { _, a in
            let copy = incompleteSnapshot(a); copy.size = a.size
            a.invalidateAllProperties()
            a.type = copy.type; a.mode = copy.mode; a.linkCount = copy.linkCount
            a.uid = copy.uid; a.gid = copy.gid; a.flags = copy.flags
            a.size = copy.size; a.allocSize = copy.allocSize; a.fileID = copy.fileID; a.parentID = copy.parentID
            a.accessTime = copy.accessTime; a.modifyTime = copy.modifyTime
            a.changeTime = copy.changeTime; a.birthTime = copy.birthTime
            for n in 0..<14 { need(a.isValid(bit(n)), "known fields survive invalidation") }
            need(!a.isValid(bit(62)), "policy validity cleared")
        }
    }
    get(recorded, expected: Int(ENOTSUP), stage: 6)
    get([], expected: Int(ENOTSUP), stage: 6)
    m.serial {
        v.preparedAttributesForTesting = { _, a in prepared = a }
        v.rejectResultForTesting = { _ in constructors += 1; return true }
    }
    get(recorded, expected: Int(EIO), stage: 7)
    m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil }
#if STALLION_MOUNT_TRACE
    MountTrace.shared.resetForTesting()
#endif
}
func activationHandlerResult(_ parent: URL, reject: Bool) throws {
    let f = try Fixture(parent, reject ? "reject-activation" : "handler-activation")
    var handle: OpaquePointer?, receipt = sfs_result()
    need(sfs_image_open(f.url.path, "image.sfs", &handle, &receipt) == SFS_OK, "open activation result fixture")
    let resource = FSPathURLResource(url: f.url, writable: true)
    let v = StallionVolume(identity: fixtureFileSystemIdentity,
        admission: .forTesting(handle: handle!, anchor: receipt, writable: true),
        resource: resource, scope: false, queue: DispatchQueue(label: "sfs.activation.result.test"))
    try v.enableWriteDiagnostic(expectedUUID: f.identity)
    let before = v.anchor
    var constructors = 0, commitStarted = false, replies = 0
    let _: Bool = wait { done in v.enqueue {
        need(v.activeItemCount() == 0, "activation result fixture starts without retained items")
        v.diagnosticBeforeCommit = { commitStarted = true }
        v.rejectResultForTesting = { name in
            need(name == "FSActivateResult" && !commitStarted, "activation SDK result precedes any commit")
            constructors += 1; return reject
        }
        done(true)
    } }
    let activated: (FSActivateResult?, Error?) = wait { done in v.activateResultForTesting {
        replies += 1; done(($0,$1))
    } }
    need(replies == 1 && constructors == 1, "fresh activation reaches its actual constructor exactly once")
    if reject {
        need(activated.0 == nil && code(activated.1) == Int(EIO), "actual activation constructor rejection retains EIO")
    } else {
        need(activated.0 != nil && activated.1 == nil,
             "actual activation constructor on fresh volume errno=\(code(activated.1))")
        let duplicate: (FSActivateResult?, Error?) = wait { done in v.activateResultForTesting {
            replies += 1; done(($0,$1))
        } }
        need(duplicate.0 == nil && code(duplicate.1) == Int(EBUSY) && replies == 2 && constructors == 1,
             "successful activation cannot reenter the result constructor")
    }
    let _: Bool = wait { done in v.enqueue {
        need(v.activeItemCount() == (reject ? 0 : 1) && anchorMatches(v.anchor, before) &&
             !commitStarted && v.diagnosticSnapshot().0.commits == 0,
             "activation result disposition preserves anchor and exact root ownership")
        v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil
        done(true)
    } }
    let deactivated: Error? = wait { v.deactivate(options: [], replyHandler: $0) }
    need(deactivated == nil, "activation result fixture deactivation")
    let closed: (Bool, Error?) = wait { done in v.enqueue {
        need(v.activeItemCount() == 0, "activation result fixture releases root ownership")
        let result = v.unload(); done((result.consumed, result.error))
    } }
    need(closed.0 && closed.1 == nil, "activation result fixture consumes its handle without a close error")
    need(f.contents() == Data("original".utf8), "activation result fixture preserves reopened bytes")
}

func contextualResults(_ parent: URL) throws {
    try activationHandlerResult(parent, reject: false)
    let f = try Fixture(parent, "handler-results"), m = try Mounted(f), v = m.volume
    let caller = CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    contextualGetBoundary(m)
    contextualGetBoundary(m, principal: CallerIdentity(uid: 0, gid: 0))
    let resultTypes: [FSVolumeHandlerResult.Type] = [FSLookupItemResult.self, FSGetAttributesResult.self,
        FSReadSymlinkResult.self, FSReadFileResult.self, FSWriteFileResult.self, FSSetAttributesResult.self]
    let resultMasks = resultTypes.map { ($0, $0.requestedAttributes.wantedAttributes) }
#if STALLION_RESULT_MASK_TRACE
    // Record all six actual snapshots before the first strict union check.
    for (type, original) in resultMasks {
        let raw = UInt(bitPattern: original.rawValue)
        resultMaskTrace("\(type) original=0x\(String(raw, radix: 16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff), radix: 16)) explicit=0x140")
    }
#endif
    for (type, original) in resultMasks {
        let union = try StallionVolume.resultRequestForTesting(type, explicit: [.size, .fileID])
        need(union.wantedAttributes == original.union([.size, .fileID]) && type.requestedAttributes.wantedAttributes == original, "subclass mask union leaves SDK object unchanged")
        for index in 0..<UInt.bitWidth {
            let bit = UInt(1) << index
            if UInt(bitPattern: original.rawValue) & bit != 0 && bit & UInt(0x3fff) == 0 {
                do { _ = try StallionVolume.resultRequestForTesting(type, explicit: FSItem.Attribute(rawValue: Int(bitPattern: bit))); need(false, "SDK-owned requirement accepted as caller field") }
                catch { need(code(error) == Int(ENOTSUP), "caller and SDK authority remain separate") }
            }
        }
    }
    for unsupported in [FSItem.Attribute(rawValue: 1 << 62), unknownCallerAttribute(), .backupTime, .addedTime, .supportsLimitedXAttrs, .inhibitKernelOffloadedIO, [.size, .supportsLimitedXAttrs], [.size, .inhibitKernelOffloadedIO]] {
        do { _ = try StallionVolume.resultRequestForTesting(FSWriteFileResult.self, explicit: unsupported); need(false, "unsupported mandatory field") }
        catch { need(code(error) == Int(ENOTSUP), "unsupported result request refused") }
    }
    // Constructor-only access coverage; no fabricated FSContext or client claim.
    need(FSCheckAccessResult(accessAllowed: true) != nil && FSCheckAccessResult(accessAllowed: false) != nil, "actual access constructors")
    var retained: [(FSItem.Attributes, sfs_metadata_entry, FSItem.Attribute)] = []
    var captured: [String: FSItem.Attributes] = [:], commitStarted = false
    m.serial {
        v.preparedAttributesForTesting = { name, attributes in need(!commitStarted, "attributes prepared before commit"); captured[name] = attributes }
        v.diagnosticBeforeCommit = { commitStarted = true }
        v.rejectResultForTesting = { _ in need(!commitStarted, "SDK result constructed before commit"); return false }
    }
    for name in ["file", "alias"] {
        let result: (FSLookupItemResult?, Error?) = wait { done in v.lookupResultForTesting(name, directory: m.root, caller: caller) { done(($0,$1)) } }
        need(result.0 != nil && result.1 == nil, "actual lookup constructor")
    }
    let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size, .fileID, .parentID, .mode, .uid, .gid, .linkCount, .flags, .allocSize, .accessTime, .modifyTime, .changeTime, .birthTime]
    let attributes: (FSGetAttributesResult?, Error?) = wait { done in v.attributesResultForTesting(request, item: m.file, caller: caller) { done(($0,$1)) } }
    need(attributes.0 != nil && attributes.1 == nil, "actual attribute constructor and explicit mask")
    for rejected in [unknownCallerAttribute(), .backupTime, .addedTime, .supportsLimitedXAttrs, .inhibitKernelOffloadedIO, [.size, .supportsLimitedXAttrs], [.size, .inhibitKernelOffloadedIO]] {
        let unsupported = FSItem.GetAttributesRequest(); unsupported.wantedAttributes = rejected
        let denied: (FSGetAttributesResult?, Error?) = wait { done in v.attributesResultForTesting(unsupported, item: m.file, caller: caller) { done(($0,$1)) } }
        need(denied.0 == nil && code(denied.1) == Int(ENOTSUP) && unsupported.wantedAttributes == rejected, "actual contextual caller-mask refusal is atomic")
    }
    m.serial {
        let complete = captured["FSGetAttributesResult"]!, required = FSGetAttributesResult.requestedAttributes.wantedAttributes
        try! StallionVolume.requireValidForTesting(complete, required: required)
        let omitted = incompleteSnapshot(complete), invalidated = incompleteSnapshot(complete)
        invalidated.invalidateAllProperties()
        need(!omitted.isValid(.size) && FSGetAttributesResult(attributes: omitted) != nil && FSGetAttributesResult(attributes: invalidated) != nil,
             "real incomplete constructors do not establish completeness on this runtime")
        completenessRefused(omitted, required: required)
        completenessRefused(invalidated, required: required)
        need(!required.contains(.backupTime) && !complete.isValid(.backupTime), "absent synthetic additional requirement")
        completenessRefused(complete, required: required.union(.backupTime))
        // These synthetic masks cover the shared production guard, not an observed SDK requirement.
        let callerOnly = FSItem.Attributes()
        callerOnly.invalidateAllProperties()
        callerOnly.fileID = complete.fileID
        need(callerOnly.isValid(.fileID) && !callerOnly.isValid(.size), "synthetic SDK fields valid while caller-only size is missing")
        do {
            try StallionVolume.requireResultValidityForTesting(callerOnly, sdk: .fileID, caller: .size)
            need(false, "production two-mask guard accepted missing caller-only size")
        } catch { need(code(error) == Int(ENOTSUP), "caller-only completeness refusal") }
        callerOnly.size = complete.size
        need(callerOnly.isValid(.size), "caller-only size supplied from real metadata")
        try! StallionVolume.requireResultValidityForTesting(callerOnly, sdk: .fileID, caller: .size)
        need(FSGetAttributesResult.requestedAttributes.wantedAttributes == required, "synthetic requirement leaves SDK request unchanged")
        try! StallionVolume.requireValidForTesting(complete, required: required)
    }
    let link: (FSReadSymlinkResult?, Error?) = wait { done in v.readlinkResultForTesting(m.link, caller: caller) { done(($0,$1)) } }
    let xattr: (FSGetXattrResult?, Error?) = wait { done in v.xattrResultForTesting(m.file, caller: caller) { done(($0,$1)) } }
    let names: (FSListXattrsResult?, Error?) = wait { done in v.xattrsResultForTesting(m.file, caller: caller) { done(($0,$1)) } }
    need(link.0 != nil && link.1 == nil && xattr.0 != nil && xattr.1 == nil && names.0 != nil && names.1 == nil, "actual readlink/xattr constructors")
    func enumeration(_ request: FSItem.GetAttributesRequest?, start: UInt64 = 0, verifier: UInt64 = 0,
                     capacity: Int = 32) -> ([Data], [UInt64], UInt64, Error?) {
        var names: [Data] = [], cookies: [UInt64] = []
        let wanted = request?.wantedAttributes
        let listed: (FSEnumerateDirectoryResult?, Error?) = wait { done in
            v.enumerationResultForTesting(m.root, startingAt: FSDirectoryCookie(start), verifier: FSDirectoryVerifier(verifier),
                attributes: request, caller: caller, pack: { name, _, itemID, next, attributes in
                    guard names.count < capacity else { return false }
                    if let wanted {
                        need(attributes != nil, "explicit enumeration supplies attributes, even for an empty mask")
                        var metadata = sfs_metadata_entry(), result = sfs_result()
                        need(itemID.rawValue > 1, "entry identifier has a real core inode")
                        need(sfs_image_stat_metadata(m.coreHandle, 0, itemID.rawValue - 1, &metadata, &result) == SFS_OK, "entry metadata source")
                        checkPreparedAttributes(attributes!, metadata, required: wanted, exact: true)
                        retained.append((attributes!, metadata, wanted))
                    } else { need(attributes == nil, "nil enumeration preserves attribute-free entries") }
                    names.append(name.data); cookies.append(next.rawValue); return true
                }) { done(($0,$1)) }
        }
        need((listed.0 != nil) == (listed.1 == nil), "actual enumeration result or error")
        let record: StallionVolume.Record = wait { done in v.enqueue { done(v.capturedRecords().last!) } }
        need(record.operation == 14 && record.cookie == start && record.verifier == verifier &&
             record.acceptedCookie == (cookies.last ?? 0), "contextual enumeration cookies")
        need(request?.wantedAttributes == wanted, "enumeration leaves caller mask unchanged")
        return (names, cookies, record.returnedVerifier, listed.1)
    }
    let nilEntries = enumeration(nil)
    need(nilEntries.3 == nil && Array(nilEntries.0.prefix(2)) == [Data(".".utf8), Data("..".utf8)] &&
         Array(nilEntries.1.prefix(2)) == [1, 2] && nilEntries.0.count == 5, "nil enumeration includes dot entries")
    let page = enumeration(nil, capacity: 1)
    let rest = enumeration(nil, start: page.1.last!, verifier: page.2)
    need(page.3 == nil && rest.3 == nil && page.0 + rest.0 == nilEntries.0 && page.1 + rest.1 == nilEntries.1, "contextual pagination resumes without skipped entries")
    let empty = FSItem.GetAttributesRequest(); empty.wantedAttributes = []
    let emptyEntries = enumeration(empty)
    let explicit = FSItem.GetAttributesRequest(); explicit.wantedAttributes = FSItem.Attribute(rawValue: 0x3fff)
    let explicitEntries = enumeration(explicit)
    need(emptyEntries.3 == nil && explicitEntries.3 == nil && emptyEntries.0 == Array(nilEntries.0.dropFirst(2)) &&
         explicitEntries.0 == emptyEntries.0 && explicitEntries.1 == emptyEntries.1 && emptyEntries.1.allSatisfy { $0 > 16 }, "explicit empty and full masks omit dot entries")
    let wrongVerifier = enumeration(explicit, start: nilEntries.1.last!, verifier: nilEntries.2)
    need(wrongVerifier.3 != nil && wrongVerifier.0.isEmpty, "attribute mode cannot reuse nil-enumeration verifier")
    for unsupported in [FSItem.Attribute(rawValue: 1 << 62), unknownCallerAttribute(), .backupTime, .addedTime, .supportsLimitedXAttrs, .inhibitKernelOffloadedIO, [.size, .supportsLimitedXAttrs], [.size, .inhibitKernelOffloadedIO]] {
        let invalid = FSItem.GetAttributesRequest(); invalid.wantedAttributes = unsupported
        let refused = enumeration(invalid)
        need(code(refused.3) == Int(ENOTSUP) && refused.0.isEmpty, "unsupported explicit entry mask refused before packing")
    }
    m.serial {
        _ = try! v.readResultConstructorForTesting(m.file)
        for (name, item) in [("FSLookupItemResult", m.file), ("FSGetAttributesResult", m.file), ("FSReadSymlinkResult", m.link), ("FSReadFileResult", m.file)] {
            var stat = sfs_pin_stat(), r = sfs_result()
            need(sfs_image_pin_stat(m.coreHandle, (item as! StallionItem).pin!, &stat, &r) == SFS_OK, "constructor metadata source")
            let type = resultTypes.first { String(describing: $0) == name }!
            let explicit: FSItem.Attribute = name == "FSGetAttributesResult" ? request.wantedAttributes : []
            let required = type.requestedAttributes.wantedAttributes.union(explicit)
            checkPreparedAttributes(captured[name]!, stat.metadata, required: required)
            retained.append((captured[name]!, stat.metadata, required))
        }
    }
    need(m.write(Data("changed!".utf8)).1 == nil && commitStarted, "actual write result survives commit")
    m.serial {
        var stat = sfs_pin_stat(), r = sfs_result()
        need(sfs_image_pin_stat(m.coreHandle, (m.file as! StallionItem).pin!, &stat, &r) == SFS_OK, "committed write metadata")
        checkPreparedAttributes(captured["FSWriteFileResult"]!, stat.metadata, required: FSWriteFileResult.requestedAttributes.wantedAttributes)
        retained.append((captured["FSWriteFileResult"]!, stat.metadata, FSWriteFileResult.requestedAttributes.wantedAttributes))
        commitStarted = false
    }
    let resized = m.size(19)
    need(resized.1 == nil && resized.0?.size == 19 && commitStarted, "actual size result survives commit")
    m.serial {
        var stat = sfs_pin_stat(), r = sfs_result()
        need(sfs_image_pin_stat(m.coreHandle, (m.file as! StallionItem).pin!, &stat, &r) == SFS_OK, "committed size metadata")
        checkPreparedAttributes(captured["FSSetAttributesResult"]!, stat.metadata, required: FSSetAttributesResult.requestedAttributes.wantedAttributes)
        for (attributes, metadata, required) in retained {
            checkPreparedAttributes(attributes, metadata, required: required)
        }
        v.preparedAttributesForTesting = nil; v.diagnosticBeforeCommit = nil; v.rejectResultForTesting = nil
    }
    let foreign = CallerIdentity(uid: caller.uid + 1, gid: caller.gid)
    let deniedLookup: (FSLookupItemResult?, Error?) = wait { done in v.lookupResultForTesting("file", directory: m.root, caller: foreign) { done(($0,$1)) } }
    let deniedRead: (FSGetAttributesResult?, Error?) = wait { done in v.attributesResultForTesting(request, item: m.file, caller: foreign) { done(($0,$1)) } }
    let deniedList: (FSEnumerateDirectoryResult?, Error?) = wait { done in v.enumerationResultForTesting(m.root, caller: foreign, pack: { _,_,_,_,_ in need(false, "denied listing must not pack"); return true }) { done(($0,$1)) } }
    need(code(deniedLookup.1) == Int(EACCES) && code(deniedRead.1) == Int(EACCES) && code(deniedList.1) == Int(EACCES), "shared contextual bodies deny foreign values")
    m.close()
    let closedRequest = FSItem.GetAttributesRequest(); closedRequest.wantedAttributes = FSItem.Attribute(rawValue: 0x4000000000003fff)
    var closedReplies = 0
    v.attributesResultForTesting(closedRequest, item: m.file, caller: caller) { result, error in
        closedReplies += 1; need(result == nil && code(error) == Int(ENXIO), "closed GET atomic refusal")
    }
    need(closedReplies == 1, "closed GET synchronous exactly once")
}
func queuedResizeAfterIncompleteSnapshot(_ parent: URL) throws {
    let f = try Fixture(parent, "queued-incomplete"), m = try Mounted(f), v = m.volume, before = m.volume.anchor
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), replies = DispatchGroup()
    let request = FSItem.SetAttributesRequest(); request.size = 29
    var firstPrepared = false, laterPrepared = false, constructed = false, cleared = false
    v.enqueue {
        v.preparedAttributesForTesting = { name, attributes in
            if name == "FSWriteFileResult" { firstPrepared = true; attributes.invalidateAllProperties() }
        }
        v.rejectResultForTesting = { _ in constructed = true; return false }
        held.signal(); need(release.wait(timeout: .now() + 20) == .success, "release incomplete-snapshot queue")
    }
    need(held.wait(timeout: .now() + 20) == .success, "hold queue before completeness failure")
    replies.enter()
    v.writeCountForTesting(contents: Data("rejected".utf8), to: m.file, at: 0) { count, error in
        need(count == 0 && code(error) == Int(ENOTSUP) && firstPrepared, "first queued write fails completeness")
        v.preparedAttributesForTesting = { _, _ in laterPrepared = true }
        cleared = true; replies.leave()
    }
    replies.enter()
    v.setAttributesValueForTesting(request, on: m.file, caller: CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { attributes, error in
        need(cleared && attributes == nil && code(error) == Int(ENOTSUP), "already-queued resize retains first completeness error")
        replies.leave()
    }
    release.signal(); need(replies.wait(timeout: .now() + 20) == .success, "queued completeness callbacks finish")
    need(!laterPrepared && !constructed && request.consumedAttributes.isEmpty && anchorMatches(v.anchor, before) &&
         v.diagnosticSnapshot().0.commits == 0 && code(m.sync()) == Int(ENOTSUP), "cleared injection still blocks later preparation/commit")
    m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("original".utf8), "queued completeness failure preserves bytes") }
    m.close(); need(f.contents() == Data("original".utf8), "queued completeness failure preserves reopened bytes")
}
func rejectedHandlerResults(_ parent: URL) throws {
    try activationHandlerResult(parent, reject: true)
    let payloadFixture = try Fixture(parent, "reject-no-attributes"), payload = try Mounted(payloadFixture)
    let payloadCaller = CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    let payloadAnchor = payload.volume.anchor
    let payloadCount: Int = wait { done in payload.volume.enqueue { done(payload.volume.activeItemCount()) } }
    for operation in ["FSGetXattrResult", "FSListXattrsResult", "FSEnumerateDirectoryResult"] {
        var reached = false
        payload.serial { payload.volume.rejectResultForTesting = { type in reached = reached || type == operation; return type == operation } }
        let rejected: (Bool, Error?) = wait { done in
            switch operation {
            case "FSGetXattrResult": payload.volume.xattrResultForTesting(payload.file, caller: payloadCaller) { done(($0 == nil, $1)) }
            case "FSListXattrsResult": payload.volume.xattrsResultForTesting(payload.file, caller: payloadCaller) { done(($0 == nil, $1)) }
            default: payload.volume.enumerationResultForTesting(payload.root, caller: payloadCaller, pack: { _,_,_,_,_ in true }) { done(($0 == nil, $1)) }
            }
        }
        need(reached && rejected.0 && code(rejected.1) == Int(EIO), "attribute-free actual result rejection")
        payload.serial {
            need(payload.volume.activeItemCount() == payloadCount && payload.volume.ownsForTesting(payload.root) &&
                 anchorMatches(payload.volume.anchor, payloadAnchor) && payload.volume.diagnosticSnapshot().0.commits == 0,
                 "attribute-free result failure preserves ownership and anchor")
        }
    }
    payload.serial { payload.volume.rejectResultForTesting = nil }; payload.close()
    need(payloadFixture.contents() == Data("original".utf8), "attribute-free result failure preserves reopened bytes")
    let lookupFixture = try Fixture(parent, "reject-lookup", extra: true), lookup = try Mounted(lookupFixture, itemLimit: 4)
    let caller = CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    let retainedCount: Int = wait { done in lookup.volume.enqueue { done(lookup.volume.activeItemCount()) } }
    lookup.serial { lookup.volume.preparedAttributesForTesting = { _, attributes in attributes.invalidateAllProperties() } }
    for name in ["extra", "alias"] {
        let rejected: (FSLookupItemResult?, Error?) = wait { done in lookup.volume.lookupResultForTesting(name, directory: lookup.root, caller: caller) { done(($0,$1)) } }
        need(rejected.0 == nil && code(rejected.1) == Int(ENOTSUP), "lookup completeness refusal")
        lookup.serial { need(lookup.volume.activeItemCount() == retainedCount && lookup.volume.ownsForTesting(lookup.file), "completeness failure preserves canonical ownership") }
    }
    let rootRequest = FSItem.GetAttributesRequest(); rootRequest.wantedAttributes = [.size]
    let rejectedRoot: (FSGetAttributesResult?, Error?) = wait { done in lookup.volume.attributesResultForTesting(rootRequest, item: lookup.root, caller: caller) { done(($0,$1)) } }
    need(rejectedRoot.0 == nil && code(rejectedRoot.1) == Int(ENOTSUP), "root completeness refusal")
    lookup.serial {
        need(lookup.volume.activeItemCount() == retainedCount && lookup.volume.ownsForTesting(lookup.root), "root ownership survives incomplete snapshot")
        lookup.volume.preparedAttributesForTesting = nil
    }
    lookup.serial { lookup.volume.rejectResultForTesting = { $0 == "FSLookupItemResult" } }
    for name in ["extra", "alias"] {
        let rejected: (FSLookupItemResult?, Error?) = wait { done in lookup.volume.lookupResultForTesting(name, directory: lookup.root, caller: caller) { done(($0,$1)) } }
        need(rejected.0 == nil && code(rejected.1) == Int(EIO), "lookup constructor rejection")
        lookup.serial { need(lookup.volume.activeItemCount() == retainedCount && lookup.volume.ownsForTesting(lookup.file), "failed lookup releases only newly acquired ownership") }
    }
    lookup.serial { lookup.volume.rejectResultForTesting = nil }
    let retried: (FSLookupItemResult?, Error?) = wait { done in lookup.volume.lookupResultForTesting("extra", directory: lookup.root, caller: caller) { done(($0,$1)) } }
    need(retried.0 != nil && retried.1 == nil, "failed lookup returned its finite pin slot")
    let extra: (FSItem?, Error?) = wait { done in lookup.volume.lookupItem(named: FSFileName(string: "extra"), inDirectory: lookup.root) { done(($0,$2)) } }
    let released: Error? = wait { lookup.volume.reclaimForTesting(extra.0!, eligible: true, replyHandler: $0) }
    need(released == nil, "release recovered lookup ownership"); lookup.close()
    for operation in ["write", "write-empty", "resize", "resize-same", "resize-root"] {
        let f = try Fixture(parent, "incomplete-\(operation)"), m = try Mounted(f), v = m.volume, before = v.anchor
        let resultType = operation.hasPrefix("write") ? "FSWriteFileResult" : "FSSetAttributesResult"
        var prepared = false, constructed = false, committed = false
        m.serial {
            v.preparedAttributesForTesting = { name, attributes in
                if name == resultType { prepared = true; attributes.invalidateAllProperties() }
            }
            v.rejectResultForTesting = { name in if name == resultType { constructed = true }; return false }
            v.diagnosticBeforeCommit = { committed = true }
        }
        let request = FSItem.SetAttributesRequest(); request.size = operation == "resize-same" ? 8 : 29
        let error: Error?
        if operation.hasPrefix("write") { error = m.write(operation == "write-empty" ? Data() : Data("rejected".utf8)).1 }
        else { error = m.set(request, item: operation == "resize-root" ? m.root : m.file).1 }
        need(prepared && !constructed && !committed && code(error) == Int(ENOTSUP) && anchorMatches(v.anchor, before), "completeness precedes result and commit")
        need(request.consumedAttributes.isEmpty && v.diagnosticSnapshot().0.commits == 0 && code(m.sync()) == Int(ENOTSUP), "incomplete snapshot has no consumption or commit and keeps primary error")
        m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("original".utf8), "completeness failure preserves acknowledged bytes") }
        m.close(); need(f.contents() == Data("original".utf8), "completeness failure preserves reopened bytes")
    }
    for operation in ["FSWriteFileResult", "FSSetAttributesResult"] {
        let f = try Fixture(parent, "reject-\(operation)"), m = try Mounted(f), v = m.volume, before = v.anchor
        var reached = false
        m.serial { v.rejectResultForTesting = { type in reached = reached || type == operation; return type == operation } }
        let request = FSItem.SetAttributesRequest(); request.size = 29
        let error = operation == "FSWriteFileResult" ? m.write(Data("rejected".utf8)).1 : m.set(request).1
        need(reached && code(error) == Int(EIO) && anchorMatches(v.anchor, before), "actual result preparation rejection aborts")
        need(request.consumedAttributes.isEmpty && v.diagnosticSnapshot().0.commits == 0 && code(m.sync()) == Int(EIO), "no consumption or commit; primary preparation error retained")
        m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("original".utf8), "result failure preserves committed bytes") }
        m.close(); need(f.contents() == Data("original".utf8), "result failure preserves reopened bytes")
    }
    for operation in ["FSWriteFileResult", "FSSetAttributesResult"] {
        let f = try Fixture(parent, "revoke-\(operation)"), m = try Mounted(f), v = m.volume, before = v.anchor
        m.serial { v.rejectResultForTesting = { type in if type == operation { m.resource.revoke() }; return false } }
        let request = FSItem.SetAttributesRequest(); request.size = 31
        let error = operation == "FSWriteFileResult" ? m.write(Data("revoked!".utf8)).1 : m.set(request).1
        need(code(error) == Int(EACCES) && anchorMatches(v.anchor, before) && request.consumedAttributes.isEmpty && v.diagnosticSnapshot().0.commits == 0, "revocation after actual result construction refuses commit")
        m.close(); need(f.contents() == Data("original".utf8), "revoked resource cleans up and preserves bytes")
    }
    let f = try Fixture(parent, "foreign-size"), m = try Mounted(f), before = m.volume.anchor
    let request = FSItem.SetAttributesRequest(); request.size = 25
    let denied: (FSItem.Attributes?, Error?) = wait { done in m.volume.setAttributesValueForTesting(request, on: m.file, caller: CallerIdentity(uid: Int(geteuid()) + 1, gid: Int(getegid()))) { done(($0,$1)) } }
    need(code(denied.1) == Int(EACCES) && request.consumedAttributes.isEmpty && anchorMatches(m.volume.anchor, before), "actual size body denies foreign pure identity")
    m.close(); need(f.contents() == Data("original".utf8), "foreign size leaves bytes unchanged")
}
#endif

func queuedResizeAfterDeliveryFailure(_ parent: URL) throws {
    // Both requests enter the queue before any delivery failure exists. Cover
    // changed and unchanged size, since neither may consume size after failure.
    for size in [UInt64(29), UInt64(8)] {
        let f = try Fixture(parent, "queued-resize-\(size)"), m = try Mounted(f), v = m.volume
        need(m.write(Data("accepted".utf8)).1 == nil, "queued-failure acknowledged baseline")
        let before = v.anchor, counters = v.diagnosticSnapshot().0
        let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0)
        let replies = DispatchGroup(), request = FSItem.SetAttributesRequest()
        request.size = size
        var cleared = false
        v.enqueue {
            v.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) }
            held.signal(); need(release.wait(timeout: .now() + 20) == .success, "release queued-failure owner")
        }
        need(held.wait(timeout: .now() + 20) == .success, "hold queue before admitting write and resize")
        replies.enter()
        v.writeCountForTesting(contents: Data("rejected".utf8), to: m.file, at: 0) { count, error in
            need(count == 0 && code(error) == Int(ENOMEM), "first queued write fails during preparation")
            v.diagnosticBeforePrepare = nil; cleared = true
            replies.leave()
        }
        replies.enter()
        v.setAttributesValueForTesting(request, on: m.file, caller: CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { attributes, error in
            need(cleared && attributes == nil && code(error) == Int(ENOMEM), "queued resize preserves first failure after injection is removed")
            need(request.consumedAttributes.isEmpty, "queued failed resize never consumes size")
            replies.leave()
        }
        let admitted = v.diagnosticSnapshot().0
        need(admitted.callbacks == counters.callbacks + 2 && admitted.refused == counters.refused,
             "both callbacks admitted before first delivery failure")
        release.signal()
        need(replies.wait(timeout: .now() + 20) == .success, "queued failures complete")
        need(anchorMatches(v.anchor, before) && v.diagnosticSnapshot().0.commits == counters.commits,
             "queued failed resize adds no commit or anchor change")
        need(code(m.sync()) == Int(ENOMEM) && v.diagnosticSnapshot().2?.code == Int(ENOMEM), "primary queued error remains sticky")
        m.serial { need(try! v.diagnosticReadForTesting(m.file, length: 64) == Data("accepted".utf8), "queued failure preserves acknowledged bytes") }
        m.close(); need(f.contents() == Data("accepted".utf8), "reopened queued failure preserves acknowledged bytes")
    }
}

#if STALLION_CONTEXT_HANDLERS
func namespaceAccess(_ volume: StallionVolume, _ item: FSItem, _ rights: FSVolume.AccessMask,
                     caller: CallerIdentity? = nil) -> (FSCheckAccessResult?, Error?) {
    wait { done in volume.accessForTesting(item, access: rights,
        caller: caller ?? CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { done(($0,$1)) } }
}
func namespaceLink(_ m: Mounted, _ item: FSItem? = nil, name: Data = Data("new-name".utf8),
                   directory: FSItem? = nil, caller: CallerIdentity? = nil) -> (FSCreateLinkResult?, Error?) {
    wait { done in m.volume.linkResultForTesting(item ?? m.file, name: FSFileName(data: name), directory: directory ?? m.root,
        caller: caller ?? CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { done(($0,$1)) } }
}
func namespaceLookup(_ m: Mounted, _ name: String, directory: FSItem? = nil) -> FSItem {
    let found: (FSItem?, Error?) = wait { done in m.volume.lookupItem(named: FSFileName(string: name), inDirectory: directory ?? m.root) { done(($0,$2)) } }
    need(found.1 == nil && found.0 != nil, "namespace lookup"); return found.0!
}
func namespaceMetadata(_ m: Mounted, _ item: FSItem) -> sfs_metadata_entry {
    var value = sfs_metadata_entry()
    m.serial { var r = sfs_result(); need(sfs_image_stat_metadata(m.coreHandle, 0, (item as! StallionItem).inode, &value, &r) == SFS_OK, "namespace committed metadata") }
    return value
}
func namespaceAbsent(_ m: Mounted, _ name: String = "new-name") {
    m.serial {
        var r = sfs_result(), e = sfs_entry(), info = sfs_image_information()
        let bytes = Data(name.utf8)
        need(bytes.withUnsafeBytes { sfs_image_lookup(m.coreHandle, 0, 1, $0.baseAddress, $0.count, &e, &r) } == SFS_NOT_FOUND, "no alias publication")
        need(sfs_image_get_information(m.coreHandle, &info, &r) == SFS_OK && r.transaction_active == 0, "no pending transaction")
        need(m.volume.ownsForTesting(m.file) && m.volume.ownsForTesting(m.root) && m.volume.activeItemCount() == 3,
             "namespace keeps canonical ownership and item count")
    }
    let budget = m.volume.linkBudgetForTesting
    need(budget.0 == 0 && budget.1 == 0, "namespace releases callback and name-byte charge")
}
func namespaceReopened(_ f: Fixture, _ name: String, parent: UInt64 = 1, inode: UInt64?) {
    fault(0,0); var h: OpaquePointer?, r = sfs_result(), entry = sfs_entry()
    need(sfs_image_open_readonly(f.url.path, "image.sfs", &h, &r) == SFS_OK, "namespace reopen")
    let bytes = Data(name.utf8), status = bytes.withUnsafeBytes { sfs_image_lookup(h, 0, parent, $0.baseAddress, $0.count, &entry, &r) }
    if let inode { need(status == SFS_OK && entry.inode == inode && Data(rawBytes(entry.name).prefix(entry.name_length)) == bytes, "reopened acknowledged alias") }
    else { need(status == SFS_NOT_FOUND, "reopened refused alias absent") }
    need(sfs_image_close(h, &r) == SFS_OK, "namespace reopen close")
}
func contextualLinks(_ parent: URL) throws {
    let required = FSCreateLinkResult.requestedAttributes.wantedAttributes
#if STALLION_RESULT_MASK_TRACE
    let raw = UInt(bitPattern: required.rawValue)
    resultMaskTrace("FSCreateLinkResult original=0x\(String(raw, radix: 16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff), radix: 16)) explicit=0x0")
#endif
    let caller = CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    // Same-parent and cross-parent links share existing items even at the item cap.
    for cross in [false, true] {
        let f = try Fixture(parent, "namespace-success-\(cross)", mode: 0o400, directory: cross)
        let m = try Mounted(f, itemLimit: cross ? 4 : 3), v = m.volume
        let destination = cross ? namespaceLookup(m, "dir") : m.root
        let aliasName = cross ? String(repeating: "n", count: 255) : "Hard-Link-Ω"
        if cross { need(code(namespaceLink(m,destination).1) == Int(ENOTSUP), "nonroot directory link refusal") }
        for rights: FSVolume.AccessMask in [[.addFile], [.addSubdirectory], [.addFile,.addSubdirectory,.search]] {
            let access = namespaceAccess(v,destination,rights)
            need(access.0 != nil && access.1 == nil, "actual root or linked-parent creation access result")
        }
        var snapshots: [FSItem.Attributes] = [], commitStarted = false
        m.serial {
            v.preparedAttributesForTesting = { name, value in
                if name == "FSCreateLinkResult" { need(!commitStarted, "both role snapshots precommit"); snapshots.append(value) }
            }
            v.rejectResultForTesting = { name in if name == "FSCreateLinkResult" { need(snapshots.count == 2 && !commitStarted, "real link constructor precommit") }; return false }
            v.diagnosticBeforeCommit = { commitStarted = true }
            try! v.linkAccessForTesting(destination, access: [.addFile, .search], caller: caller)
            let refused: [FSVolume.AccessMask] = [.delete, [.addFile, .delete]]
            for access in refused {
                do { try v.linkAccessForTesting(destination, access: access, caller: caller); need(false, "link policy granted unrelated mutation") }
                catch { need(code(error) == Int(EACCES), "other access bits remain refused") }
            }
        }
        let originalPin = (m.file as! StallionItem).pin!, retainedTrace = v.diagnosticSnapshot().1
        let result = namespaceLink(m, name: Data(aliasName.utf8), directory: destination)
        need(result.0 != nil && result.1 == nil && snapshots.count == 2 && commitStarted, "actual link result success")
        let linkedMetadata = namespaceMetadata(m, m.file), parentMetadata = namespaceMetadata(m, destination)
        checkPreparedAttributes(snapshots[0], linkedMetadata, required: required)
        checkPreparedAttributes(snapshots[1], parentMetadata, required: required)
        need(linkedMetadata.link_count == 3 && namespaceLookup(m, aliasName, directory: destination) === m.file,
             "hardlink preserves canonical identity at capacity")
        need(sameBytes(originalPin, (m.file as! StallionItem).pin!), "link preserves source token")
        let originalSnapshots = snapshots
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil }
        need(namespaceLink(m, m.link, name: Data("symbolic-alias".utf8), directory: destination).1 == nil,
             "symlink hardlink without target traversal")
        need(namespaceLookup(m, "symbolic-alias", directory: destination) === m.link, "symlink canonical alias")
        need(namespaceLink(m,name:Data("later-alias".utf8),directory:destination).1 == nil && namespaceMetadata(m,m.file).link_count == 4,
             "later link changes real source metadata")
        checkPreparedAttributes(originalSnapshots[0], linkedMetadata, required: required)
        checkPreparedAttributes(originalSnapshots[1], parentMetadata, required: required)
        need(retainedTrace.count <= v.diagnosticSnapshot().1.count, "retained trace remains independent")
        let target: (FSFileName?, Error?) = wait { done in v.readSymbolicLink(m.link) { done(($0,$1)) } }
        need(target.1 == nil && target.0?.data == Data("file".utf8), "hardlinked symlink contents")
        let xattr: (Data?, Error?) = wait { done in v.getXattr(named: FSFileName(string: "note"), of: m.file) { done(($0,$1)) } }
        need(xattr.1 == nil && xattr.0 == Data("value".utf8), "hardlink preserves opaque xattrs")
        let parentID = (destination as! StallionItem).inode, symlinkID = (m.link as! StallionItem).inode
        if cross { let e: Error? = wait { v.reclaimForTesting(destination, eligible: true, replyHandler: $0) }; need(e == nil, "release retained test directory") }
        m.close(); namespaceReopened(f, aliasName, parent: parentID, inode: f.id)
        namespaceReopened(f, "symbolic-alias", parent: parentID, inode: symlinkID)
        namespaceReopened(f, "later-alias", parent: parentID, inode: f.id)
        need(f.contents() == Data("original".utf8), "readonly-mode source data unchanged")
    }
    let invalid = try Fixture(parent, "namespace-preflight", extra: true), m = try Mounted(invalid), v = m.volume
    var staged = false
    m.serial { v.diagnosticBeforePrepare = { staged = true } }
    let before = v.anchor
    for (bytes, expected) in [(Data(), EINVAL), (Data([0]), EINVAL), (Data("a/b".utf8), EINVAL),
                              (Data(".".utf8), EINVAL), (Data("..".utf8), EINVAL), (Data(repeating: 97, count: 256), ENAMETOOLONG),
                              (Data("alias".utf8), EEXIST)] {
        need(code(namespaceLink(m, name: bytes).1) == Int(expected), "precise component/duplicate refusal")
    }
    need(code(namespaceLink(m, m.root).1) == Int(ENOTSUP), "root hardlink refusal")
    need(code(namespaceLink(m, directory: m.file).1) == Int(ENOTDIR), "non-directory destination refusal")
    need(code(namespaceLink(m, StallionItem(invalid.id)).1) == Int(EINVAL), "foreign item identity refusal")
    need(code(namespaceLink(m, directory: StallionItem(1)).1) == Int(EINVAL), "foreign directory identity refusal")
    let stale = namespaceLookup(m, "extra")
    let reclaimed: Error? = wait { v.reclaimForTesting(stale, eligible: true, replyHandler: $0) }; need(reclaimed == nil, "stale operand setup")
    need(code(namespaceLink(m, stale).1) == Int(EINVAL), "reclaimed operand refusal")
    for identity in [CallerIdentity(uid: caller.uid + 1, gid: caller.gid), CallerIdentity(uid: -1, gid: caller.gid), CallerIdentity(uid: caller.uid, gid: -1)] {
        need(code(namespaceLink(m, caller: identity).1) == Int(EACCES), "foreign or unrepresentable caller refusal")
    }
    if geteuid() != 0 { need(code(namespaceLink(m, caller: CallerIdentity(uid: 0, gid: 0)).1) == Int(EACCES), "root is not owner bypass") }
    for count in [UInt64(UInt32.max), UInt64.max] {
        do { try checkLinkCount(count); need(false, "link limit accepted") } catch { need(code(error) == Int(EMLINK), "pure link limit") }
    }
    try checkLinkCount(UInt64(UInt32.max) - 1)
    var pureParent = namespaceMetadata(m,m.root); pureParent.flags = UInt32.max
    do { try checkLinkParentPolicy(pureParent,owner:geteuid(),caller:caller); need(false,"pure unknown flags granted") }
    catch { need(code(error) == Int(ENOTSUP),"pure policy input flags refused; not an image format case") }
    need(!staged && anchorMatches(v.anchor, before) && v.diagnosticSnapshot().0.commits == 0, "preflight before transaction")
    namespaceAbsent(m); m.close()
    // Representable creation flags and real ACL/mode metadata, not invented flags.
    for index in 0..<9 {
        let f = try Fixture(parent, "namespace-policy-\(index)", mode: index == 4 ? 0o6600 : 0o600, acl: index == 2,
            owner: index == 8 ? geteuid() + 1 : geteuid(), sourceFlags: index == 0 ? 1 : 0, rootFlags: index == 1 ? 0x8000 : 0,
            rootMode: index == 5 ? 0o500 : index == 6 ? 0o600 : index == 7 ? 0o1700 : 0o700, rootACL: index == 3)
        let m = try Mounted(f), v = m.volume, before = v.anchor
        if index < 2 {
            need(namespaceLink(m).1 == nil,"supported flags on link source or parent")
            m.close(); namespaceReopened(f,"new-name",inode:f.id); continue
        }
        var prepared = false
        m.serial { v.diagnosticBeforePrepare = { prepared = true } }
        let expected = index < 4 ? ENOTSUP : EACCES
        need(code(namespaceLink(m).1) == Int(expected) && !prepared && anchorMatches(v.anchor, before), "real namespace policy refusal")
        if [1,3,5,6,7].contains(index) {
            for rights: FSVolume.AccessMask in [[.addFile], [.addSubdirectory], [.addFile,.addSubdirectory,.search]] {
                let access = namespaceAccess(v,m.root,rights,caller:caller)
                need(access.0 == nil && code(access.1) == Int(expected), "same parent policy in actual creation access check")
            }
        }
        namespaceAbsent(m); m.close(); namespaceReopened(f, "new-name", inode: nil)
    }
    // The alias cannot resurrect a detached source retained by a live pin.
    let detachedFixture = try Fixture(parent, "namespace-detached"), detached = try Mounted(detachedFixture)
    detached.serial { try! detached.volume.diagnosticMutationForTesting { h,r in
        need(sfs_image_unlink_expected(h, 1, "file", 4, detachedFixture.id, &r) == SFS_OK, "detach first name")
        need(sfs_image_unlink_expected(h, 1, "alias", 5, detachedFixture.id, &r) == SFS_OK, "detach final name")
    } }
    let detachedAnchor = detached.volume.anchor
    need(code(namespaceLink(detached).1) == Int(ENOENT) && anchorMatches(detached.volume.anchor, detachedAnchor), "detached source refused")
    namespaceAbsent(detached); detached.close()
    let roFixture = try Fixture(parent, "namespace-readonly"), ro = try Mounted(roFixture, writable: false)
    need(code(namespaceLink(ro).1) == Int(EROFS), "no UUID/write authority refuses link"); ro.close()
    let revokedFixture = try Fixture(parent,"namespace-revoked"), revoked = try Mounted(revokedFixture), revokedAnchor = revoked.volume.anchor
    revoked.resource.revoke()
    need(code(namespaceLink(revoked).1) == Int(EACCES) && anchorMatches(revoked.volume.anchor,revokedAnchor),"revoked link preflight refusal")
    revoked.close(); namespaceReopened(revokedFixture,"new-name",inode:nil)
    try namespaceResultFailures(parent, required: required)
    try namespaceDeliveryGates(parent)
}

func namespaceResultFailures(_ parent: URL, required: FSItem.Attribute) throws {
    // Each metadata role fails the production completeness check independently.
    need(!required.isEmpty, "actual link result has completeness requirements")
    for rejectedRole in 0..<2 {
        let f = try Fixture(parent, "namespace-incomplete-\(rejectedRole)"), m = try Mounted(f), v = m.volume, before = v.anchor
        var role = 0, constructed = false
        let sourcePin = (m.file as! StallionItem).pin!, parentPin = (m.root as! StallionItem).pin!
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSCreateLinkResult" {
                if role == rejectedRole { a.invalidateAllProperties() }; role += 1
            } }
            v.rejectResultForTesting = { _ in constructed = true; return false }
        }
        let result = namespaceLink(m)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && !constructed && role == rejectedRole + 1,
             "individual role completeness before constructor")
        need(anchorMatches(v.anchor,before) && v.diagnosticSnapshot().0.commits == 0 &&
             sameBytes(sourcePin,(m.file as! StallionItem).pin!) && sameBytes(parentPin,(m.root as! StallionItem).pin!), "incomplete link rollback and tokens")
        namespaceAbsent(m); m.close(); namespaceReopened(f,"new-name",inode:nil)
    }
    for mode in 0..<4 {
        let f = try Fixture(parent,"namespace-prepare-\(mode)"), m = try Mounted(f), v = m.volume, before = v.anchor
        var reached = false
        m.serial {
            if mode < 2 { v.rejectResultForTesting = { name in
                if name == "FSCreateLinkResult" { reached = true; if mode == 1 { m.resource.revoke() }; return mode == 0 }; return false
            } }
            else if mode == 2 { v.diagnosticBeforeCommit = { sfs_image_clear_read_cache(m.coreHandle); fault(7,1) } }
        }
        if mode == 3 { fault(1,1) }
        let result = namespaceLink(m)
        let expected = mode == 0 ? EIO : mode == 1 ? EACCES : mode == 2 ? ENOMEM : ENOSPC
        need(result.0 == nil && code(result.1) == Int(expected) && (mode >= 2 || reached) && anchorMatches(v.anchor,before), "prepared result/resource/allocation/append refusal")
        if mode >= 2 { need(hits() > 0, "real core fault reached") }
        fault(0,0)
        if mode < 3 { namespaceAbsent(m) }
        m.close(); namespaceReopened(f,"new-name",inode:nil)
    }
    // Real append-capacity exhaustion; at most 32 links in a 32-cell image.
    let capacityFixture = try Fixture(parent,"namespace-capacity",capacity:128 * 1024), capacityMount = try Mounted(capacityFixture)
    var acknowledged: [String] = [], exhausted = false
    for index in 0..<32 {
        let name = "capacity-\(index)", before = capacityMount.volume.anchor
        let result = namespaceLink(capacityMount,name:Data(name.utf8))
        if let error = result.1 {
            let first = capacityMount.volume.diagnosticSnapshot().2!
            need(result.0 == nil && code(error) == Int(ENOSPC) && first.result.status == SFS_LIMIT &&
                 first.result.limit_reason == SFS_LIMIT_APPEND_CAPACITY && anchorMatches(capacityMount.volume.anchor,before),
                 "real append capacity refusal retains last acknowledged anchor")
            namespaceAbsent(capacityMount,name); exhausted = true; break
        }
        need(result.0 != nil,"capacity case acknowledged result"); acknowledged.append(name)
    }
    need(exhausted,"bounded image reaches append capacity")
    capacityMount.close()
    for name in acknowledged { namespaceReopened(capacityFixture,name,inode:capacityFixture.id) }
    namespaceReopened(capacityFixture,"capacity-\(acknowledged.count)",inode:nil)
    for fence in [Int32(1), Int32(2)] {
        let f = try Fixture(parent,"namespace-fence-\(fence)"), m = try Mounted(f), v = m.volume, before = v.anchor
        fault(4,fence); let result = namespaceLink(m)
        need(result.0 == nil && code(result.1) == Int(ENOSPC) && hits() > 0, "namespace fence error")
        let failure = v.diagnosticSnapshot().2!
        need(failure.result.status == (fence == 1 ? SFS_IO : SFS_OUTCOME_UNKNOWN) &&
             failure.result.phase == (fence == 1 ? SFS_PHASE_RECORD_BARRIER : SFS_PHASE_COMMIT_BARRIER) &&
             failure.result.poisoned != 0 && anchorMatches(v.anchor,before), "primary fence disposition retained")
        fault(0,0); need(code(namespaceLink(m).1) == Int(ENOSPC), "sticky fence error")
        m.close()
        if fence == 1 { namespaceReopened(f,"new-name",inode:nil) }
        // Unknown publication is deliberately not described as a rolled-back alias.
    }
}

func namespaceDeliveryGates(_ parent: URL) throws {
    let f = try Fixture(parent,"namespace-queued"), m = try Mounted(f), v = m.volume, before = v.anchor
    let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), replies = DispatchGroup()
    var preflight = 0, cleared = false
    v.enqueue {
        v.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) }
        v.linkPreflightForTesting = { preflight += 1 }
        held.signal(); need(release.wait(timeout:.now()+20) == .success,"release namespace queue")
    }
    need(held.wait(timeout:.now()+20) == .success,"hold namespace queue")
    replies.enter(); v.writeCountForTesting(contents:Data([1]),to:m.file,at:0) { count,error in
        need(count == 0 && code(error) == Int(ENOMEM),"preceding preparation error")
        v.diagnosticBeforePrepare = nil; cleared = true; replies.leave()
    }
    let bytes = Data("queued-name".utf8), caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    replies.enter(); v.linkResultForTesting(m.file,name:FSFileName(data:bytes),directory:m.root,caller:caller) { result,error in
        need(cleared && result == nil && code(error) == Int(ENOMEM),"queued link returns first error after injection cleared"); replies.leave()
    }
    let charged = v.linkBudgetForTesting
    need(charged.0 == 2 && charged.1 == 2 * ReadOnlyLimits.callbackOverhead + 1 + bytes.count,"both callbacks charged before first failure")
    need(v.diagnosticSnapshot().0.callbacks == 1 && v.diagnosticSnapshot().0.resizes == 0,"namespace is not data/resize")
    release.signal(); need(replies.wait(timeout:.now()+20) == .success,"queued namespace callbacks finish")
    m.serial { need(preflight == 0,"queued error checked before namespace preflight") }
    let admissionHeld = DispatchSemaphore(value:0), admissionRelease = DispatchSemaphore(value:0)
    v.enqueue { admissionHeld.signal(); need(admissionRelease.wait(timeout:.now()+20) == .success,"release already-failed queue") }
    need(admissionHeld.wait(timeout:.now()+20) == .success,"hold queue for admission refusal")
    need(code(namespaceLink(m).1) == Int(ENOMEM),"already-latched error replies without entering held queue")
    let afterRefusal = v.linkBudgetForTesting
    need(afterRefusal.0 == 0 && afterRefusal.1 == 0,"admission returns any acquired name-byte ticket")
    admissionRelease.signal()
    m.serial { need(preflight == 0,"no namespace preflight after admission refusal") }
    need(anchorMatches(v.anchor,before) && v.diagnosticSnapshot().0.commits == 0,"no later preflight or commit")
    namespaceAbsent(m,"queued-name"); namespaceAbsent(m); m.close()
    namespaceReopened(f,"queued-name",inode:nil); need(f.contents() == Data("original".utf8),"queued failure reopened bytes")
    let fullFixture = try Fixture(parent,"namespace-saturation"), full = try Mounted(fullFixture)
    let entered = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), drained = DispatchGroup()
    full.volume.enqueue { entered.signal(); need(resume.wait(timeout:.now()+20) == .success,"release full namespace queue") }
    need(entered.wait(timeout:.now()+20) == .success,"hold full namespace queue")
    for _ in 0..<ReadOnlyLimits.callbacks {
        drained.enter(); full.volume.enqueue(retainedBytes:0,rejected:{ _ in need(false,"fill namespace callback budget") }) { drained.leave() }
    }
    let chargedBefore = full.volume.linkBudgetForTesting
    need(code(namespaceLink(full).1) == Int(EAGAIN),"namespace callback saturation refusal")
    let chargedAfter = full.volume.linkBudgetForTesting
    need(chargedBefore.0 == chargedAfter.0 && chargedBefore.1 == chargedAfter.1 && full.volume.diagnosticSnapshot().0.callbacks == 0,
         "saturation adds no ticket or data counter")
    resume.signal(); need(drained.wait(timeout:.now()+20) == .success,"drain namespace budget")
    namespaceAbsent(full); full.close(); namespaceReopened(fullFixture,"new-name",inode:nil)
}
#endif

#if STALLION_CONTEXT_HANDLERS
func creationAttributes(_ mode: UInt32 = 0o600) -> FSItem.SetAttributesRequest {
    let request = FSItem.SetAttributesRequest(); request.mode = mode; request.uid = geteuid(); request.gid = getegid(); return request
}
// Fresh real metadata fixtures, independent of the existing-file helper's operands.
final class CreationMount {
    let url: URL, volume: StallionVolume, resource: FSPathURLResource, coreHandle: OpaquePointer
    let root: FSItem
    var directory: FSItem?, returned: [FSItem] = []
    init(_ parent: URL, _ name: String, capacity: UInt64 = 1024 * 1024, directory: Bool = false,
         rootMode: UInt32 = 0o700, rootFlags: UInt32 = 0, rootOwner: uid_t = geteuid(), acl: Bool = false,
         writable: Bool = true, enable: Bool = true, limit: Int = 4) throws {
        fault(0,0); url = parent.appendingPathComponent(name, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        var h: OpaquePointer?, r = sfs_result(), initial = sfs_metadata_initial(), inode: UInt64 = 0
        initial.mode = UInt32(S_IFDIR) | rootMode; initial.uid = rootOwner; initial.gid = getegid(); initial.flags = rootFlags
        need(sfs_image_create_metadata_version(url.path,"image.sfs",capacity,6,&initial,&h,&r) == SFS_OK,"creation fixture")
        if directory || acl {
            need(sfs_image_begin(h,&r) == SFS_OK,"creation fixture begin")
            if directory {
                initial.mode = UInt32(S_IFDIR) | 0o700; initial.uid = geteuid(); initial.flags = 0
                need(sfs_image_add_metadata(h,1,"dir",3,SFS_DIRECTORY,&initial,&inode,&r) == SFS_OK,"existing creation parent")
            }
            if acl { need(sfs_image_set_xattr(h,1,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"creation parent ACL") }
            need(sfs_image_commit(h,&r) == SFS_OK,"creation fixture commit")
        }
        let identity = uuid(r)
        need(sfs_image_close(h,&r) == SFS_OK,"creation producer close")
        let status = writable ? sfs_image_open(url.path,"image.sfs",&h,&r) : sfs_image_open_readonly(url.path,"image.sfs",&h,&r)
        need(status == SFS_OK,"creation fixture open"); coreHandle = h!
        resource = FSPathURLResource(url:url,writable:writable)
        volume = StallionVolume(identity: fixtureFileSystemIdentity, admission:.forTesting(handle:h!,anchor:r,writable:writable),resource:resource,scope:false,queue:DispatchQueue(label:"sfs.create.test"),itemLimit:limit)
        let v = volume
        if writable && enable { try v.enableWriteDiagnostic(expectedUUID:identity) }
        let activation: (FSItem?,Error?) = wait { done in v.activate { done(($0,$1)) } }
        need(activation.1 == nil && activation.0 != nil,"create activation"); root = activation.0!
        let mounted: Error? = wait { v.mount(arguments:[],replyHandler:$0) }; need(mounted == nil,"create mount")
        if directory { self.directory = lookup("dir"); returned.append(self.directory!) }
    }
    func serial(_ body: @escaping () -> Void) { let _: Bool = wait { done in volume.enqueue { body(); done(true) } } }
    func lookup(_ name: String, parent: FSItem? = nil) -> FSItem {
        let found: (FSItem?,Error?) = wait { done in volume.lookupItem(named:FSFileName(string:name),inDirectory:parent ?? root) { done(($0,$2)) } }
        need(found.1 == nil && found.0 != nil,"created lookup error=\(code(found.1))"); return found.0!
    }
    func create(_ name: String = "new", request: FSItem.SetAttributesRequest? = nil, parent: FSItem? = nil,
                type: FSItem.ItemType = .file, caller: CallerIdentity? = nil) -> (FSCreateItemResult?,Error?,StallionItem?) {
        let a = request ?? creationAttributes(); var item: StallionItem?
        var prior: ((String,StallionItem?) throws -> Void)?
        serial {
            prior = self.volume.createStageForTesting
            self.volume.createStageForTesting = { stage,value in
                if stage == "inserted" { item = value }
                try prior?(stage,value)
            }
        }
        let result: (FSCreateItemResult?,Error?) = wait { done in volume.createResultForTesting(FSFileName(string:name),type:type,
            directory:parent ?? root,attributes:a,caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        serial { self.volume.createStageForTesting = prior }
        if result.0 != nil, let item { returned.append(item) }
        return (result.0,result.1,result.0 == nil ? nil : item)
    }
    func metadata(_ item: FSItem) -> sfs_metadata_entry {
        var m = sfs_metadata_entry()
        serial { var r = sfs_result(); need(sfs_image_stat_metadata(self.coreHandle,0,(item as! StallionItem).inode,&m,&r) == SFS_OK,"created metadata") }
        return m
    }
    func absent(_ name: String = "new") {
        serial { var entry = sfs_entry(), r = sfs_result(); let bytes = Data(name.utf8)
            need(bytes.withUnsafeBytes { sfs_image_lookup(self.coreHandle,0,1,$0.baseAddress,$0.count,&entry,&r) } == SFS_NOT_FOUND,"unpublished create absent")
        }
    }
    func state(_ count: Int, cap: Int = 4) {
        serial {
            let state = self.volume.createStateForTesting
            need(!state.pending && !state.quarantine && state.ticket == 0 && self.volume.activeItemCount() == count,"published/clean pending and map accounting")
            // Count the remaining real slots without trusting an adapter counter.
            var reservations: [sfs_pin] = [], r = sfs_result()
            for _ in 0..<(cap - count) { var pin = sfs_pin(); need(sfs_image_pin_reserve(self.coreHandle,&pin,&r) == SFS_OK,"expected free pin slot"); reservations.append(pin) }
            var extra = sfs_pin()
            need(sfs_image_pin_reserve(self.coreHandle,&extra,&r) == SFS_LIMIT && r.limit_reason == SFS_LIMIT_PIN_RESOURCES,"exact live pin count")
            for pin in reservations { need(sfs_image_pin_release(self.coreHandle,pin,&r) == SFS_OK,"release accounting probe reservation") }
        }
        let charge = volume.linkBudgetForTesting; need(charge.0 == 0 && charge.1 == 0,"create callback charge released")
    }
    func reclaim(_ item: FSItem) -> Error? { wait { volume.reclaimForTesting(item,eligible:true,replyHandler:$0) } }
    func close() {
        fault(0,0)
        let _: Bool = wait { done in volume.unmount { done(true) } }
        if volume.diagnosticWritable {
            for item in returned {
                var owned = false; serial { owned = self.volume.ownsForTesting(item) }
                if owned { _ = reclaim(item) } // A terminal transaction can make memory release BUSY.
            }
            let _: Error? = wait { volume.deactivate(options:[],replyHandler:$0) }
        }
        serial { need(self.volume.unload().consumed,"creation consume-close"); need(!self.volume.createStateForTesting.pending,"close clears quarantine") }
    }
    func reopened(_ name: String = "new", parent: UInt64 = 1, inode: UInt64?, bytes expectedBytes: Data? = nil) {
        fault(0,0); var h: OpaquePointer?, r = sfs_result(), entry = sfs_entry()
        need(sfs_image_open_readonly(url.path,"image.sfs",&h,&r) == SFS_OK,"creation reopen")
        let bytes = Data(name.utf8), status = bytes.withUnsafeBytes { sfs_image_lookup(h,0,parent,$0.baseAddress,$0.count,&entry,&r) }
        if let inode { need(status == SFS_OK && entry.inode == inode,"durable created identity") }
        else { need(status == SFS_NOT_FOUND,"reopened nonpublication") }
        if let expectedBytes, let inode {
            var bytes = Data(count:expectedBytes.count), count = 0
            need(bytes.withUnsafeMutableBytes { sfs_image_read(h,0,inode,0,$0.baseAddress,$0.count,&count,&r) } == SFS_OK && count == expectedBytes.count && bytes == expectedBytes,"reopened created data")
        }
        need(sfs_image_close(h,&r) == SFS_OK,"creation reopened close")
    }
}
struct InitialTimes {
    let access: timespec?, modification: timespec?, birth: timespec?
    init(_ request: FSItem.SetAttributesRequest) {
        access = request.isValid(.accessTime) ? request.accessTime : nil
        modification = request.isValid(.modifyTime) ? request.modifyTime : nil
        birth = request.isValid(.birthTime) ? request.birthTime : nil
    }
    var consumed: FSItem.Attribute {
        var value: FSItem.Attribute = []
        if access != nil { value.insert(.accessTime) }
        if modification != nil { value.insert(.modifyTime) }
        if birth != nil { value.insert(.birthTime) }
        return value
    }
    func check(_ child: sfs_metadata_entry) {
        for (actual,selected) in [(child.access,access),(child.modification,modification),(child.birth,birth)] {
            if let selected {
                need(actual.seconds == Int64(selected.tv_sec) && actual.nanoseconds == UInt32(selected.tv_nsec),"initial selected signed seconds and nanoseconds are exact")
            } else {
                need(actual.seconds == child.change.seconds && actual.nanoseconds == child.change.nanoseconds,"omitted initial time equals the child's creation sample")
            }
        }
    }
}
func timedCreationAttributes(_ mode: UInt32 = 0o600, selection: Int = 7, sample: Int = 0) -> FSItem.SetAttributesRequest {
    let a = creationAttributes(mode), seconds = [Int.min,-3,0,Int.max], nanos = [0,1,123_456_789,999_999_999]
    if selection & 1 != 0 { a.accessTime = timespec(tv_sec:seconds[sample % 4],tv_nsec:nanos[sample % 4]) }
    if selection & 2 != 0 { a.modifyTime = timespec(tv_sec:seconds[(sample+1) % 4],tv_nsec:nanos[(sample+1) % 4]) }
    if selection & 4 != 0 { a.birthTime = timespec(tv_sec:seconds[(sample+2) % 4],tv_nsec:nanos[(sample+2) % 4]) }
    return a
}
func creationParentTimes(_ original: sfs_metadata_entry, _ parent: sfs_metadata_entry, _ child: sfs_metadata_entry) {
    var expected = original; expected.modification = child.change; expected.change = child.change
    xattrMetadataUnchanged(expected,parent)
    need(parent.change.seconds == child.change.seconds && parent.change.nanoseconds == child.change.nanoseconds,
         "parent mtime/ctime share the creation sample, with parent access/birth and other metadata preserved")
}
func creationTimesReopened(_ m: CreationMount, _ inode: UInt64, _ expected: InitialTimes, _ parentBefore: sfs_metadata_entry, mode: UInt32, flags: UInt32 = 0) {
    var h: OpaquePointer?, r = sfs_result(), child = sfs_metadata_entry(), parent = sfs_metadata_entry()
    need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK,"initial times readonly reopen")
    need(sfs_image_stat_metadata(h,0,inode,&child,&r) == SFS_OK && sfs_image_stat_metadata(h,0,parentBefore.entry.inode,&parent,&r) == SFS_OK,"initial child and parent readonly metadata")
    expected.check(child); creationParentTimes(parentBefore,parent,child)
    let type = child.entry.kind == SFS_FILE ? S_IFREG : child.entry.kind == SFS_DIRECTORY ? S_IFDIR : S_IFLNK
    need(child.mode == UInt32(type) | (mode & 0o777) && child.uid == geteuid() && child.gid == getegid() && child.flags == flags && child.link_count == 1,"restored times preserve initial mode, IDs, flags and link count")
    need(sfs_image_close(h,&r) == SFS_OK,"initial times readonly close")
}
func createTimedKind(_ m: CreationMount, kind: Int, name: String = "new", request: FSItem.SetAttributesRequest,
                     parent: FSItem? = nil) -> (Bool,Error?,StallionItem?) {
    if kind == 2 {
        let result = createSymlink(m,FSFileName(string:"../missing/./target"),name:name,parent:parent,attributes:request)
        return (result.0 != nil,result.1,result.2)
    }
    let result = m.create(name,request:request,parent:parent,type:kind == 1 ? .directory : .file)
    return (result.0 != nil,result.1,result.2)
}
func initialTimeParentIdentity(_ parent: URL, kind: Int) throws {
    for scenario in 0..<6 {
        let m = try CreationMount(parent,"initial-time-parent-\(kind)-\(scenario)",directory:true), v = m.volume
        let directory = m.directory as! StallionItem, originalPin = directory.pin!, parentBefore = m.metadata(directory)
        let a = timedCreationAttributes(0), before = v.anchor
        var operand: FSItem = directory
        if scenario == 0 { operand = StallionItem(directory.inode) }
        if scenario == 1 { m.serial { directory.pin = nil } }
        if scenario == 2 { m.serial { directory.pin = sfs_pin() } }
        if scenario == 3 { m.serial { directory.pin = (m.root as! StallionItem).pin } }
        if scenario == 4 { need(m.reclaim(directory) == nil,"reclaim timed creation parent") }
        if scenario == 5 { let _: Bool = wait { done in v.unmount { done(true) } } }
        let result = createTimedKind(m,kind:kind,request:a,parent:operand)
        need(!result.0 && result.2 == nil && code(result.1) == Int(scenario == 3 ? EIO : scenario == 5 ? ENXIO : EINVAL) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"initial values cannot waive canonical full-pin or mounted-parent authority")
        if (1...3).contains(scenario) { m.serial { directory.pin = originalPin } }
        if scenario == 5 { need(wait { v.mount(arguments:[],replyHandler:$0) } == nil,"restore mounted state after timed refusal") }
        m.close(); m.reopened(parent:directory.inode,inode:nil); metadataReopened(m,directory.inode,parentBefore)
    }
    let m = try CreationMount(parent,"initial-time-detached-parent-\(kind)",directory:true), directory = m.directory as! StallionItem
    let removed: (FSRemoveItemResult?,Error?) = wait { done in m.volume.removeResultForTesting(directory,name:FSFileName(string:"dir"),directory:m.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(removed.0 != nil && removed.1 == nil,"detach real parent before timed creation")
    let a = timedCreationAttributes(), before = m.volume.anchor, originalRoot = m.metadata(m.root)
    let result = createTimedKind(m,kind:kind,request:a,parent:directory)
    need(!result.0 && result.2 == nil && code(result.1) == Int(ENOENT) && a.consumedAttributes.isEmpty && anchorMatches(before,m.volume.anchor),"timed creation cannot promote detached parent witness to namespace authority")
    m.close(); m.reopened("dir",inode:nil); metadataReopened(m,1,originalRoot)
}
func initialDirectoryStageFailures(_ parent: URL) throws {
    for stage in ["reserved","before-add","added","allocated","bound","inserted"] {
        let m = try CreationMount(parent,"initial-directory-stage-\(stage)"), v = m.volume, before = v.anchor, originalParent = m.metadata(m.root)
        weak var unreturned: StallionItem?
        m.serial { v.createStageForTesting = { point,item in if point == stage { unreturned = item; throw POSIXError(.ENOMEM) } } }
        let a = timedCreationAttributes(0o700), result = m.create(request:a,type:.directory), outcome = v.createOutcomeForTesting
        need(result.0 == nil && result.2 == nil && code(result.1) == Int(ENOMEM) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"timed directory stage failure does not acknowledge fields")
        need(outcome.releaseAttempted == (stage == "reserved") && outcome.discarded == (stage != "reserved") && !outcome.commitSucceeded && unreturned == nil,"timed directory stage retains exact reservation cleanup")
        m.state(1); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
}
func contextualInitialTimes(_ parent: URL, kind: Int) throws {
    let required = kind == 2 ? FSCreateSymlinkResult.requestedAttributes.wantedAttributes : FSCreateItemResult.requestedAttributes.wantedAttributes
    let resultName = kind == 2 ? "FSCreateSymlinkResult" : "FSCreateItemResult"
    for nested in [false,true] { for (sample,selection) in [1,2,4,7,0].enumerated() {
        let m = try CreationMount(parent,"initial-times-\(kind)-\(nested)-\(selection)",directory:nested), v = m.volume
        let directory = nested ? m.directory! : m.root, originalParent = m.metadata(directory)
        let a = timedCreationAttributes(sample % 2 == 0 ? 0 : 0o500,selection:selection,sample:sample), expected = InitialTimes(a)
        a.flags = 0; if kind != 2 { a.size = 0 }
        var snapshots: [FSItem.Attributes] = [], constructors = 0
        m.serial {
            v.preparedAttributesForTesting = { name,value in if name == resultName { need(a.consumedAttributes.isEmpty,"initial fields unconsumed during role preparation"); snapshots.append(value) } }
            v.rejectResultForTesting = { name in if name == resultName { need(a.consumedAttributes.isEmpty && snapshots.count == 2,"two complete roles before initial timestamp commit"); constructors += 1 }; return false }
            v.diagnosticBeforeCommit = { need(a.consumedAttributes.isEmpty,"initial times unconsumed before commit") }
        }
        let result = createTimedKind(m,kind:kind,request:a,parent:directory)
        need(result.0 && result.1 == nil && result.2 != nil && constructors == 1 && snapshots.count == 2 && snapshots[0] !== snapshots[1],"real timed creation constructor and distinct complete roles")
        let consumed: FSItem.Attribute = [.mode,.uid,.gid,.flags]
        need(a.consumedAttributes == consumed.union(expected.consumed).union(kind == 2 ? [] : [.size]),"exact selected creation fields consumed only after verified commit")
        let item = result.2!, child = m.metadata(item), updatedParent = m.metadata(directory), retained = snapshots
        expected.check(child); creationParentTimes(originalParent,updatedParent,child)
        need(child.mode & 0o777 == a.mode && child.entry.size == (kind == 2 ? UInt64("../missing/./target".utf8.count) : 0),"restrictive child mode and existing zero-size/target-size semantics")
        checkPreparedAttributes(retained[0],child,required:required); checkPreparedAttributes(retained[1],updatedParent,required:required)
        if kind == 2 { m.serial { symlinkBytes(m.coreHandle,item.inode,Data("../missing/./target".utf8)) } }
        // Reuse the same mount, then verify retained snapshots have not changed.
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil }
        let next = createTimedKind(m,kind:kind,name:"next",request:timedCreationAttributes(0o700,sample:sample+1),parent:directory)
        need(next.0 && next.1 == nil,"consecutive timed creation on same parent")
        checkPreparedAttributes(retained[0],child,required:required); checkPreparedAttributes(retained[1],updatedParent,required:required)
        let finalParent = m.metadata(directory)
        m.close(); m.reopened(parent:originalParent.entry.inode,inode:item.inode)
        metadataReopened(m,item.inode,child); metadataReopened(m,originalParent.entry.inode,finalParent)
        if kind == 2 { symlinkReopened(m,parent:originalParent.entry.inode,inode:item.inode,target:Data("../missing/./target".utf8)) }
    } }
    try initialTimeParentIdentity(parent,kind:kind)
    try initialTimeRefusals(parent,kind:kind)
    try initialTimeQueuedCapture(parent,kind:kind)
}
func initialTimeRefusals(_ parent: URL, kind: Int) throws {
    let m = try CreationMount(parent,"initial-time-refusals-\(kind)"), v = m.volume, before = v.anchor, originalParent = m.metadata(m.root)
    var reserved = false
    m.serial { v.createStageForTesting = { stage,_ in if stage == "reserved" { reserved = true } } }
    for field in 0..<3 { for nanos in [-2,-1,1_000_000_000,Int.max] {
        let a = timedCreationAttributes(), invalid = timespec(tv_sec:-3,tv_nsec:nanos)
        if field == 0 { a.accessTime = invalid }; if field == 1 { a.modifyTime = invalid }; if field == 2 { a.birthTime = invalid }
        let result = createTimedKind(m,kind:kind,request:a)
        need(!result.0 && result.2 == nil && code(result.1) == Int(EINVAL) && a.consumedAttributes.isEmpty,"invalid concrete initial time atomically refuses all fields before reserve")
    } }
    let unsupported: [(FSItem.SetAttributesRequest)->Void] = [
        {$0.type = .file},{$0.linkCount = 1},{$0.allocSize = 0},{$0.fileID = FSItem.Identifier(rawValue:3)!},
        {$0.parentID = FSItem.Identifier(rawValue:2)!},{$0.changeTime = timespec(tv_sec:1,tv_nsec:0)},
        {$0.backupTime = timespec(tv_sec:1,tv_nsec:0)},{$0.addedTime = timespec(tv_sec:1,tv_nsec:0)},{$0.flags = UInt32(UF_IMMUTABLE)},{$0.size = 1}]
    for set in unsupported {
        let a = timedCreationAttributes(); set(a); let result = createTimedKind(m,kind:kind,request:a)
        need(!result.0 && result.2 == nil && code(result.1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"supported initial times do not partially acknowledge mixed unsupported fields")
    }
    for field in [FSItem.Attribute.supportsLimitedXAttrs,.inhibitKernelOffloadedIO] {
        let a = timedCreationAttributes()
        if field == .supportsLimitedXAttrs { a.supportsLimitedXAttrs = true } else { a.inhibitKernelOffloadedIO = true }
        if a.isValid(field) {
            let result = createTimedKind(m,kind:kind,request:a)
            need(!result.0 && result.2 == nil && code(result.1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"constructible capability hints remain unsupported with initial times")
        }
    }
    if kind == 2 {
        let a = timedCreationAttributes(); a.size = 0
        need(code(createTimedKind(m,kind:kind,request:a).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"times cannot waive explicit zero symlink-size refusal")
    }
    need(!reserved && anchorMatches(before,v.anchor) && v.diagnosticSnapshot().0.commits == 0,"invalid/mixed timestamps leave zero reservations and commits")
    m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
}
func initialTimeQueuedCapture(_ parent: URL, kind: Int) throws {
    for revoked in [false,true] {
        let m = try CreationMount(parent,"initial-time-capture-\(kind)-\(revoked)"), v = m.volume, originalParent = m.metadata(m.root), before = v.anchor
        let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), finished = DispatchSemaphore(value:0)
        let a = timedCreationAttributes(0,selection:5), expected = InitialTimes(a), caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
        var item: StallionItem?, returned = false
        m.serial { v.createStageForTesting = { stage,value in if stage == "inserted" { item = value } } }
        v.enqueue { held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume captured initial times") }
        need(held.wait(timeout:.now()+20) == .success,"hold initial-time delivery queue")
        if kind == 2 {
            v.symlinkResultForTesting(FSFileName(string:"new"),directory:m.root,attributes:a,linkContents:FSFileName(string:"../target"),caller:caller) { result,error in
                returned = result != nil; need(revoked ? result == nil && code(error) == Int(EACCES) : result != nil && error == nil,"queued timed symlink delivery disposition"); finished.signal()
            }
        } else {
            v.createResultForTesting(FSFileName(string:"new"),type:kind == 1 ? .directory : .file,directory:m.root,attributes:a,caller:caller) { result,error in
                returned = result != nil; need(revoked ? result == nil && code(error) == Int(EACCES) : result != nil && error == nil,"queued timed item delivery disposition"); finished.signal()
            }
        }
        // The callback has captured scalars already. Later object changes are not new input.
        a.accessTime = timespec(tv_sec:44,tv_nsec:-1); a.modifyTime = timespec(tv_sec:45,tv_nsec:1); a.birthTime = timespec(tv_sec:46,tv_nsec:2); a.mode = 0o777
        if revoked { m.resource.revoke() }
        resume.signal(); need(finished.wait(timeout:.now()+20) == .success,"captured timestamp callback finishes")
        if revoked {
            need(!returned && item == nil && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"revocation before reservation cannot consume captured times")
            m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
        } else {
            let baseFields: FSItem.Attribute = [.mode,.uid,.gid]
            need(returned && item != nil && a.consumedAttributes == baseFields.union(expected.consumed),"captured supported fields alone consumed")
            m.returned.append(item!); let child = m.metadata(item!), updatedParent = m.metadata(m.root)
            expected.check(child); need(child.mode & 0o777 == 0,"captured restrictive mode remains unchanged")
            creationParentTimes(originalParent,updatedParent,child)
            m.close(); creationTimesReopened(m,item!.inode,expected,originalParent,mode:0)
            if kind == 2 { symlinkReopened(m,inode:item!.inode,target:Data("../target".utf8)) }
        }
    }
}
func contextualCreates(_ parent: URL) throws {
    try contextualInitialTimes(parent,kind:0)
    let required = FSCreateItemResult.requestedAttributes.wantedAttributes
#if STALLION_RESULT_MASK_TRACE
    let raw = UInt(bitPattern:required.rawValue)
    resultMaskTrace("FSCreateItemResult original=0x\(String(raw,radix:16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff),radix:16)) explicit=0x0")
#endif
    let m = try CreationMount(parent,"create-reuse",directory:true), v = m.volume
    m.state(2)
    var snapshots: [FSItem.Attributes] = [], committed = false, constructors = 0
    m.serial {
        v.createStageForTesting = { stage,item in if stage == "inserted" {
            need(item != nil && v.createVisibilityForTesting(item!),"pending item hidden from both canonical return paths")
            do {
                try v.linkAccessForTesting(item!, access: .readAttributes, caller: CallerIdentity(uid: 0, gid: 0))
                need(false, "privileged pending item escaped identity guard")
            } catch { need(code(error) == Int(EINVAL), "pending item denies privileged metadata before policy") }

        } }
        v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { need(!committed,"create snapshot precommit"); snapshots.append(a) } }
        v.rejectResultForTesting = { name in if name == "FSCreateItemResult" { need(snapshots.count == 2 && !committed,"real create constructor precommit"); constructors += 1 }; return false }
        v.diagnosticBeforeCommit = { committed = true }
    }
    let a = creationAttributes(); a.size = 0; a.flags = 0
    let first = m.create("first",request:a)
    need(first.0 != nil && first.1 == nil && first.2 != nil,"actual create result error=\(code(first.1)) item=\(first.2 != nil) roles=\(snapshots.count) constructors=\(constructors) commitAttempted=\(v.createOutcomeForTesting.commitAttempted) committed=\(v.createOutcomeForTesting.commitSucceeded)")
    need(a.consumedAttributes == [.mode,.uid,.gid,.size,.flags] && constructors == 1,"exact successful creation consumption")
    let firstItem = first.2!, firstPin = firstItem.pin!, firstMetadata = m.metadata(firstItem), firstParent = m.metadata(m.root), retained = snapshots
    checkPreparedAttributes(retained[0],firstMetadata,required:required); checkPreparedAttributes(retained[1],firstParent,required:required)
    need(firstMetadata.mode == UInt32(S_IFREG) | 0o600 && firstMetadata.entry.size == 0 && firstMetadata.link_count == 1 && firstMetadata.uid == geteuid() && firstMetadata.gid == getegid() && firstMetadata.flags == 0,"truthful empty child")
    m.state(3)
    m.serial { v.diagnosticBeforeCommit = nil; v.rejectResultForTesting = nil; v.preparedAttributesForTesting = nil }
    let linked: (FSCreateLinkResult?,Error?) = wait { done in v.linkResultForTesting(firstItem,name:FSFileName(string:"first-alias"),directory:m.root,
        caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(linked.0 != nil && linked.1 == nil && m.lookup("first-alias") === firstItem,"first alias remains canonical")
    let written: (Int,Error?) = wait { done in v.writeCountForTesting(contents:Data("created".utf8),to:firstItem,at:0) { done(($0,$1)) } }
    need(written.0 == 7 && written.1 == nil,"new item uses existing write path")
    let resize = FSItem.SetAttributesRequest(); resize.size = 9
    let resized: (FSItem.Attributes?,Error?) = wait { done in v.setAttributesValueForTesting(resize,on:firstItem,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(resized.0 != nil && resized.1 == nil && resize.consumedAttributes == [.size],"new item uses existing resize path")
    snapshots = []
    m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { snapshots.append(a) } } }
    let b = creationAttributes(UInt32(S_IFREG) | 0o640), second = m.create("second",request:b,parent:m.directory)
    need(second.0 != nil && second.1 == nil && second.2 != nil && b.consumedAttributes == [.mode,.uid,.gid],"second same-mount create error=\(code(second.1))")
    let secondItem = second.2!, secondID = secondItem.inode, secondPin = secondItem.pin!, parentID = (m.directory as! StallionItem).inode
    need(secondItem !== firstItem && secondID != firstItem.inode && m.metadata(secondItem).mode == UInt32(S_IFREG) | 0o640,"distinct real created identity and normalized full mode")
    checkPreparedAttributes(snapshots[0],m.metadata(secondItem),required:required); checkPreparedAttributes(snapshots[1],m.metadata(m.directory!),required:required)
    m.state(4)
    let fullAnchor = v.anchor, full = m.create("full")
    need(full.0 == nil && code(full.1) == Int(ENFILE) && anchorMatches(fullAnchor,v.anchor),"create item capacity preflight")
    m.state(4); need(m.reclaim(secondItem) == nil,"reclaim second created item"); m.state(3)
    snapshots = []
    let third = m.create("third",parent:m.directory)
    need(third.0 != nil && third.1 == nil && third.2 != nil,"third same-mount create error=\(code(third.1))")
    let thirdItem = third.2!
    need(thirdItem !== firstItem && thirdItem !== secondItem && thirdItem.inode != firstItem.inode && thirdItem.inode != secondID && thirdItem.pin!.slot == secondPin.slot && thirdItem.pin!.incarnation > secondPin.incarnation,"reclaim reuses only the slot with a fresh token and distinct inode/object")
    checkPreparedAttributes(snapshots[0],m.metadata(thirdItem),required:required); checkPreparedAttributes(snapshots[1],m.metadata(m.directory!),required:required)
    m.state(4)
    need(m.lookup("first") === firstItem && m.lookup("first-alias") === firstItem && sameBytes(firstPin,firstItem.pin!),"first aliases survive consecutive creates/reclaim")
    m.serial { need((try! v.diagnosticReadForTesting(firstItem,length:9)) == Data("created".utf8) + Data([0,0]),"first bytes survive creation state reuse") }
    checkPreparedAttributes(retained[0],firstMetadata,required:required); checkPreparedAttributes(retained[1],firstParent,required:required)
    withExtendedLifetime(first.0) {}
    m.close(); m.reopened("first",inode:firstItem.inode,bytes:Data("created".utf8) + Data([0,0])); m.reopened("first-alias",inode:firstItem.inode)
    m.reopened("second",parent:parentID,inode:secondID); m.reopened("third",parent:parentID,inode:thirdItem.inode)
    try creationRefusals(parent)
    try creationFailures(parent,required:required)
    try creationDelivery(parent)
}
func creationRefusals(_ parent: URL) throws {
    let m = try CreationMount(parent,"create-refusals"), v = m.volume, before = v.anchor
    let unsupported: [(FSItem.Attribute,(FSItem.SetAttributesRequest)->Void)] = [
        (.type,{$0.type = .file}),(.linkCount,{$0.linkCount = 1}),(.allocSize,{$0.allocSize = 0}),
        (.fileID,{$0.fileID = FSItem.Identifier(rawValue:3)!}),(.parentID,{$0.parentID = FSItem.Identifier(rawValue:2)!}),
        (.changeTime,{$0.changeTime = timespec(tv_sec:1,tv_nsec:0)}),
        (.backupTime,{$0.backupTime = timespec(tv_sec:1,tv_nsec:0)}),(.addedTime,{$0.addedTime = timespec(tv_sec:1,tv_nsec:0)})]
    for (field,set) in unsupported {
        let a = timedCreationAttributes(); set(a); need(a.isValid(field),"construct explicit unsupported creation field")
        let result = m.create(request:a)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"atomic unsupported creation request")
    }
    for missing in 0..<3 {
        let a = FSItem.SetAttributesRequest(); if missing != 0 { a.mode = 0o600 }; if missing != 1 { a.uid = geteuid() }; if missing != 2 { a.gid = getegid() }
        need(code(m.create(request:a).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"missing required creation field")
    }
    for (mode,expected) in [(UInt32(0o4600),ENOTSUP),(UInt32(S_IFDIR) | 0o700,EINVAL),(UInt32(1)<<31,ENOTSUP)] {
        need(code(m.create(request:timedCreationAttributes(mode)).1) == Int(expected),"unsupported/conflicting creation mode")
    }
    for field in [FSItem.Attribute.flags,.size,.uid,.gid] {
        let a = timedCreationAttributes()
        if field == .flags { a.flags = UInt32(UF_IMMUTABLE) }; if field == .size { a.size = 1 }; if field == .uid { a.uid = geteuid() + 1 }; if field == .gid { a.gid = getegid() + 1 }
        need(code(m.create(request:a).1) == Int(field == .uid || field == .gid ? EACCES : ENOTSUP) && a.consumedAttributes.isEmpty,"unsupported value without mutation")
    }
    for type in [FSItem.ItemType.symlink] { need(code(m.create(type:type).1) == Int(ENOTSUP),"other creation types refused") }
    for name in ["", ".", "..", "bad/name", String(repeating:"n",count:256)] {
        need(code(m.create(name).1) == Int(name.utf8.count > 255 ? ENAMETOOLONG : EINVAL),"invalid create component")
    }
    for caller in [CallerIdentity(uid:-1,gid:Int(getegid())),CallerIdentity(uid:Int(geteuid()),gid:-1),CallerIdentity(uid:Int(geteuid()) + 1,gid:Int(getegid()))] {
        need(code(m.create(caller:caller).1) == Int(EACCES),"actual caller value admission")
    }
    need(anchorMatches(v.anchor,before),"all attribute refusals precede mutation"); m.state(1); m.absent()
    let created = m.create("exists"), acknowledged = v.anchor
    need(created.0 != nil && created.1 == nil,"valid create after preflight refusals")
    need(code(m.create("exists").1) == Int(EEXIST) && anchorMatches(acknowledged,v.anchor),"EEXIST before reservation/begin")
    need(code(m.create(parent:created.2!).1) == Int(ENOTDIR),"non-directory parent")
    need(code(m.create(parent:StallionItem(1)).1) == Int(EINVAL),"foreign canonical parent")
    need(m.reclaim(created.2!) == nil && code(m.create(parent:created.2!).1) == Int(EINVAL),"reclaimed parent identity refused")
    m.state(1); m.close(); m.reopened(inode:nil); m.reopened("exists",inode:created.2!.inode)
    for spec in 0..<7 {
        let policy = try CreationMount(parent,"create-policy-\(spec)",rootMode:spec == 0 ? 0o500 : spec == 1 ? 0o1700 : 0o700,
            rootFlags:spec == 2 ? 1 : 0,rootOwner:spec == 3 ? geteuid() + 1 : geteuid(),acl:spec == 4,
            writable:spec != 5,enable:spec != 6)
        if spec == 2 {
            let created = policy.create(request:timedCreationAttributes())
            need(created.2 != nil && created.1 == nil,"create in supported flagged parent")
            policy.close(); policy.reopened(inode:created.2!.inode); continue
        }
        let error = policy.create(request:timedCreationAttributes()).1
        need(code(error) == Int(spec == 2 || spec == 4 ? ENOTSUP : spec >= 5 ? EROFS : EACCES),"parent policy/write gate")
        policy.close(); policy.reopened(inode:nil)
    }
    let revoked = try CreationMount(parent,"create-revoked"), revokedAnchor = revoked.volume.anchor
    revoked.resource.revoke()
    need(code(revoked.create(request:timedCreationAttributes()).1) == Int(EACCES) && anchorMatches(revokedAnchor,revoked.volume.anchor),"revocation before create reservation")
    revoked.close(); revoked.reopened(inode:nil)
    let readonly = try CreationMount(parent,"create-read-mode")
    let result = readonly.create(request:timedCreationAttributes(0o400))
    need(result.0 != nil && result.1 == nil && result.2 != nil,"initial read-only mode is honored")
    let written: (Int,Error?) = wait { done in readonly.volume.writeCountForTesting(contents:Data([1]),to:result.2!,at:0) { done(($0,$1)) } }
    need(written.0 == 0 && code(written.1) == Int(EACCES),"new file owner write permission enforced"); readonly.close(); readonly.reopened(inode:result.2!.inode)
}
func creationFailures(_ parent: URL, required: FSItem.Attribute) throws {
    for stage in ["reserved","before-add","added","allocated","bound","inserted"] {
        let m = try CreationMount(parent,"create-stage-\(stage)"), v = m.volume, before = v.anchor
        let originalParent = m.metadata(m.root)
        weak var unreturned: StallionItem?
        m.serial { v.createStageForTesting = { point,item in if point == stage { unreturned = item; throw POSIXError(.ENOMEM) } } }
        let a = timedCreationAttributes(); a.flags = supportedBSDFlags; let result = m.create(request:a)
        need(result.0 == nil && code(result.1) == Int(ENOMEM) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"creation stage rollback \(stage)")
        let outcome = v.createOutcomeForTesting
        need(outcome.releaseAttempted == (stage == "reserved") && outcome.discarded == (stage != "reserved") && !outcome.commitSucceeded,"stage-specific pin cleanup")
        m.serial { need(unreturned == nil,"unreturned failed item not retained") }
        m.state(1); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
    need(!required.isEmpty,"actual creation result requirements")
    for role in 0..<2 {
        let m = try CreationMount(parent,"create-incomplete-\(role)"), v = m.volume; var seen = 0, constructed = false
        let originalParent = m.metadata(m.root)
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { if seen == role { a.invalidateAllProperties() }; seen += 1 } }
            v.rejectResultForTesting = { _ in constructed = true; return false }
        }
        let a = timedCreationAttributes(); a.flags = supportedBSDFlags; let result = m.create(request:a)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && seen == role + 1 && !constructed && a.consumedAttributes.isEmpty,"each role completeness before actual constructor")
        m.state(1); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
    for scenario in 0..<7 {
        let m = try CreationMount(parent,"create-failure-\(scenario)"), v = m.volume, before = v.anchor; var constructor = false
        let originalParent = m.metadata(m.root)
        m.serial {
            if scenario == 0 { v.rejectResultForTesting = { name in if name == "FSCreateItemResult" { constructor = true; return true }; return false } }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 2 { v.diagnosticBeforeCommit = { sfs_image_clear_read_cache(m.coreHandle); fault(7,1) } }
            if scenario == 6 { v.createCommitReceiptForTesting = { $0.fence_succeeded = 0 } }
        }
        if scenario == 3 { fault(1,1) }; if scenario == 4 || scenario == 5 { fault(4,Int32(scenario - 3)) }
        let a = timedCreationAttributes(); a.flags = supportedBSDFlags; let result = m.create(request:a), outcome = v.createOutcomeForTesting
        let expected = scenario == 1 ? EACCES : scenario == 2 ? ENOMEM : (3...5).contains(scenario) ? ENOSPC : EIO
        need(result.0 == nil && code(result.1) == Int(expected) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"create failure scenario \(scenario) actual=\(code(result.1))")
        if scenario == 0 { need(constructor,"real failable constructor exercised before rejection") }
        if (2...5).contains(scenario) { need(hits() > 0,"actual core fault reached") }
        if scenario == 6 {
            need(outcome.commitSucceeded && outcome.commit.status == SFS_OK && outcome.commit.fence_succeeded == 3 && !outcome.abortAttempted && outcome.releaseAttempted && outcome.release.status == SFS_OK && v.diagnosticSnapshot().0.commitSuccess == 1,"promoted pin release and actual fence accounting after rejected successful receipt")
        } else { need(outcome.discarded && !outcome.releaseAttempted && !outcome.commitSucceeded,"discarded reservation never released again") }
        if scenario == 4 { need(outcome.original.status == SFS_IO && outcome.original.fence_attempted == 1,"first fence known failure receipt") }
        if scenario == 5 { need(outcome.original.status == SFS_OUTCOME_UNKNOWN && outcome.original.fence_attempted == 3,"unknown publication receipt preserved") }
        fault(0,0)
        if scenario < 3 { m.state(1); m.absent() }
        let token = v.createTokenForTesting!
        if scenario == 6 { m.serial { var r = sfs_result(), value = sfs_pin_stat(); need(sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"promoted never-returned token was already released") } }
        m.close()
        if scenario == 6 { m.reopened(inode:2); creationTimesReopened(m,2,InitialTimes(a),originalParent,mode:a.mode,flags:a.flags) }
        else if scenario != 5 { m.reopened(inode:nil); metadataReopened(m,1,originalParent) } // Unknown publication is never called absence.
    }
    for capacity in [UInt64(16384),UInt64(20480)] {
        let m = try CreationMount(parent,"create-limit-\(capacity)",capacity:capacity,limit:2), v = m.volume
        let originalParent = m.metadata(m.root)
        m.serial { var info = sfs_image_information(), r = sfs_result()
            need(sfs_image_get_information(m.coreHandle,&info,&r) == SFS_OK && r.committed_end == 16384 && info.append_headroom == capacity - 16384,"real root-only capacity setup")
        }
        let a = timedCreationAttributes(); a.flags = supportedBSDFlags; let result = m.create(request:a), outcome = v.createOutcomeForTesting
        need(result.0 == nil && code(result.1) == Int(ENOSPC) && outcome.original.status == SFS_LIMIT && a.consumedAttributes.isEmpty,"actual append limit")
        need(outcome.beginAttempted && outcome.beginSucceeded == (capacity == 20480) && outcome.discarded == (capacity == 20480) && outcome.releaseAttempted == (capacity == 16384),"begin LIMIT retains versus mutation LIMIT discards")
        m.state(1,cap:2); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
    let fatal = try CreationMount(parent,"create-begin-discard"), path = fatal.url.appendingPathComponent("image.sfs").path
    fatal.serial { fatal.volume.createStageForTesting = { stage,_ in if stage == "reserved" { need(chmod(path,0o400) == 0,"owned fixture identity failure setup") } } }
    let failed = fatal.create(request:timedCreationAttributes()), outcome = fatal.volume.createOutcomeForTesting
    need(chmod(path,0o600) == 0,"restore owned fixture mode")
    need(failed.0 == nil && code(failed.1) == Int(EINVAL) && outcome.beginAttempted && !outcome.beginSucceeded && outcome.discarded && !outcome.releaseAttempted,"begin read failure discards live reservation")
    fatal.close(); fatal.reopened(inode:nil)
    let exhausted = try CreationMount(parent,"create-pin-exhaustion"), e = exhausted.volume
    var heldPins: [sfs_pin] = []
    exhausted.serial { var r = sfs_result(); for _ in 0..<3 { var pin = sfs_pin(); need(sfs_image_pin_reserve(exhausted.coreHandle,&pin,&r) == SFS_OK,"occupy actual core slots"); heldPins.append(pin) } }
    need(code(exhausted.create(request:timedCreationAttributes()).1) == Int(ENFILE) && !e.createOutcomeForTesting.beginAttempted && !e.createOutcomeForTesting.releaseAttempted,"core pin failure with free adapter capacity")
    exhausted.serial { var r = sfs_result(); for pin in heldPins { need(sfs_image_pin_release(exhausted.coreHandle,pin,&r) == SFS_OK,"release separately owned reservations") } }
    exhausted.state(1); exhausted.close(); exhausted.reopened(inode:nil)
    let quarantine = try CreationMount(parent,"create-release-quarantine"), q = quarantine.volume
    var releases = 0
    quarantine.serial {
        q.createStageForTesting = { stage,_ in if stage == "reserved" { throw POSIXError(.ENOMEM) } }
        q.createReleaseForTesting = { _,_,r in releases += 1; r.status = SFS_BUSY; return SFS_BUSY }
    }
    need(code(quarantine.create(request:timedCreationAttributes()).1) == Int(ENOMEM),"primary error survives synthetic release BUSY")
    quarantine.serial { let state = q.createStateForTesting; need(state.pending && state.quarantine && state.ticket == 1 && q.activeItemCount() == 1 && releases == 1,"bounded token-only release quarantine") }
    need(code(quarantine.create("later",request:timedCreationAttributes()).1) == Int(ENOMEM) && releases == 1,"no automatic retry after quarantine")
    quarantine.close(); quarantine.reopened(inode:nil)
}
func creationDelivery(_ parent: URL) throws {
    let saturated = try CreationMount(parent,"create-saturation"), enteredFull = DispatchSemaphore(value:0), resumeFull = DispatchSemaphore(value:0), drained = DispatchGroup()
    saturated.volume.enqueue { enteredFull.signal(); need(resumeFull.wait(timeout:.now()+20) == .success,"resume saturated creation queue") }
    need(enteredFull.wait(timeout:.now()+20) == .success,"hold saturated creation queue")
    for _ in 0..<ReadOnlyLimits.callbacks { drained.enter(); saturated.volume.enqueue(rejected:{ _ in need(false,"fill creation budget") }) { drained.leave() } }
    let refused: (FSCreateItemResult?,Error?) = wait { done in saturated.volume.createResultForTesting(FSFileName(string:"new"),directory:saturated.root,attributes:timedCreationAttributes(),caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(refused.0 == nil && code(refused.1) == Int(EAGAIN) && saturated.volume.linkBudgetForTesting.0 == ReadOnlyLimits.callbacks,"saturated create admission adds no ticket")
    resumeFull.signal(); need(drained.wait(timeout:.now()+20) == .success,"drain saturation")
    saturated.state(1); saturated.close(); saturated.reopened(inode:nil)
    for quarantine in [false,true] {
        let m = try CreationMount(parent,"create-queued-\(quarantine)",directory:quarantine), v = m.volume, before = v.anchor
        let entered = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
        let originalParent = m.metadata(m.root)
        var preflights = 0, cleared = false
        weak var unreturned: StallionItem?
        v.enqueue {
            v.createStageForTesting = { stage,item in if stage == "preflight" { preflights += 1 }; if stage == "inserted" { unreturned = item; throw POSIXError(.ENOMEM) } }
            if quarantine { v.createAbortForTesting = { _,r in r.status = SFS_IO; r.transaction_active = 1; r.system_errno = EIO; return SFS_IO } }
            entered.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume create queue")
        }
        need(entered.wait(timeout:.now()+20) == .success,"hold create queue")
        let first = timedCreationAttributes(), next = timedCreationAttributes(), caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
        replies.enter(); v.createResultForTesting(FSFileName(string:"first"),directory:m.root,attributes:first,caller:caller) { result,error in
            need(result == nil && code(error) == Int(ENOMEM),"first create primary failure")
            v.createStageForTesting = nil; v.createAbortForTesting = nil; cleared = true; replies.leave()
        }
        replies.enter(); v.createResultForTesting(FSFileName(string:"next"),directory:m.root,attributes:next,caller:caller) { result,error in
            need(cleared && result == nil && code(error) == Int(ENOMEM),"queued create preserves earlier error after injection cleared"); replies.leave()
        }
        let charged = v.linkBudgetForTesting
        need(charged.0 == 2 && charged.1 == 2 * ReadOnlyLimits.callbackOverhead + 9,"both create callbacks admitted before failure")
        resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"drain create replies")
        m.serial {
            let state = v.createStateForTesting
            need(preflights == 1 && first.consumedAttributes.isEmpty && next.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"queued guard before second reservation/begin")
            need(state.pending == quarantine && state.quarantine == quarantine && state.ticket == (quarantine ? 1 : 0) && v.activeItemCount() == (quarantine ? 2 : 1) && unreturned == nil,"no unpublished object retention or double ticket")
            if quarantine { need(v.createOutcomeForTesting.cleanup.status == SFS_IO && !v.createOutcomeForTesting.discarded,"synthetic unresolved abort evidence retained") }
        }
        let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0)
        v.enqueue { held.signal(); need(release.wait(timeout:.now()+20) == .success,"release failed create queue") }
        need(held.wait(timeout:.now()+20) == .success,"hold already failed queue")
        let refused: (FSCreateItemResult?,Error?) = wait { done in v.createResultForTesting(FSFileName(string:"again"),directory:m.root,attributes:timedCreationAttributes(),caller:caller) { done(($0,$1)) } }
        need(refused.0 == nil && code(refused.1) == Int(ENOMEM) && v.linkBudgetForTesting.0 == 0 && v.linkBudgetForTesting.1 == 0,"admission returns charge without entering held queue")
        release.signal(); m.serial {}
        if !quarantine { m.state(1); m.absent("first"); m.absent("next") }
        else {
            need(v.diagnosticSnapshot().2?.code == Int(ENOMEM),"secondary abort error does not replace primary delivery failure")
            let _: Bool = wait { done in v.unmount { done(true) } }
            let _: Error? = wait { v.deactivate(options:[],replyHandler:$0) }
            m.serial { need(!v.unload().consumed && v.activeItemCount() == 2,"quarantine cannot close beneath returned parent") }
            need(code(m.reclaim(m.directory!)) == Int(EBUSY),"actual transaction blocks SDK-reclaimed parent pin release")
            m.serial { need(!v.ownsForTesting(m.directory!) && v.activeItemCount() == 1,"BUSY release never resurrects reclaimed item") }
        }
        m.close(); m.reopened("first",inode:nil); m.reopened("next",inode:nil)
        if !quarantine { metadataReopened(m,1,originalParent) }
    }
}
#endif

#if STALLION_CONTEXT_HANDLERS
func removal(_ m: Mounted, _ item: FSItem? = nil, name: Data = Data("file".utf8), directory: FSItem? = nil,
             caller: CallerIdentity? = nil) -> (FSRemoveItemResult?,Error?) {
    wait { done in m.volume.removeResultForTesting(item ?? m.file,name:FSFileName(data:name),directory:directory ?? m.root,
        caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
}
func removalState(_ m: Mounted, count: Int = 3) {
    m.serial {
        let state = m.volume.createStateForTesting
        need(!state.pending && !state.quarantine && state.ticket == 0 && m.volume.activeItemCount() == count,"removal never owns creation state or changes returned map")
        need(m.volume.ownsForTesting(m.file) && m.volume.ownsForTesting(m.link) && m.volume.ownsForTesting(m.root),"removal preserves returned ownership")
        var r = sfs_result(), information = sfs_image_information(), pin = sfs_pin()
        need(sfs_image_get_information(m.coreHandle,&information,&r) == SFS_OK && r.transaction_active == 0,"removal transaction drained")
        need(sfs_image_pin_reserve(m.coreHandle,&pin,&r) == SFS_LIMIT && r.limit_reason == SFS_LIMIT_PIN_RESOURCES,"removal at exact existing pin capacity")
        need(!m.volume.createOutcomeForTesting.beginAttempted && !m.volume.createOutcomeForTesting.releaseAttempted,"no creation outcome or cleanup for existing operands")
    }
    need(m.volume.linkBudgetForTesting.0 == 0 && m.volume.linkBudgetForTesting.1 == 0,"removal charge drained")
}
func removalName(_ m: Mounted, _ name: String, parent: UInt64 = 1, inode: UInt64?) {
    m.serial {
        var r = sfs_result(), entry = sfs_entry(); let bytes = Data(name.utf8)
        let status = bytes.withUnsafeBytes { sfs_image_lookup(m.coreHandle,0,parent,$0.baseAddress,$0.count,&entry,&r) }
        if let inode { need(status == SFS_OK && entry.inode == inode,"exact remaining name") }
        else { need(status == SFS_NOT_FOUND,"acknowledged removed name absent") }
    }
}
func contextualRemovals(_ parent: URL) throws {
    let required = FSRemoveItemResult.requestedAttributes.wantedAttributes
#if STALLION_RESULT_MASK_TRACE
    let raw = UInt(bitPattern:required.rawValue)
    resultMaskTrace("FSRemoveItemResult original=0x\(String(raw,radix:16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff),radix:16)) explicit=0x0")
#endif
    for cross in [false,true] {
        let f = try Fixture(parent,"remove-success-\(cross)",directory:cross), m = try Mounted(f,itemLimit:cross ? 4 : 3), v = m.volume
        let destination = cross ? namespaceLookup(m,"dir") : m.root, destinationID = (destination as! StallionItem).inode
        need(namespaceLink(m,name:Data("third".utf8),directory:destination).1 == nil,"prepare third regular name")
        need(namespaceLink(m,m.link,name:Data("symbolic-extra".utf8),directory:destination).1 == nil,"prepare symlink alias")
        need(namespaceLink(m,m.link,name:Data("symbolic-keep".utf8)).1 == nil,"prepare retained symlink alias")
        let file = m.file as! StallionItem, link = m.link as! StallionItem, filePin = file.pin!, linkPin = link.pin!
        var snapshots: [FSItem.Attributes] = [], prepared = false, constructed = 0
        m.serial {
            file.retainedModes = [.read,.write]
            v.createStageForTesting = { _,_ in need(false,"removal entered creation stage") }
            v.createAbortForTesting = { _,_ in need(false,"removal entered creation abort"); return SFS_IO }
            v.createReleaseForTesting = { _,_,_ in need(false,"removal entered creation release"); return SFS_IO }
            v.createCommitReceiptForTesting = { _ in need(false,"removal entered creation receipt hook") }
            v.preparedAttributesForTesting = { name,a in if name == "FSRemoveItemResult" { need(!prepared,"removal snapshots precede commit"); snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSRemoveItemResult" { need(snapshots.count == 2 && !prepared,"actual remove constructor precommit"); constructed += 1 }; return false }
            v.diagnosticBeforeCommit = { prepared = true }
        }
        let first = removal(m)
        need(first.0 != nil && first.1 == nil && constructed == 1 && snapshots.count == 2,"actual remove result error=\(code(first.1)) roles=\(snapshots.count) constructors=\(constructed)")
        let childMetadata = namespaceMetadata(m,m.file), parentMetadata = namespaceMetadata(m,m.root), retained = snapshots
        need(childMetadata.link_count == 2 && file.lastKnownParent == nil,"nonfinal removal uses current metadata without a historical witness")
        checkPreparedAttributes(retained[0],childMetadata,required:required); checkPreparedAttributes(retained[1],parentMetadata,required:required)
        func removeAndCheck(_ item: FSItem, _ name: String, _ directory: FSItem) {
            let priorConstructors = constructed
            m.serial { snapshots = []; prepared = false }
            let result = removal(m,item,name:Data(name.utf8),directory:directory)
            need(result.0 != nil && result.1 == nil && prepared && snapshots.count == 2 && constructed == priorConstructors + 1,"consecutive real removal result error=\(code(result.1))")
            checkPreparedAttributes(snapshots[0],namespaceMetadata(m,item),required:required)
            checkPreparedAttributes(snapshots[1],namespaceMetadata(m,directory),required:required)
        }
        removeAndCheck(m.file,"third",destination)
        need(file.lastKnownParent == nil && namespaceMetadata(m,file).entry.parent == 1,"remaining alias parent wins over removed cross-directory edge")
        removeAndCheck(m.link,"symbolic-extra",destination)
        removeAndCheck(m.link,"link",m.root)
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil }
        need(namespaceLookup(m,"alias") === file && namespaceLookup(m,"symbolic-keep") === link,"remaining names retain canonical objects")
        need(sameBytes(filePin,file.pin!) && sameBytes(linkPin,link.pin!) && file.retainedModes == [.read,.write],"removal leaves pins/open modes unchanged")
        m.serial { need(try! v.diagnosticReadForTesting(file,length:64) == Data("original".utf8),"removal preserves bytes") }
        let xattr: (Data?,Error?) = wait { done in v.getXattr(named:FSFileName(string:"note"),of:file) { done(($0,$1)) } }
        let target: (FSFileName?,Error?) = wait { done in v.readSymbolicLink(link) { done(($0,$1)) } }
        need(xattr.0 == Data("value".utf8) && xattr.1 == nil && target.0?.data == Data("file".utf8) && target.1 == nil,"remaining file xattr and symlink target")
        checkPreparedAttributes(retained[0],childMetadata,required:required); checkPreparedAttributes(retained[1],parentMetadata,required:required)
        removalState(m,count:cross ? 4 : 3)
        withExtendedLifetime(first.0) {}
        if cross { let e: Error? = wait { v.reclaimForTesting(destination,eligible:true,replyHandler:$0) }; need(e == nil,"reclaim removal destination") }
        m.close(); namespaceReopened(f,"file",inode:nil); namespaceReopened(f,"third",parent:destinationID,inode:nil)
        namespaceReopened(f,"alias",inode:f.id); namespaceReopened(f,"link",inode:nil)
        namespaceReopened(f,"symbolic-extra",parent:destinationID,inode:nil); namespaceReopened(f,"symbolic-keep",inode:link.inode)
    }
    let noData = try Fixture(parent,"remove-no-data-permission",mode:0), noDataMount = try Mounted(noData,itemLimit:3)
    need(removal(noDataMount).1 == nil,"unlink does not require source data read/write permission")
    removalState(noDataMount); noDataMount.close(); namespaceReopened(noData,"file",inode:nil); need(noData.contents() == Data("original".utf8),"remaining unreadable inode bytes unchanged")
    try removalFinalLinks(parent,required:required)
    try removalRefusals(parent)
    try removalFailures(parent,required:required)
    try removalQueued(parent)
    try removalCreationIntegration(parent)
}
func removalFinalLinks(_ parent: URL, required: FSItem.Attribute) throws {
    for symlink in [false,true] {
        let f = try Fixture(parent,"remove-final-\(symlink)",extra:true), m = try Mounted(f,itemLimit:4), v = m.volume
        let other = namespaceLookup(m,"extra") as! StallionItem
        if !symlink { need(removal(m,name:Data("alias".utf8)).1 == nil,"prepare final regular name") }
        let item = (symlink ? m.link : m.file) as! StallionItem, name = symlink ? "link" : "file", token = item.pin!
        var prepared = false, constructed = false, snapshots: [FSItem.Attributes] = []
        m.serial {
            item.retainedModes = symlink ? [] : [.read,.write]
            need(item.lastKnownParent == nil,"no historical witness on linked item")
            v.diagnosticBeforePrepare = { need(item.lastKnownParent == nil,"candidate is not published while transaction pending"); prepared = true }
            v.preparedAttributesForTesting = { type,a in if type == "FSRemoveItemResult" { need(item.lastKnownParent == nil,"removed snapshot uses private transaction candidate only"); snapshots.append(a) } }
            v.rejectResultForTesting = { type in if type == "FSRemoveItemResult" { constructed = true }; return false }
            v.diagnosticBeforeCommit = { need(item.lastKnownParent == nil,"no witness before verified commit") }
        }
        let result = removal(m,item,name:Data(name.utf8))
        need(result.0 != nil && result.1 == nil && prepared && constructed && snapshots.count == 2,"real SDK final unlink result succeeds without reducing requested attributes")
        removalName(m,name,inode:nil)
        var detached = sfs_metadata_entry(), witness: LastKnownParent?
        m.serial {
            var r = sfs_result(), value = sfs_pin_stat()
            need(v.ownsForTesting(item) && sameBytes(token,item.pin!) && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_OK,"same held item and token survive final unlink")
            detached = value.metadata; witness = item.lastKnownParent
            need(value.linked == 0 && detached.link_count == 0 && detached.entry.parent == 0 && detached.entry.name_length == 0,"core remains namespace-detached")
            need(witness != nil && witness!.item == ObjectIdentifier(item) && witness!.inode == item.inode && sameBytes(witness!.pin,token) && witness!.parent == 1,"verified relationship published only after successful commit")
            v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforePrepare = nil; v.diagnosticBeforeCommit = nil
        }
        checkPreparedAttributes(snapshots[0],detached,required:required,retainedParent:1)
        checkPreparedAttributes(snapshots[1],namespaceMetadata(m,m.root),required:required)
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size,.linkCount,.fileID,.parentID]
        func get() -> (FSGetAttributesResult?,Error?) {
            wait { done in v.attributesResultForTesting(request,item:item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        }
        let actual = get(); need(actual.0 != nil && actual.1 == nil,"held get result satisfies complete actual SDK request")
        for invalid in 0..<3 {
            m.serial {
                if invalid == 0 { item.lastKnownParent = nil }
                else if invalid == 1 { item.lastKnownParent = LastKnownParent(item:ObjectIdentifier(other),pin:token,inode:other.inode,kind:detached.entry.kind,parent:1) }
                else { item.lastKnownParent = LastKnownParent(item:ObjectIdentifier(item),pin:other.pin!,inode:item.inode,kind:detached.entry.kind,parent:1) }
            }
            let refused = get(); need(refused.0 == nil && code(refused.1) == Int(ENOTSUP),"missing/wrong-source/wrong-real-pin witness cannot supply parent")
            m.serial { item.lastKnownParent = witness }
        }
        need(code(namespaceLink(m,item).1) == Int(ENOENT),"historical relationship cannot relink detached source")
        if symlink {
            let target: (FSFileName?,Error?) = wait { done in v.readSymbolicLink(item) { done(($0,$1)) } }
            let actual: (FSReadSymlinkResult?,Error?) = wait { done in v.readlinkResultForTesting(item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
            need(target.1 == nil && target.0?.data == Data("file".utf8) && actual.0 != nil && actual.1 == nil,"held symlink content and full contextual result")
        } else {
            need(m.write(Data("detached".utf8)).1 == nil,"held contextual write succeeds with verified informational parent")
            let resized = m.size(11); need(resized.1 == nil && resized.0?.size == 11,"held contextual resize succeeds with actual result requirements")
            m.serial {
                need(try! v.diagnosticReadForTesting(item,length:64) == Data("detached".utf8) + Data(repeating:0,count:3),"held token read observes committed write/resize")
                _ = try! v.readResultConstructorForTesting(item) // Actual result constructor; SDK buffer routing remains separate.
            }
        }
        let no: Error? = wait { v.reclaimForTesting(item,eligible:false,replyHandler:$0) }; need(no == nil,"false reclaim retains held item")
        m.serial { need(v.ownsForTesting(item) && sameBytes(token,item.pin!) && item.lastKnownParent != nil,"false reclaim retains exact witness binding") }
        let yes: Error? = wait { v.reclaimForTesting(item,eligible:true,replyHandler:$0) }; need(yes == nil,"normal detached reclaim")
        m.serial { var r = sfs_result(), value = sfs_pin_stat(); need(!v.ownsForTesting(item) && item.lastKnownParent == nil && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"true reclaim clears witness and retires pin exactly once") }
        let extra: Error? = wait { v.reclaimForTesting(other,eligible:true,replyHandler:$0) }; need(extra == nil,"reclaim other real witness-test operand")
        withExtendedLifetime(result.0) {}
        m.close(); namespaceReopened(f,name,inode:nil)
    }
}
func removalRefusals(_ parent: URL) throws {
    let f = try Fixture(parent,"remove-preflight",extra:true,directory:true), m = try Mounted(f,itemLimit:5), v = m.volume
    let directory = namespaceLookup(m,"dir"), stale = namespaceLookup(m,"extra"), before = v.anchor
    var staged = false
    m.serial { v.diagnosticBeforePrepare = { staged = true } }
    for (bytes,expected) in [(Data(),EINVAL),(Data([0]),EINVAL),(Data("a/b".utf8),EINVAL),(Data(".".utf8),EINVAL),(Data("..".utf8),EINVAL),(Data(repeating:97,count:256),ENAMETOOLONG),(Data("absent".utf8),ENOENT),(Data("link".utf8),ESTALE)] {
        need(code(removal(m,name:bytes).1) == Int(expected),"precise removal name/identity refusal")
    }
    need(code(removal(m,m.root).1) == Int(ENOTSUP),"root removal excluded")
    need(code(removal(m,directory:m.file).1) == Int(ENOTDIR),"non-directory parent refusal")
    need(code(removal(m,StallionItem(f.id)).1) == Int(EINVAL) && code(removal(m,directory:StallionItem(1)).1) == Int(EINVAL),"foreign canonical identities refused")
    let otherFixture = try Fixture(parent,"remove-cross-volume"), other = try Mounted(otherFixture,itemLimit:3)
    need(code(removal(m,other.file).1) == Int(EINVAL) && code(removal(m,directory:other.root).1) == Int(EINVAL),"actual other-volume operands refused despite equal inode numbers")
    other.close(); namespaceReopened(otherFixture,"file",inode:otherFixture.id)
    let reclaimed: Error? = wait { v.reclaimForTesting(stale,eligible:true,replyHandler:$0) }; need(reclaimed == nil,"prepare reclaimed removal operand")
    need(code(removal(m,stale,name:Data("extra".utf8)).1) == Int(EINVAL),"reclaimed operand refused")
    for caller in [CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid())),CallerIdentity(uid:-1,gid:Int(getegid())),CallerIdentity(uid:Int(geteuid()),gid:-1)] {
        need(code(removal(m,caller:caller).1) == Int(EACCES),"removal caller validation")
    }
    m.serial { let deniedAccess: [FSVolume.AccessMask] = [.delete,.deleteChild]; for access in deniedAccess {
        do { try v.linkAccessForTesting(m.root,access:access,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))); need(false,"standalone delete grant widened") }
        catch { need(code(error) == Int(EACCES),"standalone removal access remains refused") }
    } }
    need(!staged && anchorMatches(before,v.anchor) && v.diagnosticSnapshot().0.commits == 0,"all preflight refusals precede transaction")
    let released: Error? = wait { v.reclaimForTesting(directory,eligible:true,replyHandler:$0) }; need(released == nil,"release refusal directory")
    m.close(); namespaceReopened(f,"file",inode:f.id)
    for index in 0..<9 {
        let fixture = try Fixture(parent,"remove-policy-\(index)",mode:index == 4 ? 0o6600 : 0o600,acl:index == 2,
            owner:index == 8 ? geteuid()+1 : geteuid(),sourceFlags:index == 0 ? 1 : 0,rootFlags:index == 1 ? 0x8000 : 0,
            rootMode:index == 5 ? 0o500 : index == 6 ? 0o600 : index == 7 ? 0o1700 : 0o700,rootACL:index == 3)
        let mount = try Mounted(fixture,itemLimit:3), anchor = mount.volume.anchor
        if index < 2 {
            need(removal(mount).1 == nil,"supported flags on removed source or parent")
            mount.close(); namespaceReopened(fixture,"file",inode:nil); continue
        }
        need(code(removal(mount).1) == Int(index < 4 ? ENOTSUP : EACCES) && anchorMatches(anchor,mount.volume.anchor) && mount.volume.diagnosticSnapshot().0.commits == 0,"actual removal metadata policy refusal")
        removalState(mount); mount.close(); namespaceReopened(fixture,"file",inode:fixture.id)
    }
    let roFixture = try Fixture(parent,"remove-readonly"), ro = try Mounted(roFixture,writable:false)
    need(code(removal(ro).1) == Int(EROFS),"unbound/RO removal refused"); ro.close()
    let revokedFixture = try Fixture(parent,"remove-revoked"), revoked = try Mounted(revokedFixture,itemLimit:3)
    revoked.resource.revoke(); need(code(removal(revoked).1) == Int(EACCES),"revoked removal refused"); revoked.close(); namespaceReopened(revokedFixture,"file",inode:revokedFixture.id)
}
// Repeated 4 KiB cells can share a RAW reference, including across calls.
// Give each cell in these bounded capacity tests its own contents.
private func capacityPayload(_ chunk: Int) -> Data {
    var data = Data(repeating: 0x5a, count: 65536)
    for block in 0..<16 {
        data[block * 4096] = UInt8(chunk * 16 + block)
    }
    return data
}

func removalFailures(_ parent: URL, required: FSItem.Attribute) throws {
    need(!required.isEmpty,"actual removal result requirements")
    for directory in [false,true] {
    for rejectedRole in 0..<2 {
        let f = try Fixture(parent,"remove-incomplete-\(directory)-\(rejectedRole)",directory:directory), m = try Mounted(f,itemLimit:directory ? 4 : 3), v = m.volume, before = v.anchor
        let item = (directory ? namespaceLookup(m,"dir") : m.file) as! StallionItem, name = directory ? "dir" : "file"
        let token = item.pin!; var role = 0, constructed = false
        m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSRemoveItemResult" { need(item.lastKnownParent == nil,"failed role preparation does not publish witness"); if role == rejectedRole { a.invalidateAllProperties() }; role += 1 } }
            v.rejectResultForTesting = { _ in constructed = true; return false }
        }
        let result = removal(m,item,name:Data(name.utf8))
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && role == rejectedRole+1 && !constructed && anchorMatches(before,v.anchor),"both removal roles fail before constructor and commit")
        need(sameBytes(token,item.pin!) && item.lastKnownParent == nil,"rollback retains external pin without publishing witness")
        removalName(m,name,inode:item.inode); removalState(m,count:directory ? 4 : 3); if directory { need(wait { v.reclaimForTesting(item,eligible:true,replyHandler:$0) } == nil,"reclaim retained directory after constructor refusal") }; m.close(); namespaceReopened(f,name,inode:item.inode)
    }
    for scenario in 0..<8 {
        let f = try Fixture(parent,"remove-failure-\(directory)-\(scenario)",directory:directory,capacity:scenario == 7 ? 160 * 1024 : 16 * 1024 * 1024), m = try Mounted(f,itemLimit:directory ? 4 : 3), v = m.volume
        let item = (directory ? namespaceLookup(m,"dir") : m.file) as! StallionItem, name = directory ? "dir" : "file"
        if scenario == 6 {
            let retained = removal(m,m.link,name:Data("link".utf8))
            need(retained.0 != nil && retained.1 == nil && (m.link as! StallionItem).lastKnownParent != nil,"prepare real committed witness before consumed-error reclaim")
        }
        let before = v.anchor, commitsBefore = v.diagnosticSnapshot().0.commitSuccess
        let token = item.pin!; var constructed = false, originalCommit = sfs_result(), capacityReceipt = sfs_result()
        m.serial {
            v.preparedAttributesForTesting = { name,_ in if name == "FSRemoveItemResult" { need(item.lastKnownParent == nil,"fault result preparation keeps witness private") } }
            v.createStageForTesting = { _,_ in need(false,"removal failure entered creation") }
            v.createAbortForTesting = { _,_ in need(false,"removal abort used creation hook"); return SFS_IO }
            v.createReleaseForTesting = { _,_,_ in need(false,"removal released through creation hook"); return SFS_IO }
            v.createCommitReceiptForTesting = { _ in need(false,"removal receipt used creation hook") }
            if scenario == 0 { v.rejectResultForTesting = { name in if name == "FSRemoveItemResult" { constructed = true; return true }; return false } }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 2 { v.diagnosticBeforeCommit = { sfs_image_clear_read_cache(m.coreHandle); fault(7,1) } }
            if scenario == 6 { v.removeCommitReceiptForTesting = { original,receipt in originalCommit = original; receipt.fence_succeeded = 0 } }
            if scenario == 7 { v.diagnosticBeforePrepare = {
                // A bounded real capacity failure after the removal edit, in its same transaction.
                for part in 0..<2 {
                    let bytes = capacityPayload(part)
                    var writeReceipt = sfs_result()
                    let status = bytes.withUnsafeBytes { sfs_image_write(m.coreHandle,f.id,UInt64(part * bytes.count),$0.baseAddress,$0.count,&writeReceipt) }
                    if status != SFS_OK {
                        capacityReceipt = writeReceipt
                        need(status == SFS_LIMIT && capacityReceipt.limit_reason == SFS_LIMIT_APPEND_CAPACITY,"real precommit capacity exhaustion")
                        throw sfsError(status,capacityReceipt)
                    }
                }
                need(false,"bounded128KiB write intent did not reach actual append capacity")
            } }
        }
        if scenario == 3 { fault(1,1) }; if scenario == 4 || scenario == 5 { fault(4,Int32(scenario-3)) }
        let result = removal(m,item,name:Data(name.utf8)), expected = scenario == 1 ? EACCES : scenario == 2 ? ENOMEM : [3,4,5,7].contains(scenario) ? ENOSPC : EIO
        need(result.0 == nil && code(result.1) == Int(expected) && anchorMatches(before,v.anchor),"removal failure scenario \(scenario) actual=\(code(result.1))")
        if scenario == 0 { need(constructed,"actual constructor reached before injected rejection") }
        if (2...5).contains(scenario) { need(hits() > 0,"real removal core fault reached") }
        if scenario == 4 || scenario == 5 { let first = v.diagnosticSnapshot().2!
            need(first.result.status == (scenario == 4 ? SFS_IO : SFS_OUTCOME_UNKNOWN) && first.result.poisoned != 0,"known versus unknown removal fence outcome")
        }
        fault(0,0)
        m.serial { let state = v.createStateForTesting; need(!state.pending && !state.quarantine && state.ticket == 0 && v.ownsForTesting(item) && sameBytes(token,item.pin!) && item.lastKnownParent == nil && !v.createOutcomeForTesting.beginAttempted,"failure retains returned pin and never publishes candidate witness") }
        if scenario < 3 || scenario == 7 { removalName(m,name,inode:item.inode); removalState(m,count:directory ? 4 : 3) }
        if scenario == 6 {
            need(originalCommit.status == SFS_OK && originalCommit.fence_succeeded == 3 && originalCommit.transaction_active == 0 && v.diagnosticSnapshot().0.commitSuccess == commitsBefore + 1,"original successful C receipt and accounting survive adapter rejection")
            let _: Bool = wait { done in v.unmount { done(true) } }
            let _: Error? = wait { v.deactivate(options:[],replyHandler:$0) }
            m.serial { need(!v.unload().consumed && v.activeItemCount() == (directory ? 4 : 3),"cannot close beneath returned removal operands") }
            need((m.link as! StallionItem).lastKnownParent != nil,"prior committed witness retained until actual reclaim")
            for item in (directory ? [m.file,m.link,item] : [m.file,m.link]) {
                let pin = (item as! StallionItem).pin!
                let error: Error? = wait { v.reclaimForTesting(item,eligible:true,replyHandler:$0) }
                need(code(error) == Int(ESTALE),"consumed pin release can report old-anchor ESTALE")
                m.serial { var r = sfs_result(), value = sfs_pin_stat(); need(!v.ownsForTesting(item) && (item as! StallionItem).pin == nil && (item as! StallionItem).lastKnownParent == nil && sfs_image_pin_stat(m.coreHandle,pin,&value,&r) == SFS_INVALID,"ESTALE consumes pin and witness without retry or reinsertion") }
            }
            need(v.diagnosticSnapshot().2?.code == Int(EIO),"cleanup error preserves primary receipt failure")
        }
        if directory && scenario != 6 { need(wait { v.reclaimForTesting(item,eligible:true,replyHandler:$0) } == nil,"reclaim retained directory after removal fault") }
        m.close()
        if scenario == 6 { namespaceReopened(f,name,inode:nil); namespaceReopened(f,"alias",inode:f.id); namespaceReopened(f,"link",inode:nil) }
        else if scenario != 5 { namespaceReopened(f,name,inode:item.inode); need(f.contents() == Data("original".utf8),"known failure reopened original data") }
        // OUTCOME_UNKNOWN has no asserted disk presence or absence.
    }
    }
}
func removalQueued(_ parent: URL) throws {
    let staleFixture = try Fixture(parent,"remove-stale-replacement",extra:true), stale = try Mounted(staleFixture,itemLimit:4), v = stale.volume
    let replacement = namespaceLookup(stale,"extra") as! StallionItem
    let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
    var substituted = false, afterSubstitution = v.anchor
    v.enqueue { held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume stale removal queue") }
    need(held.wait(timeout:.now()+20) == .success,"hold stale removal queue")
    v.enqueue {
        try! v.diagnosticMutationForTesting { h,r in
            need(sfs_image_unlink_expected(h,1,"file",4,staleFixture.id,&r) == SFS_OK,"fixture replaces old exact name")
            need(sfs_image_link(h,replacement.inode,1,"file",4,&r) == SFS_OK,"fixture installs different existing inode")
        }
        afterSubstitution = v.anchor; substituted = true
    }
    replies.enter(); v.removeResultForTesting(stale.file,name:FSFileName(string:"file"),directory:stale.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
        need(substituted && result == nil && code(error) == Int(ESTALE) && anchorMatches(afterSubstitution,v.anchor),"queued stale identity cannot remove committed replacement"); replies.leave()
    }
    resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"stale callback done")
    removalName(stale,"file",inode:replacement.inode); removalName(stale,"alias",inode:staleFixture.id); removalState(stale,count:4)
    let reclaimed: Error? = wait { v.reclaimForTesting(replacement,eligible:true,replyHandler:$0) }; need(reclaimed == nil,"reclaim replacement operand")
    stale.close(); namespaceReopened(staleFixture,"file",inode:replacement.inode); namespaceReopened(staleFixture,"alias",inode:staleFixture.id)
    for precedingFailure in [false,true] {
        let f = try Fixture(parent,"remove-queued-\(precedingFailure)"), m = try Mounted(f,itemLimit:3), volume = m.volume, before = volume.anchor
        let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), finished = DispatchGroup()
        var firstDone = false, preflights = 0
        volume.enqueue {
            if precedingFailure { volume.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) } }
            volume.removePreflightForTesting = { preflights += 1 }
            entered.signal(); need(release.wait(timeout:.now()+20) == .success,"resume double removal queue")
        }
        need(entered.wait(timeout:.now()+20) == .success,"hold double removal queue")
        let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
        finished.enter()
        if precedingFailure {
            volume.writeCountForTesting(contents:Data([1]),to:m.file,at:0) { count,error in
                need(count == 0 && code(error) == Int(ENOMEM),"earlier write preparation fails")
                volume.diagnosticBeforePrepare = nil; firstDone = true; finished.leave()
            }
        } else {
            volume.removeResultForTesting(m.file,name:FSFileName(string:"file"),directory:m.root,caller:caller) { result,error in
                need(result != nil && error == nil,"first queued exact removal succeeds"); firstDone = true; finished.leave()
            }
        }
        finished.enter(); volume.removeResultForTesting(m.file,name:FSFileName(string:"file"),directory:m.root,caller:caller) { result,error in
            need(firstDone && result == nil && code(error) == Int(precedingFailure ? ENOMEM : ENOENT),"second queued removal preserves failure or missing-name outcome"); finished.leave()
        }
        let charged = volume.linkBudgetForTesting
        need(charged.0 == 2 && charged.1 == 2 * ReadOnlyLimits.callbackOverhead + (precedingFailure ? 5 : 8),"queued removal exact retained-byte charges")
        release.signal(); need(finished.wait(timeout:.now()+20) == .success,"queued removals complete")
        m.serial { need(preflights == (precedingFailure ? 0 : 2),"queued sticky failure precedes removal preflight") }
        if precedingFailure {
            need(anchorMatches(before,volume.anchor) && volume.diagnosticSnapshot().0.commits == 0,"failed predecessor prevents any removal commit")
            let admissionHeld = DispatchSemaphore(value:0), admissionRelease = DispatchSemaphore(value:0)
            volume.enqueue { admissionHeld.signal(); need(admissionRelease.wait(timeout:.now()+20) == .success,"release sticky removal admission queue") }
            need(admissionHeld.wait(timeout:.now()+20) == .success,"hold sticky removal admission queue")
            need(code(removal(m).1) == Int(ENOMEM) && volume.linkBudgetForTesting.0 == 0 && volume.linkBudgetForTesting.1 == 0,"already-latched removal fails without queue or leaked charge")
            admissionRelease.signal(); m.serial {}
        } else { need(volume.diagnosticSnapshot().0.commits == 1,"missing second removal adds no commit") }
        removalName(m,"file",inode:precedingFailure ? f.id : nil); removalState(m); m.close()
        namespaceReopened(f,"file",inode:precedingFailure ? f.id : nil); need(f.contents() == Data("original".utf8),"queued removal preserves surviving bytes")
    }
    let fullFixture = try Fixture(parent,"remove-saturation"), full = try Mounted(fullFixture,itemLimit:3)
    let entered = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), drained = DispatchGroup()
    full.volume.enqueue { entered.signal(); need(release.wait(timeout:.now()+20) == .success,"resume saturated removal queue") }
    need(entered.wait(timeout:.now()+20) == .success,"hold saturated removal queue")
    for _ in 0..<ReadOnlyLimits.callbacks { drained.enter(); full.volume.enqueue(rejected:{ _ in need(false,"fill removal budget") }) { drained.leave() } }
    let charged = full.volume.linkBudgetForTesting
    need(code(removal(full).1) == Int(EAGAIN) && full.volume.linkBudgetForTesting.0 == charged.0 && full.volume.linkBudgetForTesting.1 == charged.1,"saturated removal adds no ticket")
    release.signal(); need(drained.wait(timeout:.now()+20) == .success,"drain removal saturation")
    removalState(full); full.close(); namespaceReopened(fullFixture,"file",inode:fullFixture.id)
}
func removalCreationIntegration(_ parent: URL) throws {
    for mode in 0..<3 {
        let m = try CreationMount(parent,"remove-after-create-\(mode)"), v = m.volume
        let initial = m.create("published")
        need(initial.0 != nil && initial.1 == nil && initial.2 != nil,"published created removal operand")
        let item = initial.2!, token = item.pin!, caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
        let linked: (FSCreateLinkResult?,Error?) = wait { done in v.linkResultForTesting(item,name:FSFileName(string:"kept"),directory:m.root,caller:caller) { done(($0,$1)) } }
        need(linked.0 != nil && linked.1 == nil,"created operand nonfinal alias")
        let before = v.anchor, held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), done = DispatchGroup()
        var nextItem: StallionItem?, createReplied = false, preflights = 0, outcomeAfterCreate = v.createOutcomeForTesting
        let attrs = creationAttributes()
        v.enqueue {
            v.createStageForTesting = { stage,value in
                if stage == "inserted" { if mode == 0 { nextItem = value }; if mode != 0 { throw POSIXError(.ENOMEM) } }
            }
            if mode == 2 { v.createAbortForTesting = { _,r in r.status = SFS_IO; r.transaction_active = 1; r.system_errno = EIO; return SFS_IO } }
            v.removePreflightForTesting = { preflights += 1; let state = v.createStateForTesting; need(!state.pending && state.ticket == 0,"queued successful creation clears publication state before removal") }
            held.signal(); need(release.wait(timeout:.now()+20) == .success,"resume creation/removal queue")
        }
        need(held.wait(timeout:.now()+20) == .success,"hold creation/removal queue")
        done.enter(); v.createResultForTesting(FSFileName(string:"next"),directory:m.root,attributes:attrs,caller:caller) { result,error in
            need(mode == 0 ? result != nil && error == nil : result == nil && code(error) == Int(ENOMEM),"preceding creation outcome")
            if mode == 0 { need(nextItem != nil,"returned second actual inode"); m.returned.append(nextItem!) }
            outcomeAfterCreate = v.createOutcomeForTesting
            v.createStageForTesting = { _,_ in need(false,"queued removal entered creation stage") }
            v.createAbortForTesting = { _,_ in need(false,"queued removal retried creation abort"); return SFS_IO }
            v.createReleaseForTesting = { _,_,_ in need(false,"queued removal retried creation release"); return SFS_IO }
            createReplied = true; done.leave()
        }
        done.enter(); v.removeResultForTesting(item,name:FSFileName(string:"published"),directory:m.root,caller:caller) { result,error in
            need(createReplied && (mode == 0 ? result != nil && error == nil : result == nil && code(error) == Int(ENOMEM)),"removal sees preceding creation outcome without cleanup"); done.leave()
        }
        need(v.linkBudgetForTesting.0 == 2 && v.linkBudgetForTesting.1 == 2 * ReadOnlyLimits.callbackOverhead + 13,"creation and removal charged before either executes")
        release.signal(); need(done.wait(timeout:.now()+20) == .success,"creation/removal callbacks finish")
        m.serial {
            let state = v.createStateForTesting
            need(preflights == (mode == 0 ? 1 : 0) && state.pending == (mode == 2) && state.quarantine == (mode == 2) && state.ticket == (mode == 2 ? 1 : 0),"removal leaves exact creation cleanup/quarantine state")
            need(v.ownsForTesting(item) && sameBytes(token,item.pin!) && v.createOutcomeForTesting.beginAttempted == outcomeAfterCreate.beginAttempted && v.createOutcomeForTesting.releaseAttempted == outcomeAfterCreate.releaseAttempted && sameBytes(v.createOutcomeForTesting.original,outcomeAfterCreate.original),"returned operand and prior creation receipt unaffected")
        }
        need(v.linkBudgetForTesting.0 == 0 && v.linkBudgetForTesting.1 == 0,"creation/removal budget fully released")
        if mode == 0 { m.state(3); m.absent("published"); need(m.lookup("kept") === item,"published item remains canonical after removal") }
        else { need(anchorMatches(before,v.anchor) && attrs.consumedAttributes.isEmpty,"failed creation blocks queued removal mutation") }
        if mode == 1 { m.state(2) }
        withExtendedLifetime(initial.0) {}
        m.close(); m.reopened("published",inode:mode == 0 ? nil : item.inode); m.reopened("kept",inode:item.inode)
        m.reopened("next",inode:mode == 0 ? nextItem!.inode : nil)
    }
}
#endif

#if STALLION_CONTEXT_HANDLERS
func directoryNames(_ h: OpaquePointer, _ parent: UInt64, _ expected: [String]) {
    var cookie = sfs_cookie(), r = sfs_result(), names: [String] = []
    for index in 0...expected.count {
        var entry = sfs_entry(), found: Int32 = 0
        need(sfs_image_next(h,0,parent,&cookie,&entry,&found,&r) == SFS_OK,"directory enumeration")
        if index == expected.count { need(found == 0,"no hidden or fabricated directory names") }
        else { need(found == 1,"expected directory child"); names.append(String(decoding:rawBytes(entry.name).prefix(entry.name_length),as:UTF8.self)) }
    }
    need(names.sorted() == expected.sorted(),"exact directory names")
}
func directoryMetadata(_ value: sfs_metadata_entry, parent: UInt64, mode: UInt32) {
    need(value.entry.kind == SFS_DIRECTORY && value.entry.parent == parent && value.mode == UInt32(S_IFDIR) | mode &&
         value.entry.size == 0 && value.referenced_data_bytes == 0 && value.link_count == 1 && value.flags == 0 &&
         value.uid == geteuid() && value.gid == getegid(),"truthful directory kind/mode/parent/size/extents/link/owner")
}
func contextualDirectories(_ parent: URL) throws {
    try contextualInitialTimes(parent,kind:1)
    let m = try CreationMount(parent,"directory-reuse"), v = m.volume, required = FSCreateItemResult.requestedAttributes.wantedAttributes
    let root = m.root as! StallionItem, rootAnchor = v.anchor
    need(root.pin != nil,"canonical root must retain its existing pin; inode=\(root.inode)")
    let rootPin = root.pin!
    let rights: [FSVolume.AccessMask] = [.addFile,.addSubdirectory,[.addFile,.addSubdirectory],
        [.addFile,.search],[.addSubdirectory,.search],[.addFile,.addSubdirectory,.search]]
    for access in rights {
        let result = namespaceAccess(v,m.root,access)
        need(result.0 != nil && result.1 == nil,"actual linked root creation access; mask=\(access.rawValue) error=\(code(result.1))")
    }
    let initialRootMetadata = m.metadata(root)
    need(initialRootMetadata.entry.inode == 1 && initialRootMetadata.entry.parent == 1 &&
         initialRootMetadata.entry.kind == SFS_DIRECTORY && initialRootMetadata.link_count == 1,
         "core root identity inode=\(initialRootMetadata.entry.inode) parent=\(initialRootMetadata.entry.parent) kind=\(initialRootMetadata.entry.kind.rawValue) links=\(initialRootMetadata.link_count)")
    m.serial {
        var pinned = sfs_pin_stat(), receipt = sfs_result()
        let status = sfs_image_pin_stat(m.coreHandle,rootPin,&pinned,&receipt)
        need(status == SFS_OK && receipt.status == SFS_OK,
             "root pin stat status=\(status.rawValue) receiptStatus=\(receipt.status.rawValue)")
        need(anchorMatches(receipt,rootAnchor),"root pin receipt must match saved anchor; generation=\(receipt.generation) expected=\(rootAnchor.generation)")
        let metadata = pinned.metadata
        need(pinned.linked == 1 && root.inode == 1 && root === m.root && v.ownsForTesting(root) &&
             metadata.entry.inode == initialRootMetadata.entry.inode && metadata.entry.parent == initialRootMetadata.entry.parent &&
             metadata.entry.kind == initialRootMetadata.entry.kind && metadata.link_count == initialRootMetadata.link_count,
             "existing root pin identity linked=\(pinned.linked) inode=\(metadata.entry.inode) parent=\(metadata.entry.parent) kind=\(metadata.entry.kind.rawValue) links=\(metadata.link_count)")
        need(root.pin != nil && sameBytes(root.pin!,rootPin) && anchorMatches(v.anchor,rootAnchor),
             "root access preserves original full token and anchor; generation=\(v.anchor.generation) expected=\(rootAnchor.generation)")
    }
    var snapshots: [FSItem.Attributes] = [], beforeCommit = true, constructors = 0
    m.serial {
        v.removeCommitReceiptForTesting = { _,_ in need(false,"directory creation entered removal receipt hook") }
        v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { need(beforeCommit,"directory snapshots before commit"); snapshots.append(a) } }
        v.rejectResultForTesting = { name in if name == "FSCreateItemResult" { need(beforeCommit && snapshots.count == 2,"actual directory constructor precommit"); constructors += 1 }; return false }
        v.diagnosticBeforeCommit = { beforeCommit = false }
    }
    let attributes = creationAttributes(0o700); attributes.size = 0; attributes.flags = 0
    let first = m.create("A",request:attributes,type:.directory)
    need(first.0 != nil && first.1 == nil && first.2 != nil && constructors == 1 && snapshots.count == 2,"actual directory result error=\(code(first.1)) roles=\(snapshots.count)")
    need(attributes.consumedAttributes == [.mode,.uid,.gid,.size,.flags],"explicit zero directory attributes consumed")
    let a = first.2!, original = snapshots, aMetadata = m.metadata(a), rootMetadata = m.metadata(m.root)
    directoryMetadata(aMetadata,parent:1,mode:0o700)
    checkPreparedAttributes(original[0],aMetadata,required:required); checkPreparedAttributes(original[1],rootMetadata,required:required)
    m.serial { directoryNames(m.coreHandle,a.inode,[]) }; m.state(2)
    func create(_ name: String, _ parent: FSItem, _ mode: UInt32, _ type: FSItem.ItemType) -> StallionItem {
        let prior = constructors
        for access in rights {
            let result = namespaceAccess(v,parent,access)
            need(result.0 != nil && result.1 == nil,"actual nested creation access before constructor")
        }
        m.serial { snapshots = []; beforeCommit = true }
        let attributes = creationAttributes(mode), result = m.create(name,request:attributes,parent:parent,type:type)
        need(result.0 != nil && result.1 == nil && result.2 != nil && constructors == prior+1 && snapshots.count == 2 && attributes.consumedAttributes == [.mode,.uid,.gid],"nested actual result error=\(code(result.1))")
        checkPreparedAttributes(snapshots[0],m.metadata(result.2!),required:required); checkPreparedAttributes(snapshots[1],m.metadata(parent),required:required)
        return result.2!
    }
    let b = create("B",a,UInt32(S_IFDIR) | 0o750,.directory)
    directoryMetadata(m.metadata(b),parent:a.inode,mode:0o750)
    m.serial { directoryNames(m.coreHandle,b.inode,[]); directoryNames(m.coreHandle,a.inode,["B"]) }; m.state(3)
    let file = create("file",b,0o600,.file), oldPin = file.pin!
    need(m.metadata(file).entry.kind == SFS_FILE,"nested regular-file branch preserved"); m.state(4)
    let fullAnchor = v.anchor, full = m.create("full",request:creationAttributes(0o700),parent:b,type:.directory)
    need(full.0 == nil && code(full.1) == Int(ENFILE) && anchorMatches(fullAnchor,v.anchor),"directory capacity before reserve")
    m.state(4); need(m.reclaim(file) == nil,"reclaim nested file without deleting durable name"); m.state(3)
    let c = create("C",b,0o700,.directory)
    need(c.inode != file.inode && c.inode != a.inode && c.inode != b.inode && c.pin!.slot == oldPin.slot && c.pin!.incarnation > oldPin.incarnation,"directory uses freed slot with fresh real identity")
    directoryMetadata(m.metadata(a),parent:1,mode:0o700); directoryMetadata(m.metadata(b),parent:a.inode,mode:0o750); directoryMetadata(m.metadata(c),parent:b.inode,mode:0o700)
    m.serial { directoryNames(m.coreHandle,1,["A"]); directoryNames(m.coreHandle,a.inode,["B"]); directoryNames(m.coreHandle,b.inode,["C","file"]); directoryNames(m.coreHandle,c.inode,[]) }
    need(m.lookup("A") === a && m.lookup("B",parent:a) === b && m.lookup("C",parent:b) === c,"nested directory canonical identities")
    m.state(4)
    checkPreparedAttributes(original[0],aMetadata,required:required); checkPreparedAttributes(original[1],rootMetadata,required:required)
    withExtendedLifetime(first.0) {}
    m.close(); m.reopened("A",inode:a.inode); m.reopened("B",parent:a.inode,inode:b.inode); m.reopened("file",parent:b.inode,inode:file.inode); m.reopened("C",parent:b.inode,inode:c.inode)
    var reopened: OpaquePointer?, receipt = sfs_result()
    need(sfs_image_open_readonly(m.url.path,"image.sfs",&reopened,&receipt) == SFS_OK,"directory metadata reopen")
    for (item,parentID,mode) in [(a,UInt64(1),UInt32(0o700)),(b,a.inode,UInt32(0o750)),(c,b.inode,UInt32(0o700))] {
        var metadata = sfs_metadata_entry(); need(sfs_image_stat_metadata(reopened,0,item.inode,&metadata,&receipt) == SFS_OK,"reopened directory metadata")
        directoryMetadata(metadata,parent:parentID,mode:mode)
    }
    directoryNames(reopened!,a.inode,["B"]); directoryNames(reopened!,b.inode,["C","file"]); directoryNames(reopened!,c.inode,[])
    need(sfs_image_close(reopened,&receipt) == SFS_OK,"directory metadata reopen close")
    need(FSCreateItemResult.requestedAttributes.wantedAttributes == required,"directory constructors preserve full SDK requirements")
    try directoryAccessChecks(parent); try directoryRefusals(parent); try directoryFailures(parent); try directoryQueuedFailure(parent); try directoryRemovals(parent)
}
func directoryAccessChecks(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    let rights: [FSVolume.AccessMask] = [.addFile,.addSubdirectory,[.addFile,.addSubdirectory],
        [.addFile,.search],[.addSubdirectory,.search],[.addFile,.addSubdirectory,.search]]
    let required = FSCreateItemResult.requestedAttributes.wantedAttributes
    // Write/search authority does not imply permission to list or read xattrs.
    for nested in [false,true] {
        let m = try CreationMount(parent,"directory-access-mode300-\(nested)",directory:nested,rootMode:0o300), v = m.volume
        let directory = nested ? m.directory! : m.root
        if nested { m.serial { try! v.diagnosticMutationForTesting { h,r in
            var value = sfs_metadata_update(); value.fields = UInt32(SFS_META_MODE.rawValue); value.mode = UInt32(S_IFDIR)|0o300
            need(sfs_image_set_metadata(h,(directory as! StallionItem).inode,&value,&r) == SFS_OK,"linked nonroot mode0300 fixture")
        } } }
        let before = v.anchor, commits = v.diagnosticSnapshot().0.commits, token = (directory as! StallionItem).pin!
        for access in rights + [[.addSubdirectory,.readAttributes],[.addFile,.addSubdirectory,.writeAttributes,.writeSecurity]] {
            let result = namespaceAccess(v,directory,access)
            need(result.0 != nil && result.1 == nil,"actual mode0300 creation and original-state metadata access")
        }
        for extra: FSVolume.AccessMask in [.listDirectory,.readXattr,.delete,.deleteChild,.takeOwnership,FSVolume.AccessMask(rawValue:1<<30)] {
            for access in rights {
                let result = namespaceAccess(v,directory,access.union(extra))
                need(result.0 == nil && code(result.1) == Int(EACCES),"creation rights cannot grant original-mode read, removal, ownership or unknown rights")
            }
        }
        for access in rights {
            let result = namespaceAccess(v,directory,access.union(.writeXattr))
            need(result.0 != nil && result.1 == nil,"mode0300 independently grants directory creation and xattr writes")
        }
        var identities = [CallerIdentity(uid:caller.uid+1,gid:caller.gid),CallerIdentity(uid:-1,gid:caller.gid),CallerIdentity(uid:caller.uid,gid:-1)]
        if geteuid() != 0 { identities.append(CallerIdentity(uid:0,gid:0)) }
        for identity in identities { for access in rights {
            let result = namespaceAccess(v,directory,access,caller:identity)
            need(result.0 == nil && code(result.1) == Int(EACCES),"creation access requires representable exact owner without root bypass")
        } }
        let differentGroup = namespaceAccess(v,directory,[.addSubdirectory,.search],caller:CallerIdentity(uid:caller.uid,gid:caller.gid+1))
        need(differentGroup.0 != nil && differentGroup.1 == nil,"creation policy does not add caller group equality")
        need(anchorMatches(before,v.anchor) && commits == v.diagnosticSnapshot().0.commits && sameBytes(token,(directory as! StallionItem).pin!),"access results do not mutate or replace parent authority")
        var snapshots: [FSItem.Attributes] = [], constructed = false, committed = false
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { need(!committed,"mode0300 directory snapshots precede commit"); snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSCreateItemResult" { need(snapshots.count == 2 && !committed,"mode0300 real constructor has both full roles"); constructed = true }; return false }
            v.diagnosticBeforeCommit = { committed = true }
        }
        let request = creationAttributes(0o700), made = m.create("child",request:request,parent:directory,type:.directory)
        need(made.0 != nil && made.1 == nil && made.2 != nil && constructed && committed && snapshots.count == 2 && request.consumedAttributes == [.mode,.uid,.gid],"actual mode0300 directory constructor and verified acknowledgment")
        checkPreparedAttributes(snapshots[0],m.metadata(made.2!),required:required); checkPreparedAttributes(snapshots[1],m.metadata(directory),required:required)
        need(m.lookup("child",parent:directory) === made.2!,"mode0300 child canonical lookup")
        let directoryID = (directory as! StallionItem).inode
        m.close(); m.reopened("child",parent:directoryID,inode:made.2!.inode)
    }
    // The SDK's directory aliases remain ordinary byte rights on regular files.
    for mode in [UInt32(0o200),UInt32(0o400)] {
        let f = try Fixture(parent,"directory-access-file-\(mode)",mode:mode), m = try Mounted(f), v = m.volume, before = v.anchor
        for access: FSVolume.AccessMask in [.writeData,.appendData,.addSubdirectory,[.writeData,.appendData]] {
            let result = namespaceAccess(v,m.file,access)
            need(mode == 0o200 ? result.0 != nil && result.1 == nil : result.0 == nil && code(result.1) == Int(EACCES),"regular file write/append aliases retain original owner mode policy")
            let symlink = namespaceAccess(v,m.link,access)
            need(symlink.0 == nil && code(symlink.1) == Int(EACCES),"directory create aliases do not grant symlink byte writes")
        }
        if mode == 0o200 {
            let result = namespaceAccess(v,m.file,[.appendData,.readData])
            need(result.0 == nil && code(result.1) == Int(EACCES),"file append cannot grant missing original read authority")
        }
        need(anchorMatches(before,v.anchor),"file alias access does not mutate")
        m.close(); need(f.contents() == Data("original".utf8),"file alias access preserves durable bytes")
    }
    let unmounted = try CreationMount(parent,"directory-access-unmounted"), uv = unmounted.volume, before = uv.anchor
    let _: Bool = wait { done in uv.unmount { done(true) } }
    for access in rights {
        let result = namespaceAccess(uv,unmounted.root,access)
        need(result.0 == nil && code(result.1) == Int(ENXIO),"unmounted directory access callback refused")
        unmounted.serial {
            do { try uv.linkAccessForTesting(unmounted.root,access:access,caller:caller); need(false,"unmounted owner policy granted creation") }
            catch { need(code(error) == Int(ENXIO),"creation policy itself requires mounted readiness") }
        }
    }
    need(anchorMatches(before,uv.anchor),"unmounted access preserves anchor")
    let remounted: Error? = wait { uv.mount(arguments:[],replyHandler:$0) }; need(remounted == nil,"remount after refused directory access")
    unmounted.close(); unmounted.reopened("child",inode:nil)
    let identityMount = try CreationMount(parent,"directory-access-pins",directory:true), iv = identityMount.volume
    let other = try CreationMount(parent,"directory-access-other-volume"), identityAnchor = iv.anchor
    let directory = identityMount.directory as! StallionItem, originalPin = directory.pin!
    for access in rights {
        let result = namespaceAccess(iv,other.root,access)
        need(result.0 == nil && code(result.1) == Int(EINVAL),"equal inode numbers from another volume do not confer parent authority")
    }
    other.close()
    for missing in [true,false] {
        identityMount.serial { directory.pin = missing ? nil : sfs_pin() }
        for access in rights {
            let result = namespaceAccess(iv,directory,access)
            need(result.0 == nil && code(result.1) == Int(EINVAL),"missing or invalid live parent pin refuses actual creation access")
        }
        let request = creationAttributes(0o700), made = identityMount.create("child",request:request,parent:directory,type:.directory)
        need(made.0 == nil && code(made.1) == Int(EINVAL) && request.consumedAttributes.isEmpty && anchorMatches(identityAnchor,iv.anchor),"invalid parent pin refuses directory mutation before acknowledgment")
        identityMount.serial { directory.pin = originalPin }
    }
    identityMount.serial { directory.pin = (identityMount.root as! StallionItem).pin }
    let mismatched = namespaceAccess(iv,directory,[.addSubdirectory,.search])
    need(mismatched.0 == nil && code(mismatched.1) == Int(EIO) && anchorMatches(identityAnchor,iv.anchor),"valid token for another inode cannot authorize directory creation")
    identityMount.serial { directory.pin = originalPin }
    identityMount.close(); identityMount.reopened("child",parent:directory.inode,inode:nil)
}
func directoryRemovalRefusals(_ parent: URL) throws {
    for variant in 0..<12 {
        let f = try Fixture(parent,"directory-remove-refusal-\(variant)",rootMode:variant == 6 ? 0o500 : variant == 7 ? 0o600 : 0o700,rootACL:variant == 8,directory:true)
        let m = try Mounted(f,writable:variant != 5,itemLimit:4), v = m.volume
        let directory = namespaceLookup(m,"dir") as! StallionItem, token = directory.pin, before = v.anchor, commits = v.diagnosticSnapshot().0.commits
        if variant == 4 { m.resource.revoke() }
        if variant >= 10 { let e: Error? = wait { v.reclaimForTesting(directory,eligible:true,replyHandler:$0) }; need(e == nil,"prepare reclaimed directory operand") }
        let item: FSItem = variant == 0 ? StallionItem(directory.inode) : variant == 11 ? m.file : directory
        let parentItem: FSItem = variant == 1 ? StallionItem(1) : variant == 11 ? directory : m.root
        let caller = CallerIdentity(uid:Int(geteuid()) + (variant == 9 ? 1 : 0),gid:Int(getegid()))
        let name = variant == 2 || variant == 11 ? "file" : variant == 3 ? "missing" : "dir"
        let result: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(item,name:FSFileName(string:name),directory:parentItem,caller:caller) { done(($0,$1)) } }
        let expected = [EINVAL,EINVAL,ESTALE,ENOENT,EACCES,EROFS,EACCES,EACCES,ENOTSUP,EACCES,EINVAL,EINVAL][variant]
        need(result.0 == nil && code(result.1) == Int(expected) && anchorMatches(before,v.anchor) && commits == v.diagnosticSnapshot().0.commits,"directory removal ownership, identity, access and resource refusal before mutation")
        if variant != 5 && variant < 10 {
            m.serial { need(v.ownsForTesting(directory) && sameBytes(token!,directory.pin!),"directory refusal retains exact returned token") }
            let e: Error? = wait { v.reclaimForTesting(directory,eligible:true,replyHandler:$0) }; need(e == nil,"reclaim refused directory operand")
        }
        m.close(); namespaceReopened(f,"dir",inode:directory.inode); need(f.contents() == Data("original".utf8),"directory refusal preserves unrelated file bytes")
    }
}
func directoryRemovalQueued(_ parent: URL) throws {
    let m = try CreationMount(parent,"directory-remove-queued"), v = m.volume
    let created = m.create("dir",request:creationAttributes(0o700),type:.directory)
    need(created.0 != nil && created.1 == nil && created.2 != nil,"queued directory removal source")
    let directory = created.2!, token = directory.pin!, held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), done = DispatchGroup()
    var afterChild = v.anchor, child: UInt64 = 0, committed = false
    v.enqueue { held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume queued child insertion") }
    need(held.wait(timeout:.now()+20) == .success,"hold queue before directory removal")
    v.enqueue {
        try! v.diagnosticMutationForTesting { h,r in
            var metadata = sfs_metadata_initial(); metadata.mode = UInt32(S_IFREG) | 0o600; metadata.uid = geteuid(); metadata.gid = getegid()
            need(sfs_image_add_metadata(h,directory.inode,"child",5,SFS_FILE,&metadata,&child,&r) == SFS_OK,"queued real child insertion")
            need(sfs_image_write(h,child,0,"retained",8,&r) == SFS_OK,"queued child contents")
        }
        afterChild = v.anchor; committed = true
    }
    done.enter(); v.removeResultForTesting(directory,name:FSFileName(string:"dir"),directory:m.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
        need(committed && result == nil && code(error) == Int(ENOTEMPTY) && anchorMatches(afterChild,v.anchor),"queued directory observes committed child before removal begin"); done.leave()
    }
    resume.signal(); need(done.wait(timeout:.now()+20) == .success,"queued directory removal completes")
    m.serial { need(v.ownsForTesting(directory) && sameBytes(token,directory.pin!),"queued nonempty refusal retains directory ownership"); directoryNames(m.coreHandle,directory.inode,["child"]) }
    m.close(); m.reopened("dir",inode:directory.inode); m.reopened("child",parent:directory.inode,inode:child,bytes:Data("retained".utf8))
}
func directoryRemovals(_ parent: URL) throws {
    try directoryRemovalRefusals(parent); try directoryRemovalQueued(parent)
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    let required = FSRemoveItemResult.requestedAttributes.wantedAttributes
    for populated in [false,true] {
        let m = try CreationMount(parent,"directory-remove-\(populated)"), v = m.volume
        let parentResult = m.create("parent",request:creationAttributes(0o700),type:.directory)
        need(parentResult.0 != nil && parentResult.1 == nil && parentResult.2 != nil,"create nonroot verified removal parent")
        let parentDirectory = parentResult.2!, parentID = parentDirectory.inode
        let made = m.create("dir",request:creationAttributes(0o700),parent:parentDirectory,type:.directory)
        need(made.0 != nil && made.1 == nil && made.2 != nil,"create actual directory removal operand")
        let directory = made.2!, token = directory.pin!
        var child: StallionItem?
        let payload = Data("retained-child".utf8)
        if populated {
            let created = m.create("child",parent:directory)
            need(created.0 != nil && created.1 == nil && created.2 != nil,"create nonempty removal child")
            child = created.2!
            let written: (Int,Error?) = wait { done in v.writeCountForTesting(contents:payload,to:child!,at:0) { done(($0,$1)) } }
            need(written.0 == payload.count && written.1 == nil,"write retained nonempty child")
        }
        func remove(_ item: FSItem, _ name: String, _ parent: FSItem) -> (FSRemoveItemResult?,Error?) {
            wait { done in v.removeResultForTesting(item,name:FSFileName(string:name),directory:parent,caller:caller) { done(($0,$1)) } }
        }
        let before = v.anchor, commits = v.diagnosticSnapshot().0.commits
        if let child {
            let childToken = child.pin!, denied = remove(directory,"dir",parentDirectory)
            need(denied.0 == nil && code(denied.1) == Int(ENOTEMPTY) && anchorMatches(before,v.anchor) && commits == v.diagnosticSnapshot().0.commits,"nonempty directory refused before mutation")
            m.serial {
                directoryNames(m.coreHandle,1,["parent"]); directoryNames(m.coreHandle,parentID,["dir"]); directoryNames(m.coreHandle,directory.inode,["child"])
                need(v.ownsForTesting(directory) && v.ownsForTesting(child) && sameBytes(token,directory.pin!) && sameBytes(childToken,child.pin!),"nonempty refusal retains both returned tokens")
                need(try! v.diagnosticReadForTesting(child,length:payload.count) == payload,"nonempty refusal retains child bytes")
            }
            let childRemoval = remove(child,"child",directory)
            need(childRemoval.0 != nil && childRemoval.1 == nil,"remove child through actual contextual result")
            need(m.reclaim(child) == nil,"reclaim removed child once")
            m.serial { directoryNames(m.coreHandle,directory.inode,[]) }
        }
        var attributes: [FSItem.Attributes] = [], constructed = false, prepared = false
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSRemoveItemResult" { need(!prepared && directory.lastKnownParent == nil,"directory result candidate is private before commit"); attributes.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSRemoveItemResult" { constructed = true }; return false }
            v.diagnosticBeforeCommit = { need(directory.lastKnownParent == nil,"directory witness remains unpublished before commit"); prepared = true }
        }
        let removed = remove(directory,"dir",parentDirectory)
        need(removed.0 != nil && removed.1 == nil && constructed && prepared && attributes.count == 2,"actual empty directory removal constructs complete SDK result")
        var detached = sfs_metadata_entry()
        m.serial {
            var value = sfs_pin_stat(), r = sfs_result()
            need(v.ownsForTesting(directory) && directory.lastKnownParent != nil && sameBytes(token,directory.pin!) && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_OK,"removed directory retains the same owned token")
            detached = value.metadata
            need(value.linked == 0 && detached.link_count == 0 && detached.entry.kind == SFS_DIRECTORY && detached.entry.parent == 0 && detached.entry.name_length == 0,"truthful detached directory metadata")
            directoryNames(m.coreHandle,parentID,[])
        }
        checkPreparedAttributes(attributes[0],detached,required:required,retainedParent:parentID); checkPreparedAttributes(attributes[1],m.metadata(parentDirectory),required:required)
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforeCommit = nil }
        let parentRemoved = remove(parentDirectory,"parent",m.root)
        need(parentRemoved.0 != nil && parentRemoved.1 == nil && m.reclaim(parentDirectory) == nil,"former parent can itself be removed and reclaimed")
        let wanted = FSItem.GetAttributesRequest(); wanted.wantedAttributes = [.fileID,.linkCount,.size,.parentID]
        let observed: (FSItem.Attributes?,Error?) = wait { done in v.getAttributes(wanted,of:directory) { done(($0,$1)) } }
        need(observed.1 == nil && observed.0?.linkCount == 0 && observed.0?.size == 0 && observed.0?.parentID == (try! itemIdentifier(parentID)),"held parent relationship survives former-parent removal/reclaim")
        let actualHeld: (FSGetAttributesResult?,Error?) = wait { done in v.attributesResultForTesting(wanted,item:directory,caller:caller) { done(($0,$1)) } }
        need(actualHeld.0 != nil && actualHeld.1 == nil,"held directory satisfies untouched current SDK result requirements")
        for name in [".","..","child"] {
            let found: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:name),inDirectory:directory) { done(($0,$2)) } }
            need(found.0 == nil && code(found.1) == Int(ENOENT),"detached directory cannot be a lookup namespace parent")
        }
        var packed = false
        let enumeration: Error? = wait { done in v.enumerateDirectory(directory,startingAt:.initial,verifier:.initial,attributes:nil,pack:{ _,_,_,_,_ in packed = true; return true }) { done($1) } }
        need(!packed && code(enumeration) == Int(ENOENT),"detached directory cannot enumerate a namespace")
        need(code(m.create("invalid",parent:directory).1) == Int(ENOENT),"detached directory cannot accept new children")
        let detachedAnchor = v.anchor
        for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
            let result = namespaceAccess(v,directory,access)
            need(result.0 == nil && code(result.1) == Int(ENOENT),"held directory witness cannot grant namespace creation access")
        }
        let detachedRequest = creationAttributes(0o700), detachedCreate = m.create("invalid-directory",request:detachedRequest,parent:directory,type:.directory)
        need(detachedCreate.0 == nil && code(detachedCreate.1) == Int(ENOENT) && detachedRequest.consumedAttributes.isEmpty && anchorMatches(detachedAnchor,v.anchor),"held directory cannot accept a directory or acknowledge attributes")
        let linked: (FSCreateLinkResult?,Error?) = wait { done in v.linkResultForTesting(directory,name:FSFileName(string:"alias"),directory:m.root,caller:caller) { done(($0,$1)) } }
        need(linked.0 == nil && code(linked.1) == Int(ENOENT),"detached directory cannot be relinked")
        let retained: Error? = wait { v.reclaimForTesting(directory,eligible:false,replyHandler:$0) }
        need(retained == nil,"false reclaim leaves detached directory retained")
        m.serial { need(v.ownsForTesting(directory) && sameBytes(token,directory.pin!) && directory.lastKnownParent != nil,"false reclaim retains directory token and witness") }
        need(m.reclaim(directory) == nil,"true reclaim releases detached directory exactly once")
        m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(!v.ownsForTesting(directory) && directory.pin == nil && directory.lastKnownParent == nil && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"reclaimed detached directory token invalidated") }
        need(code(m.reclaim(directory)) == Int(EINVAL),"second reclaim cannot release directory again")
        m.state(1); withExtendedLifetime(removed.0) {}
        m.close(); m.reopened("parent",inode:nil)
        var reopened: OpaquePointer?, receipt = sfs_result(), absent = sfs_metadata_entry()
        need(sfs_image_open_readonly(m.url.path,"image.sfs",&reopened,&receipt) == SFS_OK,"reopen removed directory lifecycle")
        for inode in [directory.inode,parentID] {
            need(sfs_image_stat_metadata(reopened,0,inode,&absent,&receipt) == SFS_NOT_FOUND,"removed directory inode durably absent without looking through a deleted parent")
        }
        need(sfs_image_close(reopened,&receipt) == SFS_OK,"close removed directory lifecycle inspection")
    }
}
func directoryRefusals(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    for mode in [UInt32(0o500),UInt32(0o600),UInt32(0o200),UInt32(0o100),UInt32(0o000)] {
        let m = try CreationMount(parent,"directory-mode-\(mode)"), v = m.volume
        let result = m.create(request:timedCreationAttributes(mode),type:.directory)
        need(result.0 != nil && result.1 == nil && result.2 != nil,"restrictive initial directory mode is honored")
        let item = result.2!, before = v.anchor
        need(code(m.create("child",parent:item).1) == Int(EACCES),"restrictive parent denies nested file")
        need(code(m.create("child",request:timedCreationAttributes(0o700),parent:item,type:.directory).1) == Int(EACCES),"restrictive parent denies nested directory")
        let linked: (FSCreateLinkResult?,Error?) = wait { done in v.linkResultForTesting(item,name:FSFileName(string:"alias"),directory:m.root,caller:caller) { done(($0,$1)) } }
        need(code(linked.1) == Int(ENOTSUP),"created directory hardlink remains refused")
        let size = FSItem.SetAttributesRequest(); size.size = UInt64.max
        let ignored: (FSItem.Attributes?,Error?) = wait { done in v.setAttributesValueForTesting(size,on:item,caller:caller) { done(($0,$1)) } }
        need(ignored.0 != nil && ignored.1 == nil && size.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"created directory size remains ignored and unconsumed")
        let rootAccess = namespaceAccess(v,m.root,.addSubdirectory,caller:caller)
        need(rootAccess.0 != nil && rootAccess.1 == nil,"actual standalone addSubdirectory result on eligible root")
        for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
            let result = namespaceAccess(v,item,access,caller:caller)
            need(result.0 == nil && code(result.1) == Int(EACCES),"restrictive child parent denies both creation rights")
        }
        m.state(2)
        let write: (Int,Error?) = wait { done in v.writeCountForTesting(contents:Data([1]),to:item,at:0) { done(($0,$1)) } }
        need(write.0 == 0 && code(write.1) == Int(EINVAL) && anchorMatches(before,v.anchor),"directory data write refused")
        m.close(); m.reopened(inode:item.inode)
    }
    let m = try CreationMount(parent,"directory-preflight"), v = m.volume, before = v.anchor
    var reserved = false
    m.serial { v.createStageForTesting = { stage,_ in if stage == "reserved" { reserved = true } } }
    for missing in 0..<3 {
        let a = FSItem.SetAttributesRequest(); if missing != 0 { a.mode = 0o700 }; if missing != 1 { a.uid = geteuid() }; if missing != 2 { a.gid = getegid() }
        need(code(m.create(request:a,type:.directory).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"directory requires explicit mode and IDs")
    }
    for (mode,error) in [(UInt32(S_IFREG)|0o700,EINVAL),(UInt32(0o1700),ENOTSUP),(UInt32(0o4700),ENOTSUP),(UInt32(1)<<31,ENOTSUP)] {
        let a = timedCreationAttributes(mode); need(code(m.create(request:a,type:.directory).1) == Int(error) && a.consumedAttributes.isEmpty,"directory mode mismatch/special/unknown refusal")
    }
    for field in 0..<6 {
        let a = timedCreationAttributes(0o700)
        if field == 0 { a.uid = geteuid()+1 }; if field == 1 { a.gid = getegid()+1 }; if field == 2 { a.flags = UInt32(UF_IMMUTABLE) }; if field == 3 { a.size = 1 }; if field == 4 { a.type = .directory }; if field == 5 { a.changeTime = timespec(tv_sec:1,tv_nsec:0) }
        need(code(m.create(request:a,type:.directory).1) == Int(field < 2 ? EACCES : ENOTSUP) && a.consumedAttributes.isEmpty,"directory unsupported mixture is atomic")
    }
    for identity in [CallerIdentity(uid:caller.uid+1,gid:caller.gid),CallerIdentity(uid:-1,gid:caller.gid),CallerIdentity(uid:caller.uid,gid:-1)] {
        need(code(m.create(request:timedCreationAttributes(0o700),type:.directory,caller:identity).1) == Int(EACCES),"directory caller identity refusal")
    }
    need(code(m.create(request:timedCreationAttributes(0o700),parent:StallionItem(1),type:.directory).1) == Int(EINVAL),"directory foreign parent refusal")
    for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
        let result = namespaceAccess(v,StallionItem(1),access)
        need(result.0 == nil && code(result.1) == Int(EINVAL),"actual access refuses foreign canonical parent")
    }
    need(!reserved && anchorMatches(before,v.anchor),"directory scalar refusals precede reservation"); m.state(1); m.absent()
    let valid = m.create("valid",request:timedCreationAttributes(0o700),type:.directory)
    need(valid.0 != nil && valid.1 == nil && valid.2 != nil,"valid directory after preflight refusals")
    let acknowledged = v.anchor
    need(code(m.create("valid",request:timedCreationAttributes(0o700),type:.directory).1) == Int(EEXIST) && anchorMatches(acknowledged,v.anchor),"directory duplicate refusal")
    let file = m.create("file"); need(file.2 != nil && file.1 == nil,"directory refusal regular parent setup")
    need(code(m.create(request:timedCreationAttributes(0o700),parent:file.2!,type:.directory).1) == Int(ENOTDIR),"directory non-directory parent")
    need(m.reclaim(valid.2!) == nil && code(m.create(request:timedCreationAttributes(0o700),parent:valid.2!,type:.directory).1) == Int(EINVAL),"directory reclaimed parent refusal")
    for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
        let result = namespaceAccess(v,valid.2!,access)
        need(result.0 == nil && code(result.1) == Int(EINVAL),"actual access refuses reclaimed directory")
    }
    m.close(); m.reopened("valid",inode:valid.2!.inode); m.reopened(inode:nil)
    for spec in 0..<7 {
        let p = try CreationMount(parent,"directory-policy-\(spec)",rootMode:spec == 0 ? 0o500 : spec == 1 ? 0o1700 : 0o700,
            rootFlags:spec == 2 ? 1 : 0,rootOwner:spec == 3 ? geteuid()+1 : geteuid(),acl:spec == 4,writable:spec != 5,enable:spec != 6)
        let a = timedCreationAttributes(0o700), anchor = p.volume.anchor
        if spec == 2 {
            need(namespaceAccess(p.volume,p.root,[.addFile,.addSubdirectory,.search]).1 == nil,"flagged parent directory creation rights")
            let created = p.create(request:a,type:.directory)
            need(created.2 != nil && created.1 == nil,"mkdir in supported flagged parent")
            p.close(); p.reopened(inode:created.2!.inode); continue
        }
        for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
            let result = namespaceAccess(p.volume,p.root,access)
            need(result.0 == nil && code(result.1) == Int(spec == 2 || spec == 4 ? ENOTSUP : EACCES) && anchorMatches(anchor,p.volume.anchor),"actual access retains owner, mode, ACL, flags and disabled-write refusals")
        }
        let result = p.create(request:a,type:.directory)
        need(result.0 == nil && code(result.1) == Int(spec == 2 || spec == 4 ? ENOTSUP : spec >= 5 ? EROFS : EACCES) && a.consumedAttributes.isEmpty && anchorMatches(anchor,p.volume.anchor),"directory real parent/write policy")
        p.close(); p.reopened(inode:nil)
    }
    let revoked = try CreationMount(parent,"directory-revoked"), revokedAnchor = revoked.volume.anchor
    revoked.resource.revoke(); need(code(revoked.create(request:timedCreationAttributes(0o700),type:.directory).1) == Int(EACCES) && anchorMatches(revokedAnchor,revoked.volume.anchor),"directory revoked resource preflight")
    for access: FSVolume.AccessMask in [.addFile,.addSubdirectory,[.addFile,.addSubdirectory,.search]] {
        let result = namespaceAccess(revoked.volume,revoked.root,access)
        need(result.0 == nil && code(result.1) == Int(EACCES) && anchorMatches(revokedAnchor,revoked.volume.anchor),"actual creation access refuses revoked resource")
    }
    revoked.close(); revoked.reopened(inode:nil)
}
func directoryFailures(_ parent: URL) throws {
    try initialDirectoryStageFailures(parent)
    for role in 0..<2 {
        let m = try CreationMount(parent,"directory-incomplete-\(role)",directory:role == 1), v = m.volume, before = v.anchor
        let parentItem = m.directory ?? m.root, originalParent = m.metadata(parentItem)
        var seen = 0, constructed = false
        m.serial {
            v.removeCommitReceiptForTesting = { _,_ in need(false,"directory abort used removal receipt hook") }
            v.preparedAttributesForTesting = { name,a in if name == "FSCreateItemResult" { if seen == role { a.invalidateAllProperties() }; seen += 1 } }
            v.rejectResultForTesting = { _ in constructed = true; return false }
        }
        let a = timedCreationAttributes(0o700), result = m.create(request:a,parent:m.directory,type:.directory)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && seen == role+1 && !constructed && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"each directory role invalidation rolls back before constructor")
        let outcome = v.createOutcomeForTesting; need(outcome.discarded && !outcome.releaseAttempted,"directory failed reserved pin discarded once")
        m.state(role == 1 ? 2 : 1); m.close(); m.reopened(parent:role == 1 ? (m.directory as! StallionItem).inode : 1,inode:nil); metadataReopened(m,originalParent.entry.inode,originalParent)
    }
    for scenario in 0..<5 {
        let m = try CreationMount(parent,"directory-failure-\(scenario)"), v = m.volume, before = v.anchor
        let originalParent = m.metadata(m.root)
        var constructed = false
        m.serial {
            v.removeCommitReceiptForTesting = { _,_ in need(false,"directory fault used removal receipt hook") }
            if scenario == 0 { v.rejectResultForTesting = { name in if name == "FSCreateItemResult" { constructed = true; return true }; return false } }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 4 { v.createCommitReceiptForTesting = { $0.fence_succeeded = 0 } }
        }
        if scenario == 2 || scenario == 3 { fault(4,Int32(scenario-1)) }
        let a = timedCreationAttributes(0o700), result = m.create(request:a,type:.directory), outcome = v.createOutcomeForTesting
        need(result.0 == nil && code(result.1) == Int(scenario == 1 ? EACCES : scenario == 2 || scenario == 3 ? ENOSPC : EIO) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"directory failure scenario \(scenario) actual=\(code(result.1))")
        if scenario == 0 { need(constructed,"actual directory constructor before injected rejection") }
        if scenario == 2 || scenario == 3 { need(hits() > 0 && outcome.original.status == (scenario == 2 ? SFS_IO : SFS_OUTCOME_UNKNOWN),"directory actual fence outcome") }
        fault(0,0)
        if scenario == 4 {
            need(outcome.commitSucceeded && outcome.commit.status == SFS_OK && outcome.commit.fence_succeeded == 3 && outcome.releaseAttempted && outcome.release.status == SFS_OK && !outcome.abortAttempted,"directory promoted release after actual C success")
            let token = v.createTokenForTesting!
            m.serial { var r = sfs_result(), stat = sfs_pin_stat(); need(sfs_image_pin_stat(m.coreHandle,token,&stat,&r) == SFS_INVALID && v.activeItemCount() == 1 && !v.createStateForTesting.pending,"unreturned directory pin released once without quarantine") }
        } else { need(outcome.discarded && !outcome.releaseAttempted,"directory discard never double releases") }
        m.close()
        if scenario == 4 {
            m.reopened(inode:2); creationTimesReopened(m,2,InitialTimes(a),originalParent,mode:a.mode)
            var h: OpaquePointer?, r = sfs_result(), metadata = sfs_metadata_entry()
            need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK && sfs_image_stat_metadata(h,0,2,&metadata,&r) == SFS_OK,"durable directory after rejected successful receipt")
            directoryMetadata(metadata,parent:1,mode:0o700); directoryNames(h!,2,[]); need(sfs_image_close(h,&r) == SFS_OK,"promoted directory reopen close")
        } else if scenario != 3 { m.reopened(inode:nil); metadataReopened(m,1,originalParent) }
    }
    for capacity in [UInt64(16384),UInt64(20480)] {
        let m = try CreationMount(parent,"directory-limit-\(capacity)",capacity:capacity,limit:2), v = m.volume
        let originalParent = m.metadata(m.root)
        m.serial { var info = sfs_image_information(), r = sfs_result(); need(sfs_image_get_information(m.coreHandle,&info,&r) == SFS_OK && r.committed_end == 16384 && info.append_headroom == capacity-16384,"directory capacity setup geometry") }
        let a = timedCreationAttributes(0o700), result = m.create(request:a,type:.directory), outcome = v.createOutcomeForTesting
        need(result.0 == nil && code(result.1) == Int(ENOSPC) && outcome.original.status == SFS_LIMIT && outcome.original.limit_reason == SFS_LIMIT_APPEND_CAPACITY && a.consumedAttributes.isEmpty,"actual directory append capacity refusal")
        need(outcome.beginAttempted && outcome.beginSucceeded == (capacity == 20480) && outcome.discarded == (capacity == 20480) && outcome.releaseAttempted == (capacity == 16384),"directory begin reservation versus mutation discard")
        m.state(1,cap:2); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
}
func directoryQueuedFailure(_ parent: URL) throws {
    let m = try CreationMount(parent,"directory-queued"), v = m.volume, before = v.anchor
    let originalParent = m.metadata(m.root)
    let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), finished = DispatchGroup()
    var preflights = 0, cleared = false
    v.enqueue { v.createStageForTesting = { stage,_ in if stage == "preflight" { preflights += 1 }; if stage == "inserted" { throw POSIXError(.ENOMEM) } }
        held.signal(); need(release.wait(timeout:.now()+20) == .success,"resume queued directory")
    }
    need(held.wait(timeout:.now()+20) == .success,"hold queued directory")
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid())), first = timedCreationAttributes(), next = timedCreationAttributes(0o700)
    finished.enter(); v.createResultForTesting(FSFileName(string:"first"),directory:m.root,attributes:first,caller:caller) { result,error in
        need(result == nil && code(error) == Int(ENOMEM),"preceding file creation fails"); v.createStageForTesting = nil; cleared = true; finished.leave()
    }
    finished.enter(); v.createResultForTesting(FSFileName(string:"next"),type:.directory,directory:m.root,attributes:next,caller:caller) { result,error in
        need(cleared && result == nil && code(error) == Int(ENOMEM),"queued directory preserves first failure after injection cleared"); finished.leave()
    }
    need(v.linkBudgetForTesting.0 == 2 && v.linkBudgetForTesting.1 == 2 * ReadOnlyLimits.callbackOverhead + 9,"both kind callbacks admitted and charged")
    release.signal(); need(finished.wait(timeout:.now()+20) == .success,"queued directory replies")
    m.serial { need(preflights == 1 && first.consumedAttributes.isEmpty && next.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"queued error precedes directory reservation/begin") }
    m.state(1); m.absent("first"); m.absent("next"); m.close(); m.reopened("first",inode:nil); m.reopened("next",inode:nil); metadataReopened(m,1,originalParent)
}
#endif

#if STALLION_CONTEXT_HANDLERS
// Owned real-core setup; rename itself always uses the contextual adapter path.
final class RenameFixture {
    let mount: CreationMount, from: StallionItem, to: StallionItem, item: StallionItem
    let child: StallionItem?
    let target: Data?
    init(_ parent: URL, _ name: String, directory: Bool = false, target: Data? = nil,
         capacity: UInt64 = 1024 * 1024, limit: Int = 6) throws {
        let m = try CreationMount(parent,name,capacity:capacity,limit:limit); mount = m
        self.target = target
        m.serial {
            try! m.volume.diagnosticMutationForTesting { h,r in
                var initial = sfs_metadata_initial(), a: UInt64 = 0, b: UInt64 = 0, inode: UInt64 = 0
                initial.mode = UInt32(S_IFDIR) | 0o700; initial.uid = geteuid(); initial.gid = getegid()
                need(sfs_image_add_metadata(h,1,"A",1,SFS_DIRECTORY,&initial,&a,&r) == SFS_OK,"rename source parent fixture")
                need(sfs_image_add_metadata(h,1,"B",1,SFS_DIRECTORY,&initial,&b,&r) == SFS_OK,"rename destination parent fixture")
                if target == nil {
                    initial.mode = directory ? UInt32(S_IFDIR) | 0o700 : UInt32(S_IFREG) | 0o600
                    need(sfs_image_add_metadata(h,a,"old",3,directory ? SFS_DIRECTORY : SFS_FILE,&initial,&inode,&r) == SFS_OK,"rename source fixture")
                    if directory {
                        initial.mode = UInt32(S_IFREG) | 0o600
                        let directoryID = inode
                        need(sfs_image_add_metadata(h,directoryID,"child",5,SFS_FILE,&initial,&inode,&r) == SFS_OK,"nonempty moved directory fixture")
                    }
                    need(sfs_image_write(h,inode,0,"original",8,&r) == SFS_OK,"rename retained data fixture")
                }
            }
        }
        let a = m.lookup("A") as! StallionItem, b = m.lookup("B") as! StallionItem
        let source: StallionItem
        if let target {
            let created = createSymlink(m,FSFileName(data:target),name:"old",parent:a)
            need(created.0 != nil && created.1 == nil && created.2 != nil,"contextually created rename symlink")
            source = created.2!
        } else { source = m.lookup("old",parent:a) as! StallionItem }
        let nested = directory ? m.lookup("child",parent:source) as? StallionItem : nil
        from = a; to = b; item = source; child = nested
        m.returned.append(contentsOf:[a,b]); if target == nil { m.returned.append(source) }
        if let nested { m.returned.append(nested) }
    }
    func rename(_ old: String = "old", _ new: String = "new", source: FSItem? = nil,
                from oldParent: FSItem? = nil, to newParent: FSItem? = nil, over: FSItem? = nil,
                caller: CallerIdentity? = nil) -> (FSRenameItemResult?,Error?) {
        wait { done in mount.volume.renameResultForTesting(source ?? item,sourceDirectory:oldParent ?? from,sourceName:FSFileName(string:old),
            destinationName:FSFileName(string:new),destinationDirectory:newParent ?? to,overItem:over,
            caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    }
    func victim(directory: Bool = false, target: Data? = nil, sameParent: Bool = false) -> StallionItem {
        let parent = sameParent ? from : to
        if let target {
            let result = createSymlink(mount,FSFileName(data:target),name:"new",parent:parent)
            need(result.0 != nil && result.1 == nil && result.2 != nil,"rename victim symlink setup"); return result.2!
        }
        let result = mount.create("new",request:creationAttributes(directory ? 0o700 : 0o600),parent:parent,type:directory ? .directory : .file)
        need(result.0 != nil && result.1 == nil && result.2 != nil,"rename victim setup")
        let item = result.2!
        if !directory { mount.serial { try! self.mount.volume.diagnosticMutationForTesting { h,r in
            need(sfs_image_write(h,item.inode,0,"victim",6,&r) == SFS_OK,"rename victim original bytes")
        } } }
        return item
    }
    func binding(_ name: String, parent: StallionItem, inode: UInt64?) {
        mount.serial { var entry = sfs_entry(), r = sfs_result(); let bytes = Data(name.utf8)
            let status = bytes.withUnsafeBytes { sfs_image_lookup(self.mount.coreHandle,0,parent.inode,$0.baseAddress,$0.count,&entry,&r) }
            need(inode == nil ? status == SFS_NOT_FOUND : status == SFS_OK && entry.inode == inode!,"rename exact edge \(name)")
        }
    }
    func heldMetadata(_ item: StallionItem) -> sfs_metadata_entry {
        var value = sfs_pin_stat()
        mount.serial { var r = sfs_result(); need(sfs_image_pin_stat(self.mount.coreHandle,item.pin!,&value,&r) == SFS_OK,"rename held pin metadata") }
        return value.metadata
    }
    func names(_ old: String?, _ new: String?, newParent: UInt64? = nil) {
        mount.serial {
            var e = sfs_entry(), r = sfs_result()
            for (parent,name,present) in [(self.from.inode,"old",old != nil),(newParent ?? self.to.inode,new ?? "new",new != nil)] {
                let bytes = Data(name.utf8), status = bytes.withUnsafeBytes { sfs_image_lookup(self.mount.coreHandle,0,parent,$0.baseAddress,$0.count,&e,&r) }
                need(present ? status == SFS_OK && e.inode == self.item.inode : status == SFS_NOT_FOUND,"rename exact committed names")
            }
        }
    }
    func unchanged(_ before: sfs_result) {
        need(anchorMatches(before,mount.volume.anchor),"rename refusal/rollback preserves anchor")
        names("old",nil); mount.state(child == nil ? 4 : 5,cap:6)
        if let target { mount.serial { symlinkBytes(self.mount.coreHandle,self.item.inode,target) } }
    }
    func reopened(_ name: String = "old", parent: UInt64? = nil) {
        if let target { symlinkReopened(mount,name,parent:parent ?? from.inode,inode:item.inode,target:target) }
        else { mount.reopened(name,parent:parent ?? from.inode,inode:item.inode,bytes:child == nil ? Data("original".utf8) : nil) }
    }
}
func contextualRenames(_ parent: URL) throws {
    let required = FSRenameItemResult.requestedAttributes.wantedAttributes
#if STALLION_RESULT_MASK_TRACE
    let raw = UInt(bitPattern:required.rawValue)
    resultMaskTrace("FSRenameItemResult original=0x\(String(raw,radix:16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff),radix:16)) explicit=0x0")
#endif
    let cases: [(Bool,Data?)] = [(false,nil),(true,nil),(false,Data("../target".utf8)),
                                (false,Data("/missing/absolute".utf8)),(false,Data([0xff,47,0x80]))]
    for (index,entry) in cases.enumerated() {
        let (directory,target) = entry
        let f = try RenameFixture(parent,"rename-success-\(index)",directory:directory,target:target), m = f.mount, v = m.volume
        let operands = [f.item,f.from,f.to], tokens = operands.map { $0.pin! }
        var snapshots: [FSItem.Attributes] = [], beforeCommit = true, constructors = 0
        m.serial {
            f.item.retainedModes = directory || target != nil ? [] : [.read,.write]
            v.createStageForTesting = { _,_ in need(false,"rename entered creation") }
            v.createCommitReceiptForTesting = { _ in need(false,"rename entered creation receipt") }
            v.removeCommitReceiptForTesting = { _,_ in need(false,"rename entered removal receipt") }
            v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { need(beforeCommit,"rename snapshots precommit"); snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSRenameItemResult" { need(beforeCommit && snapshots.count == 3,"actual rename constructor has three prepared roles"); constructors += 1 }; return false }
            v.diagnosticBeforeCommit = { beforeCommit = false }
        }
        func move(_ old: String,_ new: String,_ oldParent: FSItem,_ newParent: FSItem) -> FSRenameItemResult {
            let prior = constructors; m.serial { snapshots = []; beforeCommit = true }
            let result = f.rename(old,new,from:oldParent,to:newParent)
            need(result.1 == nil && result.0 != nil && constructors == prior+1 && snapshots.count == 3 && !beforeCommit,"actual rename result error=\(code(result.1)) roles=\(snapshots.count) constructors=\(constructors)")
            need(snapshots[0] !== snapshots[1] && snapshots[0] !== snapshots[2] && snapshots[1] !== snapshots[2],"three independent role snapshots even for same parent")
            for (a,item) in zip(snapshots,[f.item,oldParent,newParent]) { checkPreparedAttributes(a,m.metadata(item),required:required) }
            need(m.lookup(new,parent:newParent) === f.item,"rename preserves canonical object")
            if let target {
                let metadata = m.metadata(f.item)
                need(metadata.entry.kind == SFS_SYMLINK && metadata.entry.size == UInt64(target.count) && metadata.link_count == 1 && metadata.entry.parent == (newParent as! StallionItem).inode,"rename preserves symlink metadata and new parent")
                symlinkReadback(m,f.item,target)
            }
            m.serial { var entry = sfs_entry(), r = sfs_result(); let bytes = Data(old.utf8)
                need(bytes.withUnsafeBytes { sfs_image_lookup(m.coreHandle,0,(oldParent as! StallionItem).inode,$0.baseAddress,$0.count,&entry,&r) } == SFS_NOT_FOUND,"old renamed name absent")
            }
            m.state(directory ? 5 : 4,cap:6); return result.0!
        }
        let first = move("old","same",f.from,f.from), retained = snapshots
        let retainedMetadata = [m.metadata(f.item),m.metadata(f.from),m.metadata(f.from)]
        _ = move("same","cross",f.from,f.to)
        _ = move("cross","root-move",f.to,m.root)
        _ = move("root-move","final",m.root,f.from)
        for (a,metadata) in zip(retained,retainedMetadata) { checkPreparedAttributes(a,metadata,required:required) }
        for (item,token) in zip(operands,tokens) { need(sameBytes(item.pin!,token),"rename never replaces returned pins") }
        need(f.item.retainedModes == (directory || target != nil ? [] : [.read,.write]),"rename preserves retained open modes")
        let dataItem = f.child ?? f.item
        m.serial { if target == nil { need(try! v.diagnosticReadForTesting(dataItem,length:16) == Data("original".utf8),"moved data survives") }
            directoryNames(m.coreHandle,f.from.inode,["final"]); directoryNames(m.coreHandle,f.to.inode,[])
            if directory { directoryNames(m.coreHandle,f.item.inode,["child"]) }
        }
        if let child = f.child { need(m.lookup("child",parent:f.item) === child && m.metadata(child).entry.parent == f.item.inode,"descendant canonical parent survives move"); directoryMetadata(m.metadata(f.item),parent:f.from.inode,mode:0o700) }
        withExtendedLifetime(first) {}
        m.close(); m.reopened("old",parent:f.from.inode,inode:nil); f.reopened("final")
        if let child = f.child { m.reopened("child",parent:f.item.inode,inode:child.inode,bytes:Data("original".utf8)) }
        var h: OpaquePointer?, r = sfs_result(), value = sfs_metadata_entry()
        need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK && sfs_image_stat_metadata(h,0,f.item.inode,&value,&r) == SFS_OK && value.entry.parent == f.from.inode && value.link_count == 1,"reopened moved metadata")
        if directory { directoryMetadata(value,parent:f.from.inode,mode:0o700) }
        need(sfs_image_close(h,&r) == SFS_OK,"rename metadata reopen close")
    }
    try renameRefusals(parent); try renamePolicies(parent); try renameFailures(parent,required:required); try renameQueued(parent)
    try renameReplacements(parent,required:required); try renameReplacementRefusals(parent)
    try renameReplacementFailures(parent,required:required); try renameReplacementQueued(parent)
}
func renameRefusals(_ parent: URL) throws {
    for symlink in [false,true] {
    let f = try RenameFixture(parent,"rename-refusals-\(symlink)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume, before = v.anchor
    var prepared = false
    m.serial { v.diagnosticBeforePrepare = { prepared = true } }
    need(code(f.rename(over:f.item).1) == Int(ESTALE),"missing supplied victim edge refused")
    need(code(f.rename(source:f.to).1) == Int(ESTALE),"wrong actual source identity refused")
    need(code(f.rename("missing").1) == Int(ENOENT),"missing old name refused")
    need(code(f.rename(source:m.root).1) == Int(ENOTSUP),"root rename refused")
    need(code(f.rename(from:f.item).1) == Int(ENOTDIR) && code(f.rename(to:f.item).1) == Int(ENOTDIR),"both rename parents must be directories")
    for role in 0..<3 {
        let foreign = StallionItem(role == 0 ? f.item.inode : role == 1 ? f.from.inode : f.to.inode)
        need(code(f.rename(source:role == 0 ? foreign : nil,from:role == 1 ? foreign : nil,to:role == 2 ? foreign : nil).1) == Int(EINVAL),"foreign rename operand \(role)")
    }
    for name in ["", ".", "..", "bad/name", String(repeating:"n",count:256)] {
        let expected = name.utf8.count > 255 ? ENAMETOOLONG : EINVAL
        need(code(f.rename(name).1) == Int(expected) && code(f.rename("old",name).1) == Int(expected),"both rename components validated")
    }
    for caller in [CallerIdentity(uid:-1,gid:0),CallerIdentity(uid:Int(geteuid()),gid:-1),CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid()))] {
        need(code(f.rename(caller:caller).1) == Int(EACCES),"rename contextual identity")
    }
    need(!prepared,"preflight errors never reach prepare"); f.unchanged(before)
    m.serial { v.diagnosticBeforePrepare = nil }
    for role in 0..<3 {
        let old: StallionItem = role == 0 ? f.item : role == 1 ? f.from : f.to
        need(m.reclaim(old) == nil,"reclaim rename operand")
        need(code(f.rename(source:role == 0 ? old : m.lookup("old",parent:m.lookup("A")),from:role == 1 ? old : m.lookup("A"),to:role == 2 ? old : m.lookup("B")).1) == Int(EINVAL),"reclaimed rename operand \(role)")
        // Restore canonical map ownership only through a real lookup; retain every newly returned object for cleanup.
        let replacement = role == 0 ? m.lookup("old",parent:m.lookup("A")) : m.lookup(role == 1 ? "A" : "B")
        m.returned.append(replacement)
    }
    m.close(); f.reopened()
    }
    let aliases = try Fixture(parent,"rename-types"), a = try Mounted(aliases,itemLimit:3)
    a.serial {
        try! a.volume.diagnosticMutationForTesting { h,r in
            need(sfs_image_link(h,(a.link as! StallionItem).inode,1,"link-alias",10,&r) == SFS_OK,"true second symlink name fixture")
        }
        var r = sfs_result()
        var metadata = sfs_metadata_entry()
        need(sfs_image_stat_metadata(a.coreHandle,0,(a.link as! StallionItem).inode,&metadata,&r) == SFS_OK && metadata.link_count == 2,"observe committed multiply linked symlink before rename")
    }
    for item in [a.file,a.link] {
        let name = item === a.file ? "file" : "link"
        let result: (FSRenameItemResult?,Error?) = wait { done in a.volume.renameResultForTesting(item,sourceDirectory:a.root,sourceName:FSFileName(string:name),destinationName:FSFileName(string:name+"-moved"),destinationDirectory:a.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(result.0 != nil && result.1 == nil,"multiply named source rename succeeds")
    }
    a.serial { var entry = sfs_entry(), metadata = sfs_metadata_entry(), r = sfs_result()
        for name in ["link-moved","link-alias"] { let bytes = Data(name.utf8)
            need(bytes.withUnsafeBytes { sfs_image_lookup(a.coreHandle,0,1,$0.baseAddress,$0.count,&entry,&r) } == SFS_OK && entry.inode == (a.link as! StallionItem).inode,"both remaining symlink names retain identity")
        }
        for name in ["file","link"] { let bytes = Data(name.utf8); need(bytes.withUnsafeBytes { sfs_image_lookup(a.coreHandle,0,1,$0.baseAddress,$0.count,&entry,&r) } == SFS_NOT_FOUND,"moved alias old edge absent") }
        need(sfs_image_stat_metadata(a.coreHandle,0,(a.link as! StallionItem).inode,&metadata,&r) == SFS_OK && metadata.link_count == 2,"moved symlink keeps both links")
        symlinkBytes(a.coreHandle,(a.link as! StallionItem).inode,Data("file".utf8))
    }
    a.close(); namespaceReopened(aliases,"file",inode:nil); namespaceReopened(aliases,"file-moved",inode:aliases.id); namespaceReopened(aliases,"alias",inode:aliases.id)
    for name in ["link-moved","link-alias"] { namespaceReopened(aliases,name,inode:(a.link as! StallionItem).inode) }
    var reopened: OpaquePointer?, receipt = sfs_result(), linkedMetadata = sfs_metadata_entry()
    need(sfs_image_open_readonly(aliases.url.path,"image.sfs",&reopened,&receipt) == SFS_OK &&
         sfs_image_stat_metadata(reopened,0,(a.link as! StallionItem).inode,&linkedMetadata,&receipt) == SFS_OK && linkedMetadata.link_count == 2,"reopened refused symlink retains both links")
    symlinkBytes(reopened!,(a.link as! StallionItem).inode,Data("file".utf8))
    need(sfs_image_close(reopened,&receipt) == SFS_OK,"close hardlinked symlink readback")
    for descendant in [false,true] {
        let cycle = try RenameFixture(parent,"rename-cycle-\(descendant)",directory:true), c = cycle.mount, anchor = c.volume.anchor
        let result = descendant ? cycle.rename("A","descendant",source:cycle.from,from:c.root,to:cycle.item) : cycle.rename("old","self",to:cycle.item)
        need(result.0 == nil && code(result.1) == Int(EINVAL),"self/descendant move rejected")
        need(c.volume.diagnosticSnapshot().2 == nil,"cycle refusal is local to the rename")
        cycle.unchanged(anchor)
        c.serial {
            var info = sfs_image_information(), receipt = sfs_result()
            need(sfs_image_get_information(c.coreHandle,&info,&receipt) == SFS_OK && receipt.transaction_active == 0 &&
                 receipt.poisoned == 0 && anchorMatches(anchor,receipt),"cycle refusal leaves the committed image ready")
            directoryNames(c.coreHandle,cycle.item.inode,["child"])
        }
        let syncError: Error? = wait { c.volume.synchronize(flags:.wait,replyHandler:$0) }
        need(syncError == nil,"volume synchronizes after rejected move")
        let moved = cycle.rename()
        need(moved.0 != nil && moved.1 == nil && c.volume.anchor.generation == anchor.generation + 1,
             "legal move commits once after rejected move")
        c.close(); c.reopened("old",parent:cycle.from.inode,inode:nil); cycle.reopened("new",parent:cycle.to.inode)
        c.reopened("child",parent:cycle.item.inode,inode:cycle.child!.inode,bytes:Data("original".utf8))
    }
}
func renamePolicies(_ parent: URL) throws {
    // Source and each distinct parent are independently denied; no shared-parent shortcut.
    for symlink in [false,true] {
    for role in 0..<3 { for policy in 0..<(role == 0 ? 4 : 6) {
        let f = try RenameFixture(parent,"rename-policy-\(symlink)-\(role)-\(policy)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume
        let operand = role == 0 ? f.item : role == 1 ? f.from : f.to
        m.serial { try! v.diagnosticMutationForTesting { h,r in
            if policy == 3 { need(sfs_image_set_xattr(h,operand.inode,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"rename ACL policy setup") }
            else {
                var change = sfs_metadata_update()
                if policy == 0 { change.fields = UInt32(SFS_META_UID.rawValue); change.uid = geteuid()+1 }
                else if policy == 1 { change.fields = UInt32(SFS_META_FLAGS.rawValue); change.flags = 1 }
                else { change.fields = UInt32(SFS_META_MODE.rawValue); change.mode = role == 0 ? UInt32(symlink ? S_IFLNK : S_IFREG) | 0o6600 : UInt32(S_IFDIR) | (policy == 2 ? 0o1700 : policy == 4 ? 0o500 : 0o600) }
                need(sfs_image_set_metadata(h,operand.inode,&change,&r) == SFS_OK,"rename metadata policy setup")
            }
        } }
        if policy == 1 {
            need(f.rename().1 == nil,"supported flags on rename source or either parent")
            m.close(); f.reopened("new",parent:f.to.inode); continue
        }
        let before = v.anchor, result = f.rename()
        need(result.0 == nil && code(result.1) == Int(policy == 1 || policy == 3 ? ENOTSUP : EACCES),"rename isolated role policy \(role)/\(policy)")
        f.unchanged(before); m.close(); f.reopened()
    } }
    }
    for spec in 0..<3 {
        let f = try RenameFixture(parent,"rename-gate-\(spec)"), m = f.mount
        if spec == 2 { let before = m.volume.anchor; m.resource.revoke(); need(code(f.rename().1) == Int(EACCES) && anchorMatches(before,m.volume.anchor),"revoked rename gate"); m.close() }
        else {
            m.close(); var h: OpaquePointer?, r = sfs_result()
            let status = spec == 0 ? sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) : sfs_image_open(m.url.path,"image.sfs",&h,&r)
            need(status == SFS_OK,"rename unbound gate open")
            let resource = FSPathURLResource(url:m.url,writable:spec != 0), v = StallionVolume(identity: fixtureFileSystemIdentity, admission:.forTesting(handle:h!,anchor:r),resource:resource,scope:false,queue:DispatchQueue(label:"sfs.rename.gate"))
            let activation: (FSItem?,Error?) = wait { done in v.activate { done(($0,$1)) } }; need(activation.1 == nil,"rename gate activate")
            let mounted: Error? = wait { v.mount(arguments:[],replyHandler:$0) }; need(mounted == nil,"rename gate mount")
            let result: (FSRenameItemResult?,Error?) = wait { done in v.renameResultForTesting(activation.0!,sourceDirectory:activation.0!,sourceName:FSFileName(string:"A"),destinationName:FSFileName(string:"new"),destinationDirectory:activation.0!,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
            need(result.0 == nil && code(result.1) == Int(EROFS) && anchorMatches(r,v.anchor),"RO or missing exact UUID refuses before operands")
            let _: Bool = wait { done in v.unmount { done(true) } }
            let consumed: Bool = wait { done in v.enqueue { done(v.unload().consumed) } }; need(consumed,"unbound rename gate close")
        }
        m.reopened("old",parent:f.from.inode,inode:f.item.inode,bytes:Data("original".utf8))
    }
}
func renameFailures(_ parent: URL, required: FSItem.Attribute) throws {
    need(!required.isEmpty,"actual rename requirements must be observed")
    for symlink in [false,true] {
    for role in 0..<3 {
        let f = try RenameFixture(parent,"rename-incomplete-\(symlink)-\(role)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume, before = v.anchor
        let token = f.item.pin!
        var index = 0, constructed = false
        m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { if index == role { a.invalidateAllProperties() }; index += 1 } }
            v.rejectResultForTesting = { _ in constructed = true; return false }
        }
        let result = f.rename()
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && index == role+1 && !constructed,"rename role \(role) fails completeness before constructor")
        f.unchanged(before)
        m.serial { need(v.ownsForTesting(f.item) && sameBytes(token,f.item.pin!),"incomplete rename result preserves returned pin") }
        m.close(); f.reopened(); m.reopened("new",parent:f.to.inode,inode:nil)
    }
    for scenario in 0..<4 {
        let f = try RenameFixture(parent,"rename-failure-\(symlink)-\(scenario)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume, before = v.anchor
        let token = f.item.pin!; var constructed = false
        m.serial {
            v.createCommitReceiptForTesting = { _ in need(false,"rename failure creation receipt") }; v.removeCommitReceiptForTesting = { _,_ in need(false,"rename failure removal receipt") }
            v.rejectResultForTesting = { name in if name == "FSRenameItemResult" { constructed = true; return scenario == 0 }; return false }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario >= 2 { v.diagnosticBeforeCommit = { fault(4,Int32(scenario-1)) } }
        }
        let result = f.rename()
        need(result.0 == nil && code(result.1) == Int(scenario == 0 ? EIO : scenario == 1 ? EACCES : ENOSPC) && constructed && anchorMatches(before,v.anchor),"rename failure \(scenario) error=\(code(result.1)) actual constructor reached")
        if scenario >= 2 { need(hits() > 0 && v.diagnosticSnapshot().2?.result.status == (scenario == 2 ? SFS_IO : SFS_OUTCOME_UNKNOWN),"actual rename fence failure versus uncertain outcome") }
        fault(0,0)
        m.serial { need(v.ownsForTesting(f.item) && sameBytes(token,f.item.pin!) && !v.createStateForTesting.pending && !v.createStateForTesting.quarantine,"rename failures never clean up returned pins") }
        if scenario < 2 { f.unchanged(before) }
        m.close()
        if scenario != 3 { f.reopened(); m.reopened("new",parent:f.to.inode,inode:nil) }
        // OUTCOME_UNKNOWN is retained without asserting either durable namespace.
    }
    }
    // Root-only plus one empty file commits eight cells: 4 initial + inode/name/namespace/commit.
    // At heights hi=hn=1, rename reserves delete6 + insert9 + inode1 + namespace/commit2 =18 cells.
    for capacity in [UInt64(32768),UInt64(36864)] {
        let m = try CreationMount(parent,"rename-limit-\(capacity)",capacity:capacity,limit:2), v = m.volume
        let created = m.create("old"); need(created.0 != nil && created.1 == nil && created.2 != nil,"capacity rename source creation")
        let item = created.2!, before = v.anchor
        m.serial { var info = sfs_image_information(), r = sfs_result(); need(sfs_image_get_information(m.coreHandle,&info,&r) == SFS_OK && r.committed_end == 32768 && info.append_headroom == capacity-32768,"rename actual fixture geometry zero/one free cell") }
        let result: (FSRenameItemResult?,Error?) = wait { done in v.renameResultForTesting(item,sourceDirectory:m.root,sourceName:FSFileName(string:"old"),destinationName:FSFileName(string:"new"),destinationDirectory:m.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        let receipt = v.diagnosticSnapshot().2!.result
        need(result.0 == nil && code(result.1) == Int(ENOSPC) && receipt.status == SFS_LIMIT && receipt.limit_reason == SFS_LIMIT_APPEND_CAPACITY && receipt.phase == SFS_PHASE_ADMISSION && receipt.transaction_active == 0 && anchorMatches(before,v.anchor),"real begin/rename reservation capacity failure")
        m.state(2,cap:2); m.close(); m.reopened("old",inode:item.inode); m.reopened("new",inode:nil)
    }
}
func renameQueued(_ parent: URL) throws {
    for symlink in [false,true] {
    for occupied in [false,true] {
        let f = try RenameFixture(parent,"rename-stale-\(symlink)-\(occupied)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume
        let token = f.item.pin!
        let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), finished = DispatchGroup()
        var replacement: UInt64 = 0, substituted = false, after = v.anchor
        v.enqueue { held.signal(); need(release.wait(timeout:.now()+20) == .success,"resume stale rename queue") }
        need(held.wait(timeout:.now()+20) == .success,"hold stale rename queue")
        v.enqueue {
            try! v.diagnosticMutationForTesting { h,r in
                if !occupied { need(sfs_image_rename_replace(h,f.from.inode,"old",3,f.item.inode,f.from.inode,"retained",8,0,&r) == SFS_OK,"move retained original away from stale name") }
                var initial = sfs_metadata_initial(); initial.mode = UInt32(S_IFREG) | 0o600; initial.uid = geteuid(); initial.gid = getegid()
                let name = occupied ? "new" : "old"
                need(sfs_image_add_metadata(h,occupied ? f.to.inode : f.from.inode,name,3,SFS_FILE,&initial,&replacement,&r) == SFS_OK,"commit real stale name replacement")
            }
            after = v.anchor; substituted = true
        }
        finished.enter(); v.renameResultForTesting(f.item,sourceDirectory:f.from,sourceName:FSFileName(string:"old"),destinationName:FSFileName(string:"new"),destinationDirectory:f.to,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
            need(substituted && result == nil && code(error) == Int(occupied ? EEXIST : ESTALE) && anchorMatches(after,v.anchor),"queued exact source/absent target rechecked"); finished.leave()
        }
        release.signal(); need(finished.wait(timeout:.now()+20) == .success,"stale rename reply")
        m.serial { need(v.ownsForTesting(f.item) && sameBytes(token,f.item.pin!),"queued refusal preserves canonical source pin"); if let target = f.target { symlinkBytes(m.coreHandle,f.item.inode,target) } }
        m.state(4,cap:6); m.close()
        m.reopened(occupied ? "new" : "old",parent:occupied ? f.to.inode : f.from.inode,inode:replacement)
        f.reopened(occupied ? "old" : "retained")
    }
    let f = try RenameFixture(parent,"rename-queued-failure-\(symlink)",target:symlink ? Data("../target".utf8) : nil), m = f.mount, v = m.volume, before = v.anchor
    let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), finished = DispatchGroup()
    var cleared = false, preflights = 0
    v.enqueue { v.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) }; v.renamePreflightForTesting = { preflights += 1 }; held.signal(); need(release.wait(timeout:.now()+20) == .success,"resume queued rename") }
    need(held.wait(timeout:.now()+20) == .success,"hold queued rename")
    finished.enter()
    if symlink {
        v.renameResultForTesting(f.item,sourceDirectory:f.from,sourceName:FSFileName(string:"old"),destinationName:FSFileName(string:"first"),destinationDirectory:f.to,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
            need(result == nil && code(error) == Int(ENOMEM),"preceding symlink rename error retained"); v.diagnosticBeforePrepare = nil; cleared = true; finished.leave()
        }
    } else {
        v.writeCountForTesting(contents:Data([1]),to:f.item,at:0) { count,error in
            need(count == 0 && code(error) == Int(ENOMEM),"preceding write error retained"); v.diagnosticBeforePrepare = nil; cleared = true; finished.leave()
        }
    }
    finished.enter(); v.renameResultForTesting(f.item,sourceDirectory:f.from,sourceName:FSFileName(string:"old"),destinationName:FSFileName(string:"new"),destinationDirectory:f.to,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
        need(cleared && result == nil && code(error) == Int(ENOMEM),"queued rename blocked after injection cleared"); finished.leave()
    }
    need(v.linkBudgetForTesting.0 == 2 && v.linkBudgetForTesting.1 == 2 * ReadOnlyLimits.callbackOverhead + (symlink ? 14 : 7),"both callback payloads charged")
    release.signal(); need(finished.wait(timeout:.now()+20) == .success,"queued rename replies")
    m.serial { need(preflights == (symlink ? 1 : 0),"queued delivery guard before later rename preflight") }; f.unchanged(before); m.close(); f.reopened()
    }
    let arithmetic = CallbackBudget()
    need(!arithmetic.acquire(Int.max) && arithmetic.isEmpty,"overflow-sized retained payload cannot enter budget")
    let b = try RenameFixture(parent,"rename-budget"), bm = b.mount, bv = bm.volume
    let stopped = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
    let old = String(repeating:"s",count:255), new = String(repeating:"d",count:255)
    bv.enqueue { stopped.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume saturated rename queue") }
    need(stopped.wait(timeout:.now()+20) == .success,"hold saturated rename queue")
    // The adapter-only hold is uncharged; 256 queued renames fill the callback slots.
    for _ in 0..<ReadOnlyLimits.callbacks {
        replies.enter(); bv.renameResultForTesting(b.item,sourceDirectory:b.from,sourceName:FSFileName(string:old),destinationName:FSFileName(string:new),destinationDirectory:b.to,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
            need(result == nil && code(error) == Int(ENOENT),"bounded maximum-component rename returns missing source"); replies.leave()
        }
    }
    need(bv.linkBudgetForTesting.0 == ReadOnlyLimits.callbacks && bv.linkBudgetForTesting.1 == ReadOnlyLimits.callbacks * ReadOnlyLimits.callbackOverhead + ReadOnlyLimits.callbacks*510,"both maximum names charged at slot boundary")
    need(code(b.rename(old,new).1) == Int(EAGAIN),"saturated rename rejected synchronously")
    resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"bounded saturated rename drain")
    bm.state(4,cap:6); b.names("old",nil); bm.close()
}
func renameReplacements(_ parent: URL, required: FSItem.Attribute) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    // Directory-on-directory and every file/symlink pairing, in both parent layouts.
    for (index,kinds) in [(false,false),(false,true),(true,false),(true,true)].enumerated() {
    for sameParent in [false,true] {
        let f = try RenameFixture(parent,"rename-replace-\(index)-\(sameParent)",target:kinds.0 ? Data("source-target".utf8) : nil,limit:10)
        let m = f.mount, v = m.volume, victim = f.victim(target:kinds.1 ? Data("victim-target".utf8) : nil,sameParent:sameParent)
        let destination = sameParent ? f.from : f.to, tokens = [f.item,f.from,f.to,victim].map { $0.pin! }
        var snapshots: [FSItem.Attributes] = [], constructed = false, committing = false
        m.serial {
            victim.retainedModes = kinds.1 ? [] : [.read,.write]
            v.diagnosticBeforePrepare = { need(victim.lastKnownParent == nil,"replacement candidate is not published during prepare") }
            v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { need(!committing && victim.lastKnownParent == nil,"four replacement roles precede commit"); snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSRenameItemResult" { need(snapshots.count == 4 && !committing,"actual replacement constructor receives four validated snapshots"); constructed = true }; return false }
            v.diagnosticBeforeCommit = { need(victim.lastKnownParent == nil,"no replacement witness before verified commit"); committing = true }
        }
        let result = f.rename(to:destination,over:victim)
        need(result.0 != nil && result.1 == nil && constructed && committing && snapshots.count == 4,"real full-mask file/symlink replacement result")
        for i in snapshots.indices { for j in snapshots.indices where i != j { need(snapshots[i] !== snapshots[j],"replacement roles are independent snapshots") } }
        for (a,item) in zip(snapshots.prefix(3),[f.item,f.from,destination]) { checkPreparedAttributes(a,m.metadata(item),required:required) }
        let detached = f.heldMetadata(victim)
        checkPreparedAttributes(snapshots[3],detached,required:required,retainedParent:destination.inode)
        need(detached.link_count == 0 && detached.entry.parent == 0 && detached.entry.name_length == 0 && victim.lastKnownParent?.parent == destination.inode,"victim core detached; committed informational parent only")
        for (item,token) in zip([f.item,f.from,f.to,victim],tokens) { need(sameBytes(item.pin!,token),"replacement preserves every returned pin") }
        f.binding("old",parent:f.from,inode:nil); f.binding("new",parent:destination,inode:f.item.inode)
        need(m.lookup("new",parent:destination) === f.item,"destination lookup returns moved source, not held victim")
        m.serial { v.preparedAttributesForTesting = nil; v.rejectResultForTesting = nil; v.diagnosticBeforePrepare = nil; v.diagnosticBeforeCommit = nil }
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.size,.fileID,.parentID,.linkCount]
        func held() -> (FSGetAttributesResult?,Error?) { wait { done in v.attributesResultForTesting(request,item:victim,caller:caller) { done(($0,$1)) } } }
        let heldResult = held()
        need(heldResult.0 != nil && heldResult.1 == nil,"overwritten held item satisfies actual get result requirements")
        let witness = victim.lastKnownParent!
        for invalid in 0..<3 {
            m.serial {
                if invalid == 0 { victim.lastKnownParent = nil }
                else if invalid == 1 { victim.lastKnownParent = LastKnownParent(item:ObjectIdentifier(f.item),pin:tokens[3],inode:f.item.inode,kind:detached.entry.kind,parent:destination.inode) }
                else { victim.lastKnownParent = LastKnownParent(item:ObjectIdentifier(victim),pin:tokens[0],inode:victim.inode,kind:detached.entry.kind,parent:destination.inode) }
            }
            let refused = held(); need(refused.0 == nil && code(refused.1) == Int(ENOTSUP),"replacement witness rejects missing/wrong-item/wrong-pin provenance")
            m.serial { victim.lastKnownParent = witness }
        }
        if kinds.1 { symlinkReadback(m,victim,Data("victim-target".utf8),heldPin:tokens[3]) }
        else {
            let written: (Int,Error?) = wait { done in v.writeCountForTesting(contents:Data("held!!".utf8),to:victim,at:0) { done(($0,$1)) } }
            let resize = FSItem.SetAttributesRequest(); resize.size = 9
            let resized: (FSItem.Attributes?,Error?) = wait { done in v.setAttributesValueForTesting(resize,on:victim,caller:caller) { done(($0,$1)) } }
            need(written.0 == 6 && written.1 == nil && resized.0?.size == 9 && resized.1 == nil,"held overwritten file accepts independent write and resize")
            m.serial { need(try! v.diagnosticReadForTesting(victim,length:16) == Data("held!!".utf8)+Data(repeating:0,count:3),"held victim bytes survive replacement"); _ = try! v.readResultConstructorForTesting(victim) }
        }
        if kinds.0 { symlinkReadback(m,f.item,Data("source-target".utf8)) }
        else { m.serial { need(try! v.diagnosticReadForTesting(f.item,length:16) == Data("original".utf8),"held victim write cannot alter moved source") } }
        need(wait { v.reclaimForTesting(victim,eligible:false,replyHandler:$0) } == nil,"false victim reclaim")
        need(victim.lastKnownParent != nil && sameBytes(victim.pin!,tokens[3]),"false victim reclaim retains witness and pin")
        need(m.reclaim(victim) == nil,"true victim reclaim")
        m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(victim.lastKnownParent == nil && victim.pin == nil && sfs_image_pin_stat(m.coreHandle,tokens[3],&value,&r) == SFS_INVALID,"true victim reclaim retires token and witness exactly once") }
        withExtendedLifetime(result.0) {}
        m.close(); m.reopened("old",parent:f.from.inode,inode:nil); f.reopened("new",parent:destination.inode)
        var h: OpaquePointer?, r = sfs_result(), metadata = sfs_metadata_entry()
        need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK && sfs_image_stat_metadata(h,0,victim.inode,&metadata,&r) == SFS_NOT_FOUND,"reopened final victim absent")
        need(sfs_image_close(h,&r) == SFS_OK,"replacement absence inspection close")
    } }
    for sameParent in [false,true] {
        let f = try RenameFixture(parent,"rename-replace-directory-\(sameParent)",directory:true,limit:10), m = f.mount, v = m.volume
        let victim = f.victim(directory:true,sameParent:sameParent), destination = sameParent ? f.from : f.to, token = victim.pin!
        var snapshots: [FSItem.Attributes] = []
        m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { snapshots.append(a); need(victim.lastKnownParent == nil,"directory victim witness private precommit") } } }
        let result = f.rename(to:destination,over:victim)
        need(result.0 != nil && result.1 == nil && snapshots.count == 4,"actual full-mask nonempty source directory replaces empty directory")
        for (a,item) in zip(snapshots.prefix(3),[f.item,f.from,destination]) { checkPreparedAttributes(a,m.metadata(item),required:required) }
        checkPreparedAttributes(snapshots[3],f.heldMetadata(victim),required:required,retainedParent:destination.inode)
        m.serial { v.preparedAttributesForTesting = nil; directoryNames(m.coreHandle,f.item.inode,["child"]) }
        need(m.lookup("child",parent:f.item) === f.child!,"moved directory keeps descendant canonical object")
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = [.parentID,.linkCount]
        let held: (FSGetAttributesResult?,Error?) = wait { done in v.attributesResultForTesting(request,item:victim,caller:caller) { done(($0,$1)) } }
        need(held.0 != nil && held.1 == nil,"held overwritten directory supports actual attributes")
        need(code(m.create("forbidden",parent:victim).1) == Int(ENOENT),"victim witness cannot authorize create under detached directory")
        let lookup: (FSItem?,Error?) = wait { done in v.lookupItem(named:FSFileName(string:"child"),inDirectory:victim) { done(($0,$2)) } }
        need(lookup.0 == nil && code(lookup.1) == Int(ENOENT),"detached victim is not a lookup parent")
        need(code(f.rename("new","forbidden",from:destination,to:victim).1) == Int(ENOENT),"victim witness is not rename-parent authority")
        need(wait { v.reclaimForTesting(victim,eligible:false,replyHandler:$0) } == nil && sameBytes(token,victim.pin!),"held directory false reclaim retains pin")
        need(m.reclaim(victim) == nil && victim.lastKnownParent == nil,"held directory true reclaim clears witness")
        f.binding("old",parent:f.from,inode:nil); f.binding("new",parent:destination,inode:f.item.inode)
        m.close(); f.reopened("new",parent:destination.inode); m.reopened("child",parent:f.item.inode,inode:f.child!.inode,bytes:Data("original".utf8))
    }
    // A victim with another name remains linked and uses its real remaining parent.
    for symlink in [false,true] {
        let f = try RenameFixture(parent,"rename-replace-alias-\(symlink)",limit:10), m = f.mount, v = m.volume
        let victim = f.victim(target:symlink ? Data("victim-target".utf8) : nil), token = victim.pin!
        m.serial { try! v.diagnosticMutationForTesting { h,r in
            need(sfs_image_link(h,victim.inode,1,"victim-alias",12,&r) == SFS_OK,"remaining victim alias fixture")
            need(sfs_image_link(h,f.item.inode,1,"source-alias",12,&r) == SFS_OK,"multiply linked replacement source fixture")
        } }
        var snapshots: [FSItem.Attributes] = []
        m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { snapshots.append(a) } } }
        let result = f.rename(over:victim)
        need(result.0 != nil && result.1 == nil && snapshots.count == 4 && victim.lastKnownParent == nil && sameBytes(token,victim.pin!),"nonfinal replacement retains real victim alias without historical witness")
        let metadata = m.metadata(victim)
        need(metadata.link_count == 1 && metadata.entry.parent == 1,"victim representative parent is remaining root alias, not overwritten destination parent")
        checkPreparedAttributes(snapshots[3],metadata,required:required)
        checkPreparedAttributes(snapshots[0],m.metadata(f.item),required:required)
        need(m.metadata(f.item).link_count == 2 && m.lookup("source-alias") === f.item,"replacement source keeps its other alias")
        m.serial { v.preparedAttributesForTesting = nil }
        need(m.lookup("victim-alias") === victim,"remaining alias preserves owned victim")
        m.close(); f.reopened("new",parent:f.to.inode); m.reopened("victim-alias",inode:victim.inode); f.reopened("source-alias",parent:1)
    }
    // No-op ordering precedes missing-victim and nonempty-directory checks.
    for kind in 0..<3 { for alias in [false,true] where kind != 2 || !alias { for supplied in [false,true] {
        let f = try RenameFixture(parent,"rename-noop-\(kind)-\(alias)-\(supplied)",directory:kind == 2,target:kind == 1 ? Data("target".utf8) : nil), m = f.mount, v = m.volume
        if alias { m.serial { try! v.diagnosticMutationForTesting { h,r in need(sfs_image_link(h,f.item.inode,f.to.inode,"new",3,&r) == SFS_OK,"same inode destination alias fixture") } } }
        let before = v.anchor, metadata = [m.metadata(f.item),m.metadata(f.from),m.metadata(alias ? f.to : f.from)], token = f.item.pin!, counters = v.diagnosticSnapshot().0
        var snapshots: [FSItem.Attributes] = [], constructors = 0
        m.serial {
            v.diagnosticBeforePrepare = { need(false,"no-op must not begin a transaction") }
            v.diagnosticBeforeCommit = { need(false,"no-op must not commit") }
            v.renameCommitReceiptForTesting = { _,_ in need(false,"no-op has no commit receipt") }
            v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSRenameItemResult" { constructors += 1; need(snapshots.count == 3,"no-op has no overwritten role") }; return false }
        }
        let result = f.rename("old",alias ? "new" : "old",to:alias ? f.to : f.from,over:supplied ? f.item : nil)
        need(result.0 != nil && result.1 == nil && constructors == 1 && snapshots.count == 3 && anchorMatches(before,v.anchor),"actual SDK same-inode result succeeds without mutation")
        for (a,metadata) in zip(snapshots,metadata) { checkPreparedAttributes(a,metadata,required:required) }
        need(sameBytes(token,f.item.pin!) && f.item.lastKnownParent == nil && v.diagnosticSnapshot().0.commits == counters.commits,"no-op preserves pin/witness/timestamps/commit count")
        f.binding("old",parent:f.from,inode:f.item.inode); if alias { f.binding("new",parent:f.to,inode:f.item.inode) }
        m.close()
        if kind == 1 && alias {
            var h: OpaquePointer?, r = sfs_result(), current = sfs_metadata_entry(), entry = sfs_entry()
            need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK,"same-inode symlink aliases reopen")
            for (parent,name) in [(f.from.inode,"old"),(f.to.inode,"new")] {
                let bytes = Data(name.utf8)
                need(bytes.withUnsafeBytes { sfs_image_lookup(h,0,parent,$0.baseAddress,$0.count,&entry,&r) } == SFS_OK && entry.inode == f.item.inode,"both durable no-op alias edges")
            }
            need(sfs_image_stat_metadata(h,0,f.item.inode,&current,&r) == SFS_OK && current.entry.kind == SFS_SYMLINK && current.link_count == 2 &&
                 current.entry.parent == metadata[0].entry.parent && current.entry.name_length == metadata[0].entry.name_length && sameBytes(current.entry.name,metadata[0].entry.name),"no-op aliases preserve actual representative parent/name and two links")
            symlinkBytes(h!,f.item.inode,Data("target".utf8))
            need(sfs_image_close(h,&r) == SFS_OK,"no-op alias inspection close")
        } else { f.reopened(); if alias { f.reopened("new",parent:f.to.inode) } }
    } } }
}
func renameReplacementRefusals(_ parent: URL) throws {
    for sourceDirectory in [false,true] { for targetDirectory in [false,true] where sourceDirectory != targetDirectory {
        let f = try RenameFixture(parent,"rename-replace-type-\(sourceDirectory)",directory:sourceDirectory,limit:10), m = f.mount
        let victim = f.victim(directory:targetDirectory), before = m.volume.anchor, sourcePin = f.item.pin!, victimPin = victim.pin!
        let result = f.rename(over:victim)
        need(result.0 == nil && code(result.1) == Int(sourceDirectory ? ENOTDIR : EISDIR) && anchorMatches(before,m.volume.anchor),"precise replacement type error before mutation")
        f.binding("old",parent:f.from,inode:f.item.inode); f.binding("new",parent:f.to,inode:victim.inode)
        need(sameBytes(sourcePin,f.item.pin!) && sameBytes(victimPin,victim.pin!) && victim.lastKnownParent == nil,"type refusal preserves owned operands")
        m.close(); f.reopened(); m.reopened("new",parent:f.to.inode,inode:victim.inode)
    } }
    let nonempty = try RenameFixture(parent,"rename-replace-nonempty",directory:true,limit:10), nm = nonempty.mount
    let directory = nonempty.victim(directory:true), child = nm.create("child",parent:directory).2!
    nm.serial { try! nm.volume.diagnosticMutationForTesting { h,r in need(sfs_image_write(h,child.inode,0,"kept",4,&r) == SFS_OK,"nonempty victim child bytes") } }
    let before = nm.volume.anchor, commits = nm.volume.diagnosticSnapshot().0.commits, pin = directory.pin!
    var prepared = false
    nm.serial { nm.volume.diagnosticBeforePrepare = { prepared = true } }
    let refused = nonempty.rename(over:directory)
    need(refused.0 == nil && code(refused.1) == Int(ENOTEMPTY) && !prepared && anchorMatches(before,nm.volume.anchor) && nm.volume.diagnosticSnapshot().0.commits == commits,"nonempty victim refuses before begin")
    nonempty.binding("old",parent:nonempty.from,inode:nonempty.item.inode); nonempty.binding("new",parent:nonempty.to,inode:directory.inode)
    nm.serial { need(sameBytes(pin,directory.pin!) && directory.lastKnownParent == nil && (try! nm.volume.diagnosticReadForTesting(child,length:8)) == Data("kept".utf8),"nonempty child data and victim token preserved"); nm.volume.diagnosticBeforePrepare = nil }
    let removed: (FSRemoveItemResult?,Error?) = wait { done in nm.volume.removeResultForTesting(child,name:FSFileName(string:"child"),directory:directory,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(removed.0 != nil && removed.1 == nil && nonempty.rename(over:directory).1 == nil,"ordinary child removal then empty-directory replacement succeeds")
    nm.close(); nonempty.reopened("new",parent:nonempty.to.inode)
    for kind in 0..<3 {
    for policy in 0..<4 {
        let symlink = kind == 1, directory = kind == 2
        let f = try RenameFixture(parent,"rename-victim-policy-\(kind)-\(policy)",directory:directory,limit:10), m = f.mount, v = m.volume
        let victim = f.victim(directory:directory,target:symlink ? Data("target".utf8) : nil)
        m.serial { try! v.diagnosticMutationForTesting { h,r in
            if policy == 3 { need(sfs_image_set_xattr(h,victim.inode,"com.apple.system.Security",25,nil,0,&r) == SFS_OK,"victim unsupported ACL fixture") }
            else {
                var change = sfs_metadata_update()
                if policy == 0 { change.fields = UInt32(SFS_META_UID.rawValue); change.uid = geteuid()+1 }
                else if policy == 1 { change.fields = UInt32(SFS_META_FLAGS.rawValue); change.flags = 1 }
                else { change.fields = UInt32(SFS_META_MODE.rawValue); change.mode = UInt32(directory ? S_IFDIR : symlink ? S_IFLNK : S_IFREG) | 0o6600 }
                need(sfs_image_set_metadata(h,victim.inode,&change,&r) == SFS_OK,"victim removal policy fixture")
            }
        } }
        if policy == 1 {
            need(f.rename(over:victim).1 == nil && f.heldMetadata(victim).flags == 1,"supported flagged victim replacement retains held metadata")
            m.close(); f.reopened("new",parent:f.to.inode); continue
        }
        let before = v.anchor; var prepared = false
        m.serial { v.diagnosticBeforePrepare = { prepared = true } }
        let result = f.rename(over:victim)
        need(result.0 == nil && code(result.1) == Int(policy == 1 || policy == 3 ? ENOTSUP : EACCES) && !prepared && anchorMatches(before,v.anchor),"victim policy checked independently of source and parents")
        f.binding("old",parent:f.from,inode:f.item.inode); f.binding("new",parent:f.to,inode:victim.inode)
        need(victim.lastKnownParent == nil,"refused victim never gains witness")
        m.close(); f.reopened(); m.reopened("new",parent:f.to.inode,inode:victim.inode)
    } }
    let f = try RenameFixture(parent,"rename-victim-identities",limit:10), m = f.mount, v = m.volume, victim = f.victim(), anchor = v.anchor
    var preparedIdentity = false
    m.serial { v.diagnosticBeforePrepare = { preparedIdentity = true } }
    need(code(f.rename().1) == Int(EEXIST),"occupied target without supplied victim cannot overwrite")
    need(code(f.rename(over:f.from).1) == Int(ESTALE),"wrong owned victim rejected")
    need(code(f.rename(over:StallionItem(victim.inode)).1) == Int(EINVAL),"foreign same-inode victim object rejected")
    need(code(f.rename("old","old",to:f.from,over:victim).1) == Int(ESTALE),"same-inode no-op still rejects wrong supplied victim")
    need(code(f.rename("old","old",to:f.from,over:StallionItem(f.item.inode)).1) == Int(EINVAL),"no-op still rejects foreign supplied source")
    need(m.reclaim(victim) == nil && code(f.rename(over:victim).1) == Int(EINVAL),"reclaimed victim refused despite live name")
    need(!preparedIdentity && anchorMatches(anchor,v.anchor),"victim identity refusals never begin")
    f.binding("old",parent:f.from,inode:f.item.inode); f.binding("new",parent:f.to,inode:victim.inode)
    m.close(); f.reopened(); m.reopened("new",parent:f.to.inode,inode:victim.inode)
}
func renameReplacementFailures(_ parent: URL, required: FSItem.Attribute) throws {
    for directory in [false,true] {
    for rejectedRole in 0..<4 {
        let f = try RenameFixture(parent,"rename-replace-incomplete-\(directory)-\(rejectedRole)",directory:directory,limit:10), m = f.mount, v = m.volume
        let victim = f.victim(directory:directory), before = v.anchor, tokens = [f.item.pin!,victim.pin!]
        var role = 0, constructor = false
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSRenameItemResult" { need(victim.lastKnownParent == nil,"incomplete role keeps witness private"); if role == rejectedRole { a.invalidateAllProperties() }; role += 1 } }
            v.rejectResultForTesting = { _ in constructor = true; return false }
        }
        let result = f.rename(over:victim)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && role == rejectedRole+1 && !constructor && anchorMatches(before,v.anchor),"four replacement roles must validate before constructor/commit")
        f.binding("old",parent:f.from,inode:f.item.inode); f.binding("new",parent:f.to,inode:victim.inode)
        need(sameBytes(tokens[0],f.item.pin!) && sameBytes(tokens[1],victim.pin!) && victim.lastKnownParent == nil,"abort preserves source/victim pins and linked state")
        m.close(); f.reopened(); m.reopened("new",parent:f.to.inode,inode:victim.inode)
    }
    for scenario in 0..<8 {
        let f = try RenameFixture(parent,"rename-replace-failure-\(directory)-\(scenario)",directory:directory,capacity:scenario == 7 ? 512 * 1024 : 1024 * 1024,limit:10)
        let m = f.mount, v = m.volume, victim = f.victim(directory:directory)
        var retained: StallionItem?, retainedPin: sfs_pin?
        if scenario == 6 {
            retained = m.create("retained").2!; retainedPin = retained!.pin!
            let removed: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(retained!,name:FSFileName(string:"retained"),directory:m.root,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
            need(removed.0 != nil && removed.1 == nil && retained!.lastKnownParent != nil,"prior committed witness fixture for consumed-error reclaim")
        }
        let before = v.anchor, commits = v.diagnosticSnapshot().0.commitSuccess, tokens = [f.item.pin!,victim.pin!]
        var constructed = false, originalCommit = sfs_result(), capacityFailure = sfs_result()
        var capacityCalls = 0, capacityBytes: UInt64 = 0, capacityFailures = 0
        m.serial {
            v.preparedAttributesForTesting = { name,_ in if name == "FSRenameItemResult" { need(victim.lastKnownParent == nil,"replacement fault cannot publish candidate") } }
            v.removeCommitReceiptForTesting = { _,_ in need(false,"replacement fault entered remove receipt hook") }
            v.createCommitReceiptForTesting = { _ in need(false,"replacement fault entered create receipt hook") }
            if scenario == 0 { v.rejectResultForTesting = { name in if name == "FSRenameItemResult" { constructed = true; return true }; return false } }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 2 { v.diagnosticBeforeCommit = { sfs_image_clear_read_cache(m.coreHandle); fault(7,1) } }
            if scenario == 6 { v.renameCommitReceiptForTesting = { original,receipt in originalCommit = original; receipt.fence_succeeded = 0 } }
            if scenario == 7 { v.diagnosticBeforePrepare = {
                for index in 0..<8 {
                    let payload = capacityPayload(index)
                    var r = sfs_result()
                    let status = payload.withUnsafeBytes { sfs_image_write(m.coreHandle,(f.child ?? f.item).inode,UInt64(index)*65536,$0.baseAddress,$0.count,&r) }
                    if status == SFS_OK { capacityCalls += 1; capacityBytes += UInt64(payload.count); continue }
                    capacityFailure = r; capacityFailures += 1
                    need(status == SFS_LIMIT && r.status == SFS_LIMIT && r.limit_reason == SFS_LIMIT_APPEND_CAPACITY,"bounded real replacement capacity exhaustion")
                    throw sfsError(status,r)
                }
                need(false,"eight bounded chunks must reach actual append capacity")
            } }
        }
        if scenario == 3 { fault(1,1) }; if scenario == 4 || scenario == 5 { fault(4,Int32(scenario-3)) }
        let result = f.rename(over:victim), expected = scenario == 1 ? EACCES : scenario == 2 ? ENOMEM : [3,4,5,7].contains(scenario) ? ENOSPC : EIO
        need(result.0 == nil && code(result.1) == Int(expected) && anchorMatches(before,v.anchor),"replacement failure \(scenario) original error=\(code(result.1))")
        if scenario == 0 { need(constructed,"actual four-role constructor reached before rejection") }
        if (2...5).contains(scenario) { need(hits() > 0,"real replacement core fault hit") }
        if scenario == 3 { let failure = v.diagnosticSnapshot().2!
            need(failure.code == Int(ENOSPC) && failure.result.status == SFS_IO && failure.result.system_errno == ENOSPC && failure.result.poisoned != 0,"original replacement append failure poisons handle; no live namespace read follows")
        }
        if scenario == 4 || scenario == 5 { need(v.diagnosticSnapshot().2?.result.status == (scenario == 4 ? SFS_IO : SFS_OUTCOME_UNKNOWN),"known versus uncertain replacement fence outcome") }
        if scenario == 7 {
            need(capacityFailures == 1 && capacityCalls > 0 && capacityCalls < 8 && capacityBytes == UInt64(capacityCalls)*65536,"count only whole successful capacity chunks; never retry failed call")
            need(capacityFailure.status == SFS_LIMIT && capacityFailure.limit_reason == SFS_LIMIT_APPEND_CAPACITY && code(result.1) == code(sfsError(capacityFailure.status,capacityFailure)),"retain first actual capacity receipt and its original error independently of abort cleanup")
        }
        fault(0,0)
        m.serial { need(v.ownsForTesting(f.item) && v.ownsForTesting(victim) && sameBytes(tokens[0],f.item.pin!) && sameBytes(tokens[1],victim.pin!) && victim.lastKnownParent == nil,"failed replacement keeps pins and cannot publish witness") }
        if scenario < 3 || scenario == 7 {
            f.binding("old",parent:f.from,inode:f.item.inode); f.binding("new",parent:f.to,inode:victim.inode)
        }
        if scenario == 6 {
            need(originalCommit.status == SFS_OK && originalCommit.fence_succeeded == 3 && originalCommit.transaction_active == 0 && v.diagnosticSnapshot().0.commitSuccess == commits+1,"preserve original successful C receipt despite adapter rejection")
            need(code(m.reclaim(retained!)) == Int(ESTALE),"old-anchor consumed release reports ESTALE")
            m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(retained!.lastKnownParent == nil && retained!.pin == nil && sfs_image_pin_stat(m.coreHandle,retainedPin!,&value,&r) == SFS_INVALID,"consumed-error reclaim clears previously committed witness without retry") }
            need(v.diagnosticSnapshot().2?.code == Int(EIO),"cleanup error preserves primary malformed-receipt error")
        }
        var laterPreflights = 0
        if scenario == 3 { m.serial { v.renamePreflightForTesting = { laterPreflights += 1 } } }
        need(code(f.rename(over:victim).1) == Int(expected),"replacement failure latch suppresses later namespace mutation")
        if scenario == 3 { need(laterPreflights == 0,"poisoned replacement refuses before any later core preflight") }
        m.close()
        if scenario == 6 { f.reopened("new",parent:f.to.inode); m.reopened("old",parent:f.from.inode,inode:nil) }
        else if scenario != 5 { f.reopened(); m.reopened("new",parent:f.to.inode,inode:victim.inode) }
        if scenario == 7 && directory { m.reopened("child",parent:f.item.inode,inode:f.child!.inode,bytes:Data("original".utf8)) }
        // An uncertain commit is retained without asserting either durable namespace.
    }
    }
}
func renameReplacementQueued(_ parent: URL) throws {
    for scenario in 0..<3 {
        let directory = scenario == 2
        let f = try RenameFixture(parent,"rename-replace-queued-\(scenario)",directory:directory,limit:10), m = f.mount, v = m.volume
        let victim = f.victim(directory:directory), tokens = [f.item.pin!,victim.pin!]
        let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), finished = DispatchGroup()
        var after = v.anchor, replacement: UInt64 = 0, substituted = false
        v.enqueue { held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume replacement queue") }
        need(held.wait(timeout:.now()+20) == .success,"hold replacement queue")
        v.enqueue {
            try! v.diagnosticMutationForTesting { h,r in
                if scenario != 2 {
                    let oldParent = scenario == 0 ? f.from.inode : f.to.inode, oldName = scenario == 0 ? "old" : "new", original = scenario == 0 ? f.item.inode : victim.inode
                    need(sfs_image_rename_replace(h,oldParent,oldName,3,original,oldParent,"retained",8,0,&r) == SFS_OK,"queue moves original edge before callback")
                    var initial = sfs_metadata_initial(); initial.mode = UInt32(S_IFREG) | 0o600; initial.uid = geteuid(); initial.gid = getegid()
                    need(sfs_image_add_metadata(h,oldParent,oldName,3,SFS_FILE,&initial,&replacement,&r) == SFS_OK,"queue substitutes real source/victim inode")
                } else {
                    var initial = sfs_metadata_initial(); initial.mode = UInt32(S_IFREG) | 0o600; initial.uid = geteuid(); initial.gid = getegid()
                    need(sfs_image_add_metadata(h,victim.inode,"child",5,SFS_FILE,&initial,&replacement,&r) == SFS_OK,"queued victim becomes nonempty")
                    need(sfs_image_write(h,replacement,0,"kept",4,&r) == SFS_OK,"queued child bytes")
                }
            }
            after = v.anchor; substituted = true
        }
        finished.enter(); v.renameResultForTesting(f.item,sourceDirectory:f.from,sourceName:FSFileName(string:"old"),destinationName:FSFileName(string:"new"),destinationDirectory:f.to,overItem:victim,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { result,error in
            need(substituted && result == nil && code(error) == Int(scenario == 2 ? ENOTEMPTY : ESTALE) && anchorMatches(after,v.anchor),"queued replacement revalidates both edges and emptiness"); finished.leave()
        }
        resume.signal(); need(finished.wait(timeout:.now()+20) == .success,"queued replacement reply")
        need(victim.lastKnownParent == nil && sameBytes(tokens[0],f.item.pin!) && sameBytes(tokens[1],victim.pin!),"queued refusal cannot detach or reclaim supplied operands")
        m.close()
        if scenario == 0 { f.reopened("retained"); m.reopened("old",parent:f.from.inode,inode:replacement) }
        else { f.reopened() }
        if scenario == 1 { m.reopened("retained",parent:f.to.inode,inode:victim.inode); m.reopened("new",parent:f.to.inode,inode:replacement) }
        else { m.reopened("new",parent:f.to.inode,inode:victim.inode) }
        if scenario == 2 { m.reopened("child",parent:victim.inode,inode:replacement,bytes:Data("kept".utf8)) }
    }
}
#endif

#if STALLION_CONTEXT_HANDLERS
func createSymlink(_ m: CreationMount, _ target: FSFileName, name: String = "new", parent: FSItem? = nil,
                   attributes: FSItem.SetAttributesRequest? = nil, caller: CallerIdentity? = nil) -> (FSCreateSymlinkResult?,Error?,StallionItem?) {
    var item: StallionItem?, prior: ((String,StallionItem?) throws -> Void)?
    m.serial { prior = m.volume.createStageForTesting; m.volume.createStageForTesting = { stage,value in
        if stage == "inserted" { item = value }; try prior?(stage,value)
    } }
    let result: (FSCreateSymlinkResult?,Error?) = wait { done in m.volume.symlinkResultForTesting(FSFileName(string:name),directory:parent ?? m.root,
        attributes:attributes ?? creationAttributes(0o700),linkContents:target,caller:caller ?? CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    m.serial { m.volume.createStageForTesting = prior }
    if result.0 != nil, let item { m.returned.append(item) }
    return (result.0,result.1,result.0 == nil ? nil : item)
}
func symlinkBytes(_ h: OpaquePointer, _ inode: UInt64, _ expected: Data) {
    var r = sfs_result(), bytes = Data(count:4096), count = 0
    need(bytes.withUnsafeMutableBytes { sfs_image_readlink(h,0,inode,$0.baseAddress,$0.count,&count,&r) } == SFS_OK && count == expected.count && bytes.prefix(count) == expected,"raw exact stored target without terminator")
}
func symlinkReopened(_ m: CreationMount, _ name: String = "new", parent: UInt64 = 1, inode: UInt64, target: Data) {
    m.reopened(name,parent:parent,inode:inode)
    var h: OpaquePointer?, r = sfs_result(), metadata = sfs_metadata_entry()
    need(sfs_image_open_readonly(m.url.path,"image.sfs",&h,&r) == SFS_OK && sfs_image_stat_metadata(h,0,inode,&metadata,&r) == SFS_OK,"symlink reopen metadata")
    need(metadata.entry.kind == SFS_SYMLINK && metadata.entry.size == UInt64(target.count) && metadata.referenced_data_bytes == 4096 && metadata.link_count == 1 && metadata.entry.parent == parent,"truthful target size/allocation/links/parent")
    symlinkBytes(h!,inode,target); need(sfs_image_close(h,&r) == SFS_OK,"symlink reopen close")
}
func symlinkReadback(_ m: CreationMount, _ item: StallionItem, _ target: Data, heldPin: sfs_pin? = nil) {
    let result: (FSReadSymlinkResult?,Error?) = wait { done in m.volume.readlinkResultForTesting(item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(result.0 != nil && result.1 == nil,"actual contextual readlink constructor error=\(code(result.1))")
    // Result classes expose no target getter. This is the same readlinkBody's legacy return, correlated with raw storage.
    let legacy: (FSFileName?,Error?) = wait { done in m.volume.readSymbolicLink(item) { done(($0,$1)) } }
    need(legacy.1 == nil && legacy.0?.data == target,"shared readlink body exact delivered bytes")
    m.serial {
        if let heldPin {
            need(item.pin != nil && sameBytes(item.pin!,heldPin),"detached readlink uses original held victim token")
            var r = sfs_result(), bytes = Data(count:4096), count = 0
            need(bytes.withUnsafeMutableBytes { sfs_image_readlink(m.coreHandle,0,item.inode,$0.baseAddress,$0.count,&count,&r) } == SFS_NOT_FOUND,"detached symlink remains absent from namespace reads")
            need(bytes.withUnsafeMutableBytes { sfs_image_pin_readlink(m.coreHandle,heldPin,$0.baseAddress,$0.count,&count,&r) } == SFS_OK && count == target.count && bytes.prefix(count) == target,"held token reads exact detached symlink bytes")
        } else { symlinkBytes(m.coreHandle,item.inode,target) }
    }
}
func contextualSymlinkCreation(_ parent: URL) throws {
    try contextualInitialTimes(parent,kind:2)
    let required = FSCreateSymlinkResult.requestedAttributes.wantedAttributes
#if STALLION_RESULT_MASK_TRACE
    let raw = UInt(bitPattern:required.rawValue)
    resultMaskTrace("FSCreateSymlinkResult original=0x\(String(raw,radix:16)) outside_caller_readable=0x\(String(raw & ~UInt(0x3fff),radix:16)) explicit=0x0")
#endif
    let targets = [Data("missing".utf8),Data("/missing/absolute".utf8),Data("../a/./b".utf8),Data("目标/é".utf8),Data([0xff,0xfe,47,0x80]),Data([120]),Data(repeating:120,count:4096)]
    for (index,expected) in targets.enumerated() {
        let target = FSFileName(data:expected); need(target.data == expected,"observe non-NUL FSFileName input bytes")
        let m = try CreationMount(parent,"symlink-target-\(index)"), v = m.volume, attributes = creationAttributes(index % 2 == 0 ? 0o700 : UInt32(S_IFLNK) | 0o750)
        attributes.flags = 0
        var snapshots: [FSItem.Attributes] = [], beforeCommit = true, constructors = 0
        m.serial {
            v.preparedAttributesForTesting = { name,a in if name == "FSCreateSymlinkResult" { need(beforeCommit,"symlink snapshots precommit"); snapshots.append(a) } }
            v.rejectResultForTesting = { name in if name == "FSCreateSymlinkResult" { need(beforeCommit && snapshots.count == 2,"concrete symlink constructor has two complete roles"); constructors += 1 }; return false }
            v.diagnosticBeforeCommit = { beforeCommit = false }
            v.removeCommitReceiptForTesting = { _,_ in need(false,"symlink creation entered removal receipt hook") }
        }
        let first = createSymlink(m,target,attributes:attributes)
        need(first.0 != nil && first.1 == nil && first.2 != nil && constructors == 1 && snapshots.count == 2 && !beforeCommit,"actual symlink result error=\(code(first.1)) roles=\(snapshots.count) constructors=\(constructors)")
        let item = first.2!, childMetadata = m.metadata(item), parentMetadata = m.metadata(m.root)
        need(snapshots[0] !== snapshots[1] && childMetadata.entry.kind == SFS_SYMLINK && childMetadata.entry.size == UInt64(expected.count) && childMetadata.referenced_data_bytes == 4096 && childMetadata.mode == UInt32(S_IFLNK) | (attributes.mode & 0o777) && childMetadata.uid == geteuid() && childMetadata.gid == getegid() && childMetadata.flags == 0 && childMetadata.link_count == 1,"actual symlink metadata")
        need(attributes.consumedAttributes == [.mode,.uid,.gid,.flags],"only explicitly supported symlink fields consumed")
        checkPreparedAttributes(snapshots[0],childMetadata,required:required); checkPreparedAttributes(snapshots[1],parentMetadata,required:required)
        need(m.lookup("new") === item,"new symlink canonical identity"); symlinkReadback(m,item,expected); m.state(2)
        let ignored = FSItem.SetAttributesRequest(); ignored.size = UInt64.max
        let resized: (FSItem.Attributes?,Error?) = wait { done in v.setAttributesValueForTesting(ignored,on:item,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(resized.1 == nil && ignored.consumedAttributes.isEmpty,"existing symlink resize-ignore behavior preserved")
        checkPreparedAttributes(snapshots[0],childMetadata,required:required); withExtendedLifetime(first.0) {}
        m.close(); symlinkReopened(m,inode:item.inode,target:expected)
    }
    // The public constructor discards the suffix BEFORE the callback; do not label this a callback NUL rejection.
    let truncated = FSFileName(data:Data([97,0,98])); need(truncated.data == Data([97]),"observe documented NUL truncation to delivered prefix")
    let t = try CreationMount(parent,"symlink-truncated"), result = createSymlink(t,truncated)
    need(result.0 != nil && result.1 == nil && result.2 != nil,"create only delivered prefix"); symlinkReadback(t,result.2!,truncated.data)
    t.close(); symlinkReopened(t,inode:result.2!.inode,target:Data([97]))
    try symlinkReuse(parent,required:required); try symlinkRefusals(parent); try symlinkFailures(parent); try symlinkQueued(parent)
}
func symlinkReuse(_ parent: URL, required: FSItem.Attribute) throws {
    let m = try CreationMount(parent,"symlink-reuse",directory:true,limit:5), v = m.volume, target = FSFileName(string:"../missing")
    var snapshots: [FSItem.Attributes] = []
    m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSCreateSymlinkResult" { snapshots.append(a) } } }
    let first = createSymlink(m,target,name:"first")
    need(first.0 != nil && first.1 == nil && first.2 != nil && snapshots.count == 2,"first reusable symlink result error=\(code(first.1))")
    let item = first.2!
    let retained = snapshots, original = [m.metadata(item),m.metadata(m.root)], token = item.pin!
    m.state(3,cap:5)
    let file = m.create("file",parent:m.directory!); need(file.0 != nil && file.1 == nil && file.2 != nil,"ordinary file interleaved with symlink"); m.state(4,cap:5)
    let second = createSymlink(m,target,name:"second",parent:m.directory!,attributes:creationAttributes(UInt32(S_IFLNK) | 0o700))
    need(second.0 != nil && second.1 == nil && second.2 != nil && second.2! !== item,"nonroot full-mode symlink"); m.state(5,cap:5)
    let before = v.anchor, full = createSymlink(m,target,name:"full")
    need(full.0 == nil && code(full.1) == Int(ENFILE) && anchorMatches(before,v.anchor),"symlink cap before reservation")
    let freed = file.2!.pin!; need(m.reclaim(file.2!) == nil,"reclaim interleaved file slot"); m.state(4,cap:5)
    let directory = m.create("nested",request:creationAttributes(0o700),parent:m.directory!,type:.directory)
    need(directory.0 != nil && directory.1 == nil && directory.2!.pin!.slot == freed.slot && directory.2!.pin!.incarnation > freed.incarnation,"directory reuses slot after symlink state"); m.state(5,cap:5)
    let secondToken = second.2!.pin!; need(m.reclaim(second.2!) == nil,"reclaim second symlink slot"); m.state(4,cap:5)
    let third = createSymlink(m,target,name:"third",parent:directory.2!)
    need(third.0 != nil && third.1 == nil && third.2 != nil && third.2!.inode != item.inode && third.2!.inode != second.2!.inode && third.2!.pin!.slot == secondToken.slot && third.2!.pin!.incarnation > secondToken.incarnation,"symlink reuses only slot with fresh real identity")
    need(m.lookup("first") === item && sameBytes(token,item.pin!),"first canonical identity survives interleaving")
    symlinkReadback(m,item,target.data); symlinkReadback(m,third.2!,target.data); m.state(5,cap:5)
    for (a,metadata) in zip(retained,original) { checkPreparedAttributes(a,metadata,required:required) }
    withExtendedLifetime(first.0) {}
    m.close(); symlinkReopened(m,"first",inode:item.inode,target:target.data); symlinkReopened(m,"second",parent:(m.directory as! StallionItem).inode,inode:second.2!.inode,target:target.data)
    symlinkReopened(m,"third",parent:directory.2!.inode,inode:third.2!.inode,target:target.data)
}
func symlinkRefusals(_ parent: URL) throws {
    let m = try CreationMount(parent,"symlink-refusals"), v = m.volume, target = FSFileName(string:"target"), before = v.anchor
    var reserved = false
    m.serial { v.createStageForTesting = { stage,_ in if stage == "reserved" { reserved = true } } }
    let empty = FSFileName(data:Data([0,120])); need(empty.data.isEmpty,"leading NUL delivers empty target")
    for (contents,expected) in [(FSFileName(data:Data()),EINVAL),(empty,EINVAL),(FSFileName(data:Data(repeating:120,count:4097)),ENAMETOOLONG)] {
        let a = timedCreationAttributes(0o700); need(code(createSymlink(m,contents,attributes:a).1) == Int(expected) && a.consumedAttributes.isEmpty,"invalid delivered target before reserve")
    }
    for size in [UInt64(0),UInt64(6),UInt64.max] { let a = timedCreationAttributes(0o700); a.size = size; need(code(createSymlink(m,target,attributes:a).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"every supplied symlink size refused") }
    for missing in 0..<3 {
        let a = FSItem.SetAttributesRequest(); if missing != 0 { a.mode = 0o700 }; if missing != 1 { a.uid = geteuid() }; if missing != 2 { a.gid = getegid() }
        need(code(createSymlink(m,target,attributes:a).1) == Int(ENOTSUP) && a.consumedAttributes.isEmpty,"explicit required symlink fields")
    }
    for mode in [UInt32(S_IFREG)|0o700,UInt32(S_IFDIR)|0o700] { need(code(createSymlink(m,target,attributes:timedCreationAttributes(mode)).1) == Int(EINVAL),"conflicting symlink mode kind") }
    for mode in [UInt32(0o1700),UInt32(0o2700),UInt32(0o4700),UInt32(1)<<31] { need(code(createSymlink(m,target,attributes:timedCreationAttributes(mode)).1) == Int(ENOTSUP),"special/unknown symlink mode") }
    for field in 0..<5 {
        let a = timedCreationAttributes(0o700)
        if field == 0 { a.uid = geteuid()+1 }; if field == 1 { a.gid = getegid()+1 }; if field == 2 { a.flags = UInt32(UF_IMMUTABLE) }; if field == 3 { a.type = .symlink }; if field == 4 { a.changeTime = timespec(tv_sec:1,tv_nsec:0) }
        need(code(createSymlink(m,target,attributes:a).1) == Int(field < 2 ? EACCES : ENOTSUP) && a.consumedAttributes.isEmpty,"symlink explicit unsupported/mismatched attributes")
    }
    for caller in [CallerIdentity(uid:-1,gid:0),CallerIdentity(uid:Int(geteuid()),gid:-1),CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid()))] { need(code(createSymlink(m,target,caller:caller).1) == Int(EACCES),"symlink actual caller validation") }
    for name in ["", ".", "..", "bad/name", String(repeating:"n",count:256)] { need(code(createSymlink(m,target,name:name).1) == Int(name.utf8.count > 255 ? ENAMETOOLONG : EINVAL),"link name remains component") }
    need(code(createSymlink(m,target,parent:StallionItem(1)).1) == Int(EINVAL),"foreign symlink parent")
    need(code(m.create(type:.symlink).1) == Int(ENOTSUP),"ordinary createItem still has no target")
    need(!reserved && anchorMatches(before,v.anchor),"all symlink preflight errors before reserve"); m.state(1); m.absent()
    m.serial { v.createStageForTesting = nil }
    let first = createSymlink(m,target); need(first.0 != nil && first.1 == nil && first.2 != nil,"valid symlink after refusal sequence")
    let committed = v.anchor
    need(code(createSymlink(m,target).1) == Int(EEXIST) && code(createSymlink(m,target,parent:first.2!).1) == Int(ENOTDIR) && anchorMatches(committed,v.anchor),"occupied/non-directory symlink parent refusal")
    need(m.reclaim(first.2!) == nil && code(createSymlink(m,target,parent:first.2!).1) == Int(EINVAL),"reclaimed symlink parent refused")
    m.close(); symlinkReopened(m,inode:first.2!.inode,target:target.data)
    for spec in 0..<8 {
        let p = try CreationMount(parent,"symlink-policy-\(spec)",rootMode:spec == 0 ? 0o500 : spec == 1 ? 0o600 : spec == 2 ? 0o1700 : 0o700,
            rootFlags:spec == 3 ? 1 : 0,rootOwner:spec == 4 ? geteuid()+1 : geteuid(),acl:spec == 5,writable:spec != 6,enable:spec != 7)
        if spec == 3 {
            let created = createSymlink(p,target,attributes:timedCreationAttributes(0o700))
            need(created.2 != nil && created.1 == nil,"symlink in supported flagged parent")
            p.close(); symlinkReopened(p,inode:created.2!.inode,target:target.data); continue
        }
        need(code(createSymlink(p,target,attributes:timedCreationAttributes(0o700)).1) == Int(spec == 3 || spec == 5 ? ENOTSUP : spec >= 6 ? EROFS : EACCES),"symlink isolated parent/write policy")
        p.close(); p.reopened(inode:nil)
    }
    let restrictive = try CreationMount(parent,"symlink-restrictive"), link = createSymlink(restrictive,target,attributes:timedCreationAttributes(0o200))
    need(link.0 != nil && link.1 == nil && link.2 != nil,"explicit restrictive symlink mode retained")
    let read: (FSReadSymlinkResult?,Error?) = wait { done in restrictive.volume.readlinkResultForTesting(link.2!,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(read.0 == nil && code(read.1) == Int(EACCES),"creation does not grant contextual readlink")
    restrictive.serial { symlinkBytes(restrictive.coreHandle,link.2!.inode,target.data) }
    restrictive.close(); symlinkReopened(restrictive,inode:link.2!.inode,target:target.data)
}
func symlinkFailures(_ parent: URL) throws {
    let target = FSFileName(string:"../target")
    for role in 0..<2 {
        let m = try CreationMount(parent,"symlink-incomplete-\(role)"), v = m.volume, before = v.anchor
        let originalParent = m.metadata(m.root)
        var seen = 0, constructed = false
        m.serial { v.preparedAttributesForTesting = { name,a in if name == "FSCreateSymlinkResult" { if seen == role { a.invalidateAllProperties() }; seen += 1 } }; v.rejectResultForTesting = { _ in constructed = true; return false } }
        let a = timedCreationAttributes(0o700), result = createSymlink(m,target,attributes:a)
        need(result.0 == nil && code(result.1) == Int(ENOTSUP) && seen == role+1 && !constructed && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"symlink role invalid before concrete constructor")
        m.state(1); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
    for stage in ["reserved","before-add","added","allocated","bound","inserted"] {
        let m = try CreationMount(parent,"symlink-stage-\(stage)"), v = m.volume
        let originalParent = m.metadata(m.root)
        weak var unreturned: StallionItem?
        m.serial { v.createStageForTesting = { observed,item in if observed == stage { unreturned = item; throw POSIXError(.ENOMEM) } } }
        let a = timedCreationAttributes(0o700), result = createSymlink(m,target,attributes:a), outcome = v.createOutcomeForTesting
        need(result.0 == nil && code(result.1) == Int(ENOMEM) && a.consumedAttributes.isEmpty && outcome.discarded == (stage != "reserved") && outcome.releaseAttempted == (stage == "reserved") && unreturned == nil,"symlink stage cleanup without double release or object retention")
        m.state(1); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
    }
    for scenario in 0..<5 {
        let m = try CreationMount(parent,"symlink-failure-\(scenario)"), v = m.volume, before = v.anchor
        let originalParent = m.metadata(m.root)
        var constructed = false
        m.serial {
            v.removeCommitReceiptForTesting = { _,_ in need(false,"symlink entered removal receipt") }
            if scenario == 0 { v.rejectResultForTesting = { name in if name == "FSCreateSymlinkResult" { constructed = true; return true }; return false } }
            if scenario == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if scenario == 4 { v.createCommitReceiptForTesting = { $0.fence_succeeded = 0 } }
        }
        if scenario == 2 || scenario == 3 { fault(4,Int32(scenario-1)) }
        let a = timedCreationAttributes(0o700), result = createSymlink(m,target,attributes:a), outcome = v.createOutcomeForTesting
        need(result.0 == nil && code(result.1) == Int(scenario == 1 ? EACCES : scenario == 2 || scenario == 3 ? ENOSPC : EIO) && a.consumedAttributes.isEmpty && anchorMatches(before,v.anchor),"symlink failure \(scenario) error=\(code(result.1))")
        if scenario == 0 { need(constructed,"real concrete constructor precedes injected symlink failure") }
        if scenario == 2 || scenario == 3 { need(hits() > 0 && outcome.original.status == (scenario == 2 ? SFS_IO : SFS_OUTCOME_UNKNOWN),"actual symlink first/second fence disposition") }
        fault(0,0)
        if scenario == 4 {
            need(outcome.commitSucceeded && outcome.commit.status == SFS_OK && outcome.commit.fence_succeeded == 3 && !outcome.abortAttempted && outcome.releaseAttempted && outcome.release.status == SFS_OK,"promoted symlink pin released without abort after actual C success")
            let token = v.createTokenForTesting!
            m.serial { var r = sfs_result(), value = sfs_pin_stat(); need(sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID && !v.createStateForTesting.pending && v.activeItemCount() == 1,"unreturned promoted symlink token consumed") }
        } else { need(outcome.discarded && !outcome.releaseAttempted,"discarded symlink reservation not released twice") }
        m.close()
        if scenario == 4 { symlinkReopened(m,inode:2,target:target.data); creationTimesReopened(m,2,InitialTimes(a),originalParent,mode:a.mode) }
        else if scenario != 3 { m.reopened(inode:nil); metadataReopened(m,1,originalParent) }
    }
    for capacity in [UInt64(16384),UInt64(20480),UInt64(40960)] {
        let m = try CreationMount(parent,"symlink-limit-\(capacity)",capacity:capacity,limit:2), v = m.volume
        let originalParent = m.metadata(m.root)
        m.serial { var info = sfs_image_information(), r = sfs_result(); need(sfs_image_get_information(m.coreHandle,&info,&r) == SFS_OK && r.committed_end == 16384 && info.append_headroom == capacity-16384,"actual symlink root-only capacity geometry") }
        let contents = FSFileName(data:Data(repeating:120,count:4096)); need(contents.data.count == 4096,"actual max target delivered")
        let a = timedCreationAttributes(0o700), result = createSymlink(m,contents,attributes:a), outcome = v.createOutcomeForTesting
        if capacity == 40960 {
            need(result.0 != nil && result.1 == nil && result.2 != nil && v.anchor.committed_end == 40960,"six symlink cells fit exact capacity")
            m.state(2,cap:2); m.close(); symlinkReopened(m,inode:result.2!.inode,target:contents.data)
            creationTimesReopened(m,result.2!.inode,InitialTimes(a),originalParent,mode:a.mode)
        } else {
            need(result.0 == nil && code(result.1) == Int(ENOSPC) && outcome.original.status == SFS_LIMIT && outcome.original.limit_reason == SFS_LIMIT_APPEND_CAPACITY && a.consumedAttributes.isEmpty,"actual symlink append capacity failure")
            need(outcome.beginSucceeded == (capacity == 20480) && outcome.discarded == (capacity == 20480) && outcome.releaseAttempted == (capacity == 16384),"symlink begin reservation versus mutation discard")
            m.state(1,cap:2); m.absent(); m.close(); m.reopened(inode:nil); metadataReopened(m,1,originalParent)
        }
    }
    let q = try CreationMount(parent,"symlink-release-quarantine"), v = q.volume
    q.serial { v.createStageForTesting = { stage,_ in if stage == "reserved" { throw POSIXError(.ENOMEM) } }; v.createReleaseForTesting = { _,_,r in r.status = SFS_IO; r.system_errno = EIO; return SFS_IO } }
    let failure = createSymlink(q,target,attributes:timedCreationAttributes(0o700))
    q.serial { need(failure.0 == nil && code(failure.1) == Int(ENOMEM) && v.createStateForTesting.pending && v.createStateForTesting.quarantine && v.createStateForTesting.ticket == 1 && v.activeItemCount() == 1 && v.createOutcomeForTesting.release.status == SFS_IO,"primary symlink failure plus unresolved release quarantine") }
    q.close(); q.reopened(inode:nil)
}
func symlinkQueued(_ parent: URL) throws {
    for quarantine in [false,true] {
        let m = try CreationMount(parent,"symlink-queued-\(quarantine)",directory:quarantine), v = m.volume, before = v.anchor
        let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
        let originalParent = m.metadata(m.root)
        var preflights = 0, cleared = false
        weak var unreturned: StallionItem?
        v.enqueue {
            v.createStageForTesting = { stage,item in if stage == "preflight" { preflights += 1 }; if stage == "inserted" { unreturned = item; throw POSIXError(.ENOMEM) } }
            if quarantine { v.createAbortForTesting = { _,r in r.status = SFS_IO; r.transaction_active = 1; r.system_errno = EIO; return SFS_IO } }
            held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume symlink queue")
        }
        need(held.wait(timeout:.now()+20) == .success,"hold symlink queue")
        let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid())), first = timedCreationAttributes(0o700), next = timedCreationAttributes(0o700), target = FSFileName(string:"../target")
        replies.enter(); v.symlinkResultForTesting(FSFileName(string:"first"),directory:m.root,attributes:first,linkContents:target,caller:caller) { result,error in
            need(result == nil && code(error) == Int(ENOMEM),"first symlink failure"); v.createStageForTesting = nil; v.createAbortForTesting = nil; cleared = true; replies.leave()
        }
        replies.enter(); v.symlinkResultForTesting(FSFileName(string:"next"),directory:m.root,attributes:next,linkContents:target,caller:caller) { result,error in
            need(cleared && result == nil && code(error) == Int(ENOMEM),"queued symlink preserves first error after injection cleared"); replies.leave()
        }
        need(v.linkBudgetForTesting.0 == 2 && v.linkBudgetForTesting.1 == 2*ReadOnlyLimits.callbackOverhead + 9 + 2*target.data.count,"both names and targets charged")
        resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"symlink queue drained")
        m.serial { let state = v.createStateForTesting
            need(preflights == 1 && first.consumedAttributes.isEmpty && next.consumedAttributes.isEmpty && anchorMatches(before,v.anchor) && state.pending == quarantine && state.quarantine == quarantine && state.ticket == (quarantine ? 1 : 0) && unreturned == nil,"symlink queued guard and token-only cleanup")
            if quarantine { need(v.createOutcomeForTesting.cleanup.status == SFS_IO && !v.createOutcomeForTesting.discarded,"unresolved symlink abort receipt") }
        }
        need(v.linkBudgetForTesting.0 == 0 && v.linkBudgetForTesting.1 == 0,"symlink queue releases all charges")
        m.close(); m.reopened("first",inode:nil); m.reopened("next",inode:nil)
        if !quarantine { metadataReopened(m,1,originalParent) }
    }
    let m = try CreationMount(parent,"symlink-budget"), v = m.volume
    let originalParent = m.metadata(m.root)
    let held = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), replies = DispatchGroup()
    let name = FSFileName(string:String(repeating:"n",count:255)), target = FSFileName(data:Data(repeating:120,count:4096)), caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    need(name.data.count == 255 && target.data.count == 4096,"maximum delivered name/target")
    v.enqueue { held.signal(); need(resume.wait(timeout:.now()+20) == .success,"resume saturated symlink queue") }
    need(held.wait(timeout:.now()+20) == .success,"hold saturated symlink queue")
    var successes = 0, duplicates = 0
    for _ in 0..<ReadOnlyLimits.callbacks {
        replies.enter(); v.symlinkResultForTesting(name,directory:m.root,attributes:timedCreationAttributes(0o700),linkContents:target,caller:caller) { result,error in
            need((result != nil && error == nil) || (result == nil && code(error) == Int(EEXIST)),"first max symlink succeeds and later duplicate names refuse"); if result != nil { successes += 1 } else { duplicates += 1 }; replies.leave()
        }
    }
    need(v.linkBudgetForTesting.0 == 256 && v.linkBudgetForTesting.1 == 2_162_432,"exact max name+target callback bound")
    let refused: (FSCreateSymlinkResult?,Error?) = wait { done in v.symlinkResultForTesting(name,directory:m.root,attributes:timedCreationAttributes(0o700),linkContents:target,caller:caller) { done(($0,$1)) } }
    need(refused.0 == nil && code(refused.1) == Int(EAGAIN),"saturated symlink admission refuses without charge")
    resume.signal(); need(replies.wait(timeout:.now()+20) == .success,"bounded symlink admission drain")
    need(successes == 1 && duplicates == 255,"exact saturated symlink outcomes")
    let item = m.lookup(String(repeating:"n",count:255)) as! StallionItem; m.returned.append(item)
    m.state(2); symlinkReadback(m,item,target.data); m.close(); symlinkReopened(m,String(repeating:"n",count:255),inode:item.inode,target:target.data)
    creationTimesReopened(m,item.inode,InitialTimes(timedCreationAttributes(0o700)),originalParent,mode:0o700)
}
#endif

#if STALLION_CONTEXT_HANDLERS
func setXattr(_ m: Mounted, name: FSFileName = FSFileName(string: "note"), value: Data?,
              policy: FSVolume.SetXattrPolicy = .alwaysSet, item: FSItem? = nil,
              caller: CallerIdentity? = nil) -> (FSSetXattrResult?, Error?) {
    wait { done in m.volume.setXattrResultForTesting(name, value: value, item: item ?? m.file, policy: policy,
        caller: caller ?? CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))) { done(($0,$1)) } }
}
func coreXattr(_ h: OpaquePointer, inode: UInt64, name: Data, view: sfs_view = 0, pin: sfs_pin? = nil) -> Data? {
    var r = sfs_result(), size: UInt64 = 0
    let status = name.withUnsafeBytes { bytes -> sfs_status in
        if let pin { return sfs_image_pin_xattr_size(h,pin,bytes.baseAddress,bytes.count,&size,&r) }
        return sfs_image_xattr_size(h,view,inode,bytes.baseAddress,bytes.count,&size,&r)
    }
    if status == SFS_NOT_FOUND { return nil }
    need(status == SFS_OK && size <= UInt64(ReadOnlyLimits.xattrValue),"checked xattr size")
    var data = Data(count:Int(size)), count = 0
    let read = name.withUnsafeBytes { bytes in data.withUnsafeMutableBytes { output -> sfs_status in
        if let pin { return sfs_image_pin_read_xattr(h,pin,bytes.baseAddress,bytes.count,0,output.baseAddress,output.count,&count,&r) }
        return sfs_image_read_xattr(h,view,inode,bytes.baseAddress,bytes.count,0,output.baseAddress,output.count,&count,&r)
    } }
    need(read == SFS_OK && count == data.count,"exact complete binary xattr"); return data
}
func reopenedXattr(_ f: Fixture, name: Data = Data("note".utf8), view: sfs_view = 0, inode: UInt64? = nil) -> Data? {
    fault(0,0); var h: OpaquePointer?, r = sfs_result()
    need(sfs_image_open_readonly(f.url.path,"image.sfs",&h,&r) == SFS_OK,"xattr reopen")
    let value = coreXattr(h!,inode:inode ?? f.id,name:name,view:view)
    need(sfs_image_close(h,&r) == SFS_OK,"xattr reopen close"); return value
}
func xattrMetadataUnchanged(_ before: sfs_metadata_entry, _ after: sfs_metadata_entry) {
    need(before.entry.inode == after.entry.inode && before.entry.parent == after.entry.parent &&
         before.entry.kind == after.entry.kind && before.entry.size == after.entry.size &&
         before.entry.name_length == after.entry.name_length && sameBytes(before.entry.name,after.entry.name) &&
         before.mode == after.mode && before.uid == after.uid && before.gid == after.gid && before.flags == after.flags &&
         before.link_count == after.link_count && before.referenced_data_bytes == after.referenced_data_bytes,
         "xattr preserves identity, data allocation, link count and permissions")
    for (a,b) in [(before.birth,after.birth),(before.access,after.access),(before.modification,after.modification)] {
        need(a.seconds == b.seconds && a.nanoseconds == b.nanoseconds,"xattr preserves other times")
    }
}
func contextualXattrValues(_ parent: URL) throws {
    let f = try Fixture(parent,"xattr-values"), m = try Mounted(f), v = m.volume
    var oldView: sfs_view = 0
    m.serial { try! v.diagnosticMutationForTesting { h,r in
        need(sfs_image_snapshot(h,"before-xattr",12,&oldView,&r) == SFS_OK,"committed xattr snapshot")
    } }
    let before = namespaceMetadata(m,m.file), binary = Data([0,255,1,0,128])
    let result = setXattr(m,value:binary,policy:.mustReplace)
    need(result.0 != nil && result.1 == nil,"real set-xattr result")
    let after = namespaceMetadata(m,m.alias); xattrMetadataUnchanged(before,after)
    need(after.change.seconds != before.change.seconds || after.change.nanoseconds != before.change.nanoseconds,"xattr updates ctime")
    m.serial {
        need(coreXattr(m.coreHandle,inode:f.id,name:Data("note".utf8)) == binary,"hardlink alias xattr")
        need(coreXattr(m.coreHandle,inode:f.id,name:Data("note".utf8),view:oldView) == Data("value".utf8),"snapshot retains previous xattr")
        try! v.linkAccessForTesting(m.file,access:[.writeXattr,.readAttributes],caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid())))
        let refused: [FSVolume.AccessMask] = [[.writeXattr,.delete],[.writeXattr,.writeAttributes,.writeSecurity,.delete],
            [.writeXattr,.writeSecurity,.takeOwnership],FSVolume.AccessMask(rawValue:1<<30).union([.writeXattr,.writeSecurity])]
        for mask in refused {
            do { try v.linkAccessForTesting(m.file,access:mask,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))); need(false,"xattr granted unrelated access") }
            catch { need(code(error) == Int(EACCES),"mixed xattr mask delegates unrelated bits") }
        }
    }
    for rights: FSVolume.AccessMask in [[.writeXattr,.writeAttributes],[.writeXattr,.writeSecurity],[.writeXattr,.writeAttributes,.writeSecurity,.readAttributes]] {
        let allowed: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(m.file,access:rights,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
        need(allowed.0 != nil && allowed.1 == nil,"real access result allows independently eligible combined xattr and metadata/security rights")
    }
    let absent = FSFileName(string:"org.example.binary"), anchor = v.anchor, commits = v.diagnosticSnapshot().0.commits
    for policy in [FSVolume.SetXattrPolicy.mustReplace,.delete] {
        need(code(setXattr(m,name:absent,value:policy == .delete ? nil : binary,policy:policy).1) == Int(ENOATTR),"missing attribute policy")
    }
    need(code(setXattr(m,value:binary,policy:.mustCreate).1) == Int(EEXIST),"create existing attribute")
    for policy in [FSVolume.SetXattrPolicy.alwaysSet,.mustCreate,.mustReplace] {
        need(code(setXattr(m,name:absent,value:nil,policy:policy).1) == Int(EINVAL),"nil is not an empty set")
    }
    need(anchorMatches(v.anchor,anchor) && v.diagnosticSnapshot().0.commits == commits && v.diagnosticSnapshot().2 == nil,"policy failures neither commit nor poison delivery")
    let unchanged = namespaceMetadata(m,m.file)
    need(unchanged.change.seconds == after.change.seconds && unchanged.change.nanoseconds == after.change.nanoseconds,"policy failure preserves ctime")
    need(setXattr(m,name:absent,value:Data(),policy:.mustCreate).1 == nil,"empty attribute creates")
    m.serial { need(coreXattr(m.coreHandle,inode:f.id,name:absent.data) == Data(),"empty attribute remains present") }
    need(setXattr(m,name:absent,value:binary,policy:.mustReplace).1 == nil,"replace empty attribute")
    need(setXattr(m,name:absent,value:Data([9]),policy:.delete).1 == nil,"delete ignores supplied value")
    need(setXattr(m,value:nil,policy:.delete).1 == nil,"nil delete")
    need(setXattr(m,value:binary,policy:.mustCreate).1 == nil,"create after delete")
    let names: [Data] = [Data("com.apple.FinderInfo".utf8),Data("com.apple.quarantine".utf8),Data("com.apple.ResourceFork".utf8),
        Data("org.example/value".utf8),Data(".".utf8),Data("..".utf8),Data([0xc3,0xa9]),Data([0x65,0xcc,0x81]),Data([0xff]),Data(repeating:120,count:255)]
    var delivered: [(Data,Data)] = []
    for raw in names {
        try writableXattrName(raw)
        let name = FSFileName(data:raw), value = name.data == Data("com.apple.FinderInfo".utf8) ? Data(repeating:7,count:32) : binary
        need(setXattr(m,name:name,value:value).1 == nil,"ordinary delivered opaque name accepted")
        delivered.append((name.data,value))
        m.serial { need(coreXattr(m.coreHandle,inode:f.id,name:name.data) == value,"delivered name bytes roundtrip") }
    }
    let truncated = FSFileName(data:Data([97,0,98]))
    need(truncated.data == Data([97]) && setXattr(m,name:truncated,value:binary).1 == nil,"callback receives constructor's NUL prefix only")
    for (bytes,expected) in [(Data(),EINVAL),(Data([97,0,98]),EINVAL),(Data(repeating:97,count:256),ENAMETOOLONG)] {
        do { try writableXattrName(bytes); need(false,"raw invalid name accepted") }
        catch { need(code(error) == Int(expected),"raw-name validator independently rejects") }
    }
    let large = FSFileName(string:"large"), limit = Data(repeating:0xa5,count:ReadOnlyLimits.xattrValue)
    need(setXattr(m,name:large,value:limit).1 == nil,"one MiB boundary accepted")
    let largeAnchor = v.anchor
    need(code(setXattr(m,name:large,value:Data(count:ReadOnlyLimits.xattrValue+1)).1) == Int(E2BIG) &&
         code(setXattr(m,name:large,value:Data(count:ReadOnlyLimits.xattrValue+1),policy:.delete).1) == Int(E2BIG) && anchorMatches(largeAnchor,v.anchor),"set and ignored delete data stay bounded")
    m.close()
    need(reopenedXattr(f) == binary && reopenedXattr(f,view:oldView) == Data("value".utf8),"reopened current and historical values")
    for (name,value) in delivered { need(reopenedXattr(f,name:name) == value,"reopened ordinary xattr bytes") }
    need(reopenedXattr(f,name:large.data) == limit && reopenedXattr(f,name:absent.data) == nil && f.contents() == Data("original".utf8),"reopened value limit, deletion and unchanged file bytes")
}
func xattrItems(_ m: Mounted) -> [FSItem] {
    [m.file,m.root,namespaceLookup(m,"dir"),m.link]
}
func releaseXattrDirectory(_ m: Mounted, _ items: [FSItem]) {
    let error: Error? = wait { m.volume.reclaimForTesting(items[2],eligible:true,replyHandler:$0) }
    need(error == nil,"release xattr directory")
}
func xattrReadback(_ m: Mounted, _ item: FSItem, _ expected: Data) {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    let value: (FSGetXattrResult?,Error?) = wait { done in m.volume.xattrResultForTesting(item,caller:caller) { done(($0,$1)) } }
    let list: (FSListXattrsResult?,Error?) = wait { done in m.volume.xattrsResultForTesting(item,caller:caller) { done(($0,$1)) } }
    need(value.0 != nil && value.1 == nil && list.0 != nil && list.1 == nil,"actual SDK value and names result constructors")
    let bytes: (Data?,Error?) = wait { done in m.volume.getXattr(named:FSFileName(string:"note"),of:item) { done(($0,$1)) } }
    let names: ([FSFileName]?,Error?) = wait { done in m.volume.listXattrs(of:item) { done(($0,$1)) } }
    need(bytes.0 == expected && bytes.1 == nil && names.1 == nil && names.0!.map(\.data).contains(Data("note".utf8)),"exact committed value and enumerated name")
}
func reopenedXattrMetadata(_ f: Fixture, inode: UInt64) -> sfs_metadata_entry {
    fault(0,0); var h: OpaquePointer?, r = sfs_result(), value = sfs_metadata_entry()
    need(sfs_image_open_readonly(f.url.path,"image.sfs",&h,&r) == SFS_OK,"xattr metadata reopen")
    need(sfs_image_stat_metadata(h,0,inode,&value,&r) == SFS_OK,"xattr reopened metadata")
    need(sfs_image_close(h,&r) == SFS_OK,"xattr metadata reopen close"); return value
}
func contextualXattrKinds(_ parent: URL) throws {
    for flags in [UInt32(0),supportedBSDFlags] {
    let f = try Fixture(parent,"xattr-kinds-\(flags)",mode:0o700,sourceFlags:flags,directory:true,xattrProfile:true), m = try Mounted(f), items = xattrItems(m)
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    var persisted: [(UInt64,Data)] = []
    for (kind,item) in items.enumerated() {
        let before = namespaceMetadata(m,item), binary = Data([0,255,UInt8(kind),0,128])
        let key = FSFileName(string:"org.example.binary")
        for name in ["com.apple.system.Security","com.apple.system.other","com.apple.acl.text","com.apple.decmpfs","com.apple.macl","com.apple.provenance"] {
            for policy in [FSVolume.SetXattrPolicy.alwaysSet,.delete] {
                need(code(setXattr(m,name:FSFileName(string:name),value:Data(),policy:policy,item:item).1) == Int(ENOTSUP),"each kind retains forbidden security and semantic namespaces")
            }
        }
        let outsider = CallerIdentity(uid:caller.uid+1,gid:caller.gid)
        need(code(setXattr(m,value:Data(),item:item,caller:outsider).1) == Int(EACCES),"foreign caller cannot write an owned kind")
        for policy in [FSVolume.SetXattrPolicy.mustReplace,.delete] {
            need(code(setXattr(m,name:key,value:policy == .delete ? nil : binary,policy:policy,item:item).1) == Int(ENOATTR),"new kind missing attribute policy")
        }
        need(setXattr(m,name:key,value:Data(),policy:.mustCreate,item:item).1 == nil,"new kind empty create")
        m.serial { need(coreXattr(m.coreHandle,inode:before.entry.inode,name:key.data) == Data(),"new kind empty value remains present") }
        need(code(setXattr(m,name:key,value:binary,policy:.mustCreate,item:item).1) == Int(EEXIST),"new kind existing create refusal")
        need(setXattr(m,name:key,value:binary,policy:.mustReplace,item:item).1 == nil,"new kind replace")
        need(setXattr(m,name:key,value:Data([9]),policy:.delete,item:item).1 == nil,"new kind delete ignores bounded payload")
        need(setXattr(m,value:nil,policy:.delete,item:item).1 == nil,"new kind nil delete")
        let result = setXattr(m,value:binary,policy:.mustCreate,item:item)
        need(result.0 != nil && result.1 == nil,"actual SDK free-space result on supported kind")
        xattrReadback(m,item,binary)
        for (name,data) in [("com.apple.FinderInfo",Data(repeating:0,count:32)),("com.apple.quarantine",Data("0081;0;test;".utf8))] {
            need(setXattr(m,name:FSFileName(string:name),value:data,item:item).1 == nil,"ordinary FinderInfo and quarantine are opaque values")
        }
        let fork = FSFileName(string:"com.apple.ResourceFork"), anchor = m.volume.anchor
        if kind == 0 {
            need(setXattr(m,name:fork,value:binary,item:item).1 == nil && setXattr(m,name:fork,value:nil,policy:.delete,item:item).1 == nil,"regular resource fork remains supported")
        } else {
            for policy in [FSVolume.SetXattrPolicy.alwaysSet,.mustCreate,.mustReplace,.delete] {
                need(code(setXattr(m,name:fork,value:policy == .delete ? nil : binary,policy:policy,item:item).1) == Int(EPERM),"nonregular resource fork set and delete refuse before existence checks")
            }
            need(anchorMatches(anchor,m.volume.anchor),"resource fork refusal cannot commit")
            m.serial { need(coreXattr(m.coreHandle,inode:before.entry.inode,name:fork.data) == Data("inherited".utf8),"refused fork mutation preserves inherited bytes") }
        }
        for rights: FSVolume.AccessMask in [[.writeXattr],[.readXattr,.writeXattr],[.writeXattr,.writeAttributes,.writeSecurity]] {
            let access = namespaceAccess(m.volume,item,rights,caller:caller)
            need(access.0 != nil && access.1 == nil,"original owner read/write/metadata intersection")
        }
        let unrelated: FSVolume.AccessMask = [.writeXattr,.writeSecurity]
        for right: FSVolume.AccessMask in [.delete,.deleteChild,.takeOwnership,FSVolume.AccessMask(rawValue:1<<30)] {
            need(code(namespaceAccess(m.volume,item,unrelated.union(right)).1) == Int(EACCES),"xattr grant cannot authorize unrelated rights")
        }
        let large = FSFileName(string:"large"), value = Data(repeating:0xa5,count:ReadOnlyLimits.xattrValue)
        need(setXattr(m,name:large,value:value,item:item).1 == nil,"each kind accepts bounded whole value")
        let bound = m.volume.anchor
        for policy in [FSVolume.SetXattrPolicy.alwaysSet,.delete] {
            need(code(setXattr(m,name:large,value:Data(count:ReadOnlyLimits.xattrValue+1),policy:policy,item:item).1) == Int(E2BIG),"each kind bounds set and ignored delete bytes")
        }
        need(anchorMatches(bound,m.volume.anchor),"oversized values do not commit")
        need(setXattr(m,name:large,value:nil,policy:.delete,item:item).1 == nil,"remove bounded test value")
        let after = namespaceMetadata(m,item); xattrMetadataUnchanged(before,after)
        persisted.append(((item as! StallionItem).inode,binary))
    }
    // Aliases address the link inode; replacing or removing its lexical target cannot retarget EA operations.
    need(namespaceLink(m,m.link,name:Data("link-alias".utf8)).1 == nil,"hardlink a symlink")
    let alias = namespaceLookup(m,"link-alias"); need(alias === m.link,"symlink aliases share canonical identity")
    need(setXattr(m,value:Data([7]),item:alias).1 == nil,"symlink alias xattr")
    xattrReadback(m,m.link,Data([7])); xattrReadback(m,m.file,persisted[0].1)
    need(removal(m,name:Data("file".utf8)).1 == nil,"remove lexical symlink target")
    need(setXattr(m,value:Data([8]),item:m.link).1 == nil,"dangling symlink xattr")
    need(namespaceLink(m,items[2],name:Data("file".utf8)).1 != nil,"directory hardlink remains refused")
    need(namespaceLink(m,m.link,name:Data("file".utf8)).1 == nil,"replace target name with another symlink alias")
    need(setXattr(m,value:Data([9]),item:m.link).1 == nil,"changed target cannot redirect xattr")
    xattrReadback(m,m.file,persisted[0].1)
    releaseXattrDirectory(m,items); m.close()
    for (index,entry) in persisted.enumerated() {
        need(reopenedXattr(f,inode:entry.0) == (index == 3 ? Data([9]) : entry.1),"closed readonly readback for each linked kind and root")
        for (name,value) in [("com.apple.FinderInfo",Data(repeating:0,count:32)),("com.apple.quarantine",Data("0081;0;test;".utf8))] {
            need(reopenedXattr(f,name:Data(name.utf8),inode:entry.0) == value,"closed ordinary xattr bytes")
        }
    }
    need(f.contents() == Data("original".utf8),"link xattrs never change target contents")
    }
}
func contextualXattrKindPolicy(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    // Read admission is deliberately independent of the stricter mutation policy.
    for readOnly in [false,true] { for profile in 0..<5 {
        let mode: UInt32 = profile == 0 ? 0o400 : profile == 1 ? 0o1600 : 0o600
        let flags: UInt32 = profile == 2 ? 1 : profile == 3 ? 0x8000 : 0
        let f = try Fixture(parent,"xattr-kind-read-\(readOnly)-\(profile)",mode:mode,sourceFlags:flags,directory:true,xattrProfile:true)
        let m = try Mounted(f,writable:!readOnly), items = xattrItems(m), before = m.volume.anchor
        for item in items {
            xattrReadback(m,item,Data("value".utf8))
            if item !== m.file {
                let fork: (Data?,Error?) = wait { done in m.volume.getXattr(named:FSFileName(string:"com.apple.ResourceFork"),of:item) { done(($0,$1)) } }
                need(fork.0 == Data("inherited".utf8) && fork.1 == nil,"read policy retains inherited nonregular resource fork bytes")
            }
            need(namespaceAccess(m.volume,item,.readXattr).1 == nil,"read0400 alone admitted without search, writable resource or mutation flags")
            if readOnly || profile < 2 {
                let expected = readOnly ? EROFS : EACCES
                for policy in [FSVolume.SetXattrPolicy.alwaysSet,.delete] {
                    need(code(setXattr(m,value:policy == .delete ? nil : Data([1]),policy:policy,item:item).1) == Int(expected),"readable object still refuses mutation")
                }
                need(namespaceAccess(m.volume,item,[.readXattr,.writeXattr]).0 == nil,"read grant cannot satisfy combined mutation mask")
            } else {
                need(namespaceAccess(m.volume,item,[.readXattr,.writeXattr,.writeSecurity]).1 == nil,"supported flags retain combined owner xattr/security authority")
            }
        }
        need(anchorMatches(before,m.volume.anchor) && m.volume.diagnosticSnapshot().0.commits == 0,"read and refusal matrix makes no commit")
        releaseXattrDirectory(m,items); m.close()
    } }
    for profile in 0..<5 {
        let f = try Fixture(parent,"xattr-kind-denial-\(profile)",mode:profile == 0 ? 0 : 0o600,acl:profile == 1,owner:profile == 2 ? geteuid()+1 : geteuid(),directory:true,xattrProfile:true)
        let m = try Mounted(f), items = xattrItems(m), before = m.volume.anchor
        let identity = profile == 3 ? CallerIdentity(uid:-1,gid:caller.gid) : profile == 4 ? CallerIdentity(uid:caller.uid,gid:-1) : caller
        for item in items {
            let expected = profile == 1 ? ENOTSUP : EACCES
            let value: (FSGetXattrResult?,Error?) = wait { done in m.volume.xattrResultForTesting(item,caller:identity) { done(($0,$1)) } }
            let list: (FSListXattrsResult?,Error?) = wait { done in m.volume.xattrsResultForTesting(item,caller:identity) { done(($0,$1)) } }
            need(value.0 == nil && code(value.1) == Int(expected) && list.0 == nil && code(list.1) == Int(expected),"new kind read mode/ACL/exact caller refusal")
            for policy in [FSVolume.SetXattrPolicy.alwaysSet,.delete] {
                need(code(setXattr(m,value:Data(),policy:policy,item:item,caller:identity).1) == Int(expected),"new kind write mode/ACL/exact caller refusal")
            }
            for rights: FSVolume.AccessMask in [[.writeXattr],[.readXattr,.writeXattr],[.writeXattr,.writeAttributes,.writeSecurity]] {
                need(code(namespaceAccess(m.volume,item,rights,caller:identity).1) == Int(expected),"combined rights retain original-state denial")
            }
        }
        need(anchorMatches(before,m.volume.anchor) && m.volume.diagnosticSnapshot().0.commits == 0,"policy refusals preserve receipt and no-commit state")
        releaseXattrDirectory(m,items); m.close()
    }
    for mode: UInt32 in [0o200,0o300] {
        let f = try Fixture(parent,"xattr-write-only-\(mode)",mode:mode,directory:true,xattrProfile:true), m = try Mounted(f), items = xattrItems(m)
        for (kind,item) in items.enumerated() {
            need(setXattr(m,value:Data([2]),item:item).1 == nil && namespaceAccess(m.volume,item,.writeXattr).1 == nil,"write0200 alone admits EA without read/search")
            need(code(namespaceAccess(m.volume,item,[.readXattr,.writeXattr]).1) == Int(EACCES),"write cannot grant missing read0400")
            if kind == 1 || kind == 2 {
                let result = namespaceAccess(m.volume,item,[.addSubdirectory,.writeXattr,.writeAttributes,.writeSecurity])
                need(mode == 0o300 ? result.0 != nil && result.1 == nil : result.0 == nil && code(result.1) == Int(EACCES),"creation plus EA requires independent original search bit")
            }
        }
        releaseXattrDirectory(m,items); m.close()
    }
    let readFixture = try Fixture(parent,"xattr-kind-result-refusal",directory:true,xattrProfile:true), readMount = try Mounted(readFixture), readItems = xattrItems(readMount)
    let readAnchor = readMount.volume.anchor
    for item in readItems { for operation in ["FSGetXattrResult","FSListXattrsResult"] {
        var reached = false
        readMount.serial { readMount.volume.rejectResultForTesting = { type in reached = reached || type == operation; return type == operation } }
        let rejected: (Bool,Error?) = wait { done in
            if operation == "FSGetXattrResult" { readMount.volume.xattrResultForTesting(item,caller:caller) { done(($0 == nil,$1)) } }
            else { readMount.volume.xattrsResultForTesting(item,caller:caller) { done(($0 == nil,$1)) } }
        }
        need(reached && rejected.0 && code(rejected.1) == Int(EIO),"new-kind value/names constructor rejection")
    } }
    readMount.serial { readMount.volume.rejectResultForTesting = nil }
    need(anchorMatches(readAnchor,readMount.volume.anchor) && readMount.volume.diagnosticSnapshot().0.commits == 0,"read constructor failures preserve anchor and ownership")
    for item in readItems { xattrReadback(readMount,item,Data("value".utf8)) }
    releaseXattrDirectory(readMount,readItems); readMount.close()
    // Immutable metadata is a policy input only; core images do not admit that flag.
    for kind in [SFS_FILE,SFS_DIRECTORY,SFS_SYMLINK] {
        var metadata = sfs_metadata_entry(); metadata.entry.kind = kind; metadata.uid = geteuid(); metadata.mode = 0o600; metadata.flags = UInt32(UF_IMMUTABLE)
        do { try checkXattrOwnerPolicy(metadata,owner:geteuid(),caller:caller); need(false,"immutable policy input admitted") }
        catch { need(code(error) == Int(ENOTSUP),"explicit immutable policy denial") }
    }
}
func contextualXattrKindIdentity(_ parent: URL) throws {
    for kind in 1..<4 { for scenario in 0..<7 {
        let f = try Fixture(parent,"xattr-kind-identity-\(kind)-\(scenario)",directory:true,xattrProfile:true), m = try Mounted(f), items = xattrItems(m)
        let item = items[kind] as! StallionItem, token = item.pin!, before = m.volume.anchor
        var target: FSItem = item
        if scenario == 0 { target = StallionItem(item.inode) }
        if scenario == 1 { m.serial { item.pin = nil } }
        if scenario == 2 { m.serial { item.pin = sfs_pin() } }
        if scenario == 3 { m.serial { item.pin = (m.file as! StallionItem).pin } }
        if scenario == 4 { need(wait { m.volume.reclaimForTesting(item,eligible:true,replyHandler:$0) } == nil,"reclaim new-kind xattr target") }
        if scenario == 5 { m.resource.revoke() }
        if scenario == 6 { let _: Bool = wait { done in m.volume.unmount { done(true) } } }
        let expected = scenario == 3 ? EIO : scenario == 5 ? EACCES : scenario == 6 ? ENXIO : EINVAL
        let access = namespaceAccess(m.volume,target,.writeXattr)
        need(access.0 == nil && code(access.1) == Int(expected),"actual access rejects foreign/reclaimed/wrong-pin/revoked/unmounted item")
        for policy in [FSVolume.SetXattrPolicy.alwaysSet,.delete] {
            let result = setXattr(m,value:Data([3]),policy:policy,item:target)
            need(result.0 == nil && code(result.1) == Int(expected),"setter shares exact canonical full-pin and resource gates")
        }
        need(anchorMatches(before,m.volume.anchor) && m.volume.diagnosticSnapshot().0.commits == 0,"identity/resource refusal leaves committed anchor")
        if (1...3).contains(scenario) { m.serial { item.pin = token } }
        if scenario == 6 { need(wait { m.volume.mount(arguments:[],replyHandler:$0) } == nil,"remount after xattr access refusal") }
        if !(kind == 2 && scenario == 4) { releaseXattrDirectory(m,items) }
        m.close(); need(reopenedXattr(f,inode:item.inode) == Data("value".utf8),"identity refusals preserve closed xattrs")
    } }
}
func contextualXattrDetachedKinds(_ parent: URL) throws {
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    for symlink in [false,true] {
        let m = try CreationMount(parent,"xattr-detached-kind-\(symlink)",limit:3), v = m.volume
        let target = Data("../missing/../../target".utf8)
        let item = symlink ? createSymlink(m,FSFileName(data:target),name:"item").2! : m.create("item",request:creationAttributes(0o700),type:.directory).2!
        func set(_ value: Data?, _ policy: FSVolume.SetXattrPolicy = .alwaysSet) -> (FSSetXattrResult?,Error?) {
            wait { done in v.setXattrResultForTesting(FSFileName(string:"note"),value:value,item:item,policy:policy,caller:caller) { done(($0,$1)) } }
        }
        need(set(Data([1])).1 == nil,"linked EA before final unlink")
        let removed: (FSRemoveItemResult?,Error?) = wait { done in v.removeResultForTesting(item,name:FSFileName(string:"item"),directory:m.root,caller:caller) { done(($0,$1)) } }
        need(removed.0 != nil && removed.1 == nil && item.lastKnownParent != nil,"real final unlink retains parent witness")
        let token = item.pin!, witness = item.lastKnownParent!, original = metadataValue(m,item)
        need(set(Data([0,255]),.mustReplace).1 == nil,"held directory/symlink exact-pin replacement")
        xattrMetadataUnchanged(original,metadataValue(m,item))
        need(item.lastKnownParent?.item == witness.item && item.lastKnownParent?.parent == witness.parent && sameBytes(item.lastKnownParent!.pin,witness.pin) && sameBytes(item.pin!,token),"EA changes preserve last-parent witness and full pin")
        let value: (FSGetXattrResult?,Error?) = wait { done in v.xattrResultForTesting(item,caller:caller) { done(($0,$1)) } }
        let names: (FSListXattrsResult?,Error?) = wait { done in v.xattrsResultForTesting(item,caller:caller) { done(($0,$1)) } }
        need(value.0 != nil && value.1 == nil && names.0 != nil && names.1 == nil,"held get/list constructors do not fabricate a parent")
        m.serial { need(coreXattr(m.coreHandle,inode:item.inode,name:Data("note".utf8),pin:token) == Data([0,255]),"held bytes through original pin") }
        if symlink { symlinkReadback(m,item,target,heldPin:token) }
        else { need(code(m.create("forbidden",parent:item).1) == Int(ENOENT),"EA grant does not confer detached namespace authority") }
        need(wait { v.reclaimForTesting(item,eligible:false,replyHandler:$0) } == nil,"false reclaim preserves held EA owner")
        need(set(nil,.delete).1 == nil && set(Data(),.mustCreate).1 == nil,"held delete and empty re-create")
        need(m.reclaim(item) == nil,"true reclaim retires held EA owner")
        need(code(set(Data()).1) == Int(EINVAL),"retired EA target refuses")
        m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(item.pin == nil && item.lastKnownParent == nil && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"retirement clears witness and pin") }
        m.close(); m.reopened("item",inode:nil)
    }
}
func contextualXattrRefusals(_ parent: URL) throws {
    for index in 0..<5 {
        let f = try Fixture(parent,"xattr-policy-\(index)",mode:index == 0 ? 0o400 : index == 1 ? 0o1600 : 0o600,
            acl:index == 2,owner:index == 3 ? geteuid()+1 : geteuid(),sourceFlags:index == 4 ? 1 : 0)
        let m = try Mounted(f), v = m.volume, anchor = v.anchor
        if index == 4 {
            need(setXattr(m,value:Data([1])).1 == nil,"supported flags admit ordinary xattr mutation")
            m.close(); need(reopenedXattr(f) == Data([1]),"flagged xattr persists"); continue
        }
        let expected = [EACCES,EACCES,ENOTSUP,EACCES,ENOTSUP][index]
        need(code(setXattr(m,value:Data([1])).1) == Int(expected),"xattr mode/ACL/owner/flags refusal")
        for rights: FSVolume.AccessMask in [[.writeXattr],[.writeXattr,.writeAttributes],[.writeXattr,.writeSecurity],[.writeXattr,.writeAttributes,.writeSecurity]] {
            let denied: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(m.file,access:rights,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
            need(denied.0 == nil && code(denied.1) == Int(expected),"combined metadata/security rights retain xattr mode/ACL/owner/flags refusal")
        }
        need(anchorMatches(v.anchor,anchor) && v.diagnosticSnapshot().0.commits == 0,"refused xattr unchanged")
        m.close(); need(reopenedXattr(f) == Data("value".utf8),"refused xattr persists original")
    }
    let f = try Fixture(parent,"xattr-refusals",directory:true), m = try Mounted(f), v = m.volume, anchor = v.anchor
    for name in ["com.apple.system.Security","com.apple.system.anything","com.apple.acl.text","com.apple.decmpfs","com.apple.macl","com.apple.provenance"] {
        need(code(setXattr(m,name:FSFileName(string:name),value:Data()).1) == Int(ENOTSUP),"unsupported policy metadata refused")
    }
    var callers = [CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid())),CallerIdentity(uid:-1,gid:Int(getegid())),CallerIdentity(uid:Int(geteuid()),gid:-1)]
    if geteuid() != 0 { callers.append(CallerIdentity(uid:0,gid:0)) }
    for caller in callers {
        need(code(setXattr(m,value:Data(),caller:caller).1) == Int(EACCES),"foreign/unrepresentable xattr caller")
        let denied: (FSCheckAccessResult?,Error?) = wait { done in v.accessForTesting(m.file,access:[.writeXattr,.writeAttributes,.writeSecurity],caller:caller) { done(($0,$1)) } }
        need(denied.0 == nil && code(denied.1) == Int(EACCES),"combined xattr and metadata/security rights preserve exact owner and valid caller identity")
    }
    let directory = namespaceLookup(m,"dir")
    for item in [m.root,m.link,directory] { need(code(setXattr(m,name:FSFileName(string:"com.apple.ResourceFork"),value:Data(),item:item).1) == Int(EPERM),"nonregular resource fork mutation refused") }
    need(code(setXattr(m,value:Data(),item:StallionItem(f.id)).1) == Int(EINVAL),"foreign canonical item refused")
    m.serial { var r = sfs_result(); need(sfs_image_begin(m.coreHandle,&r) == SFS_OK,"active transaction refusal setup") }
    need(code(setXattr(m,value:Data()).1) == Int(EBUSY),"xattr cannot enter an existing transaction")
    m.serial { var r = sfs_result(); need(sfs_image_abort(m.coreHandle,&r) == SFS_OK,"original transaction remains caller-owned") }
    need(anchorMatches(v.anchor,anchor) && v.diagnosticSnapshot().0.commits == 0,"preflight refusals never mutate")
    let released: Error? = wait { v.reclaimForTesting(m.file,eligible:true,replyHandler:$0) }
    need(released == nil && code(setXattr(m,value:Data()).1) == Int(EINVAL),"reclaimed target refused")
    let directoryReleased: Error? = wait { v.reclaimForTesting(directory,eligible:true,replyHandler:$0) }
    need(directoryReleased == nil,"release retained xattr refusal directory")
    m.close(); need(reopenedXattr(f) == Data("value".utf8),"all refusals preserve original")
    let roFixture = try Fixture(parent,"xattr-readonly"), ro = try Mounted(roFixture,writable:false)
    need(code(setXattr(ro,value:Data()).1) == Int(EROFS),"unbound readonly contextual setter refused")
    let denied: (FSCheckAccessResult?,Error?) = wait { done in ro.volume.accessForTesting(ro.file,access:[.writeXattr,.writeAttributes,.writeSecurity],caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
    need(denied.0 == nil && code(denied.1) == Int(EACCES),"readonly resource refuses combined xattr and metadata/security access"); ro.close()
    let detachedFixture = try Fixture(parent,"xattr-detached"), detached = try Mounted(detachedFixture)
    detached.serial { try! detached.volume.diagnosticMutationForTesting { h,r in
        need(sfs_image_unlink_expected(h,1,"file",4,detachedFixture.id,&r) == SFS_OK &&
             sfs_image_unlink_expected(h,1,"alias",5,detachedFixture.id,&r) == SFS_OK,"controlled core detach; no contextual final unlink")
    } }
    need(setXattr(detached,value:Data([0,255]),policy:.mustReplace).1 == nil,"detached pin xattr mutation")
    detached.serial {
        need(coreXattr(detached.coreHandle,inode:detachedFixture.id,name:Data("note".utf8),pin:(detached.file as! StallionItem).pin!) == Data([0,255]),"detached value isolated")
        var r = sfs_result(), e = sfs_entry()
        need(sfs_image_lookup(detached.coreHandle,0,1,"file",4,&e,&r) == SFS_NOT_FOUND &&
             sfs_image_lookup(detached.coreHandle,0,1,"alias",5,&e,&r) == SFS_NOT_FOUND,"xattr does not resurrect names")
    }
    need(setXattr(detached,value:nil,policy:.delete).1 == nil,"detached xattr delete"); detached.close()
}
func contextualXattrFailures(_ parent: URL) throws {
    for kind in 0..<4 { for mode in 0..<9 {
        let f = try Fixture(parent,"xattr-failure-\(kind)-\(mode)",directory:true,xattrProfile:true), m = try Mounted(f), v = m.volume, anchor = v.anchor
        let items = xattrItems(m), item = items[kind], inode = (item as! StallionItem).inode, original = namespaceMetadata(m,item)
        var originalCommit = sfs_result()
        m.serial {
            if mode == 0 { v.rejectResultForTesting = { $0 == "FSSetXattrResult" } }
            if mode == 1 { v.diagnosticBeforeCommit = { m.resource.revoke() } }
            if mode == 2 { v.diagnosticBeforePrepare = { sfs_image_clear_read_cache(m.coreHandle); fault(8,1) } }
            if mode == 8 { v.xattrCommitReceiptForTesting = { original,receipt in originalCommit = original; receipt.fence_succeeded = 0 } }
        }
        if mode == 3 { fault(7,1) }
        if mode == 4 { fault(1,1) }
        if mode == 5 || mode == 6 { fault(4,Int32(mode-4)) }
        if mode == 7 { fault(6,1) }
        let result = setXattr(m,value:Data([8,0,255]),item:item)
        let expected = mode == 0 || mode == 2 || mode == 8 ? EIO : mode == 1 ? EACCES : mode == 3 ? ENOMEM : mode == 7 ? ENXIO : ENOSPC
        need(result.0 == nil && code(result.1) == Int(expected) && anchorMatches(v.anchor,anchor),"xattr failure never acknowledges a result")
        if (2...7).contains(mode) { need(hits() > 0,"real core fault reached") }
        if mode == 5 || mode == 6 {
            let failure = v.diagnosticSnapshot().2!
            need(failure.result.status == (mode == 5 ? SFS_IO : SFS_OUTCOME_UNKNOWN) &&
                 failure.result.phase == (mode == 5 ? SFS_PHASE_RECORD_BARRIER : SFS_PHASE_COMMIT_BARRIER) &&
                 failure.result.poisoned != 0,"original xattr fence receipt retained")
            fault(0,0); need(code(setXattr(m,value:Data(),item:item).1) == Int(ENOSPC),"xattr fence failure stays sticky")
        }
        if mode == 0 {
            m.serial { var r = sfs_result(), info = sfs_image_information()
                need(sfs_image_get_information(m.coreHandle,&info,&r) == SFS_OK && r.transaction_active == 0 && anchorMatches(r,anchor),"result failure verified abort") }
            need(code(m.sync()) == Int(EIO),"xattr constructor failure survives sync")
        }
        fault(0,0)
        if mode == 8 {
            need(originalCommit.status == SFS_OK && originalCommit.fence_succeeded == 3 && originalCommit.transaction_active == 0 && v.diagnosticSnapshot().0.commitSuccess == 1,"malformed EA receipt preserves original actual successful commit")
            need(code(setXattr(m,value:Data(),item:item).1) == Int(EIO),"malformed receipt remains first delivery error")
            for held in [items[0],items[2],items[3]] {
                let own = held as! StallionItem, token = own.pin!
                need(code(wait { v.reclaimForTesting(held,eligible:true,replyHandler:$0) }) == Int(ESTALE),"old anchor reports consumed-error reclaim")
                m.serial { var value = sfs_pin_stat(), r = sfs_result(); need(own.pin == nil && own.lastKnownParent == nil && !v.ownsForTesting(own) && sfs_image_pin_stat(m.coreHandle,token,&value,&r) == SFS_INVALID,"consumed error retires exact pin without retry") }
            }
            need(v.diagnosticSnapshot().2?.code == Int(EIO),"cleanup preserves malformed receipt error")
        } else { releaseXattrDirectory(m,items) }
        m.close()
        if mode != 6 {
            need(reopenedXattr(f,inode:inode) == (mode == 8 ? Data([8,0,255]) : Data("value".utf8)),"closed EA recovery follows known commit outcome")
            let recovered = reopenedXattrMetadata(f,inode:inode); xattrMetadataUnchanged(original,recovered)
            if mode != 8 { need(sameBytes(original.change,recovered.change),"known abort preserves original ctime") }
            need(f.contents() == Data("original".utf8),"known EA failure preserves file data")
        }
        // An unknown commit outcome retains its error and asserts neither durable state.
    } }
    for kind in 0..<4 {
        let f = try Fixture(parent,"xattr-capacity-\(kind)",directory:true,capacity:512*1024,xattrProfile:true), m = try Mounted(f), anchor = m.volume.anchor
        let items = xattrItems(m), item = items[kind], inode = (item as! StallionItem).inode, original = namespaceMetadata(m,item)
        let result = setXattr(m,value:Data(count:ReadOnlyLimits.xattrValue),item:item)
        need(result.0 == nil && code(result.1) == Int(ENOSPC) && anchorMatches(m.volume.anchor,anchor),"real xattr append capacity refuses atomically")
        let failure = m.volume.diagnosticSnapshot().2!
        need(failure.result.status == SFS_LIMIT && failure.result.limit_reason == SFS_LIMIT_APPEND_CAPACITY,"capacity receipt preserves limit reason")
        releaseXattrDirectory(m,items); m.close(); need(reopenedXattr(f,inode:inode) == Data("value".utf8),"capacity failure preserves original xattr")
        let recovered = reopenedXattrMetadata(f,inode:inode); xattrMetadataUnchanged(original,recovered)
        need(sameBytes(original.change,recovered.change),"capacity failure preserves ctime")
    }
}
func contextualXattrQueue(_ parent: URL) throws {
    for kind in 0..<4 {
        let f = try Fixture(parent,"xattr-queue-\(kind)",directory:true,xattrProfile:true), m = try Mounted(f), v = m.volume
        let items = xattrItems(m), item = items[kind], inode = (item as! StallionItem).inode
        let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), replies = DispatchGroup()
        let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid())), name = FSFileName(string:"race"), data = Data([0,255])
        var outcomes: [Int] = []
        v.enqueue { held.signal(); need(release.wait(timeout:.now()+20) == .success,"release xattr policy race") }
        need(held.wait(timeout:.now()+20) == .success,"hold xattr queue")
        for _ in 0..<2 {
            replies.enter(); v.setXattrResultForTesting(name,value:data,item:item,policy:.mustCreate,caller:caller) { result,error in
                need((result != nil) == (error == nil),"xattr result and error exclusive"); outcomes.append(code(error)); replies.leave()
            }
        }
        let deletedName = FSFileName(string:"note")
        replies.enter(); v.setXattrResultForTesting(deletedName,value:data,item:item,policy:.delete,caller:caller) { result,error in
            need(result != nil && error == nil,"queued delete ignores retained value"); replies.leave()
        }
        let charged = v.linkBudgetForTesting
        need(charged.0 == 3 && charged.1 == 2*(ReadOnlyLimits.callbackOverhead+name.data.count+data.count) +
             ReadOnlyLimits.callbackOverhead+deletedName.data.count+data.count,"queued xattrs charge name and value, including ignored delete bytes")
        release.signal(); need(replies.wait(timeout:.now()+20) == .success,"both xattr policies finish")
        m.serial {}
        need(outcomes == [0,Int(EEXIST)] && v.linkBudgetForTesting.0 == 0 && v.linkBudgetForTesting.1 == 0,"serialized create-only policy and ticket release")
        releaseXattrDirectory(m,items); m.close(); need(reopenedXattr(f,name:name.data,inode:inode) == data && reopenedXattr(f,inode:inode) == nil,"policy-race winner and deletion persist")
        let failedFixture = try Fixture(parent,"xattr-queued-failure-\(kind)",directory:true,xattrProfile:true), failed = try Mounted(failedFixture), fv = failed.volume, anchor = fv.anchor
        let failedItems = xattrItems(failed), failedItem = failedItems[kind], failedInode = (failedItem as! StallionItem).inode, failedMetadata = namespaceMetadata(failed,failedItem)
        let entered = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), done = DispatchGroup()
        fv.enqueue { fv.diagnosticBeforePrepare = { throw POSIXError(.ENOMEM) }; entered.signal(); need(resume.wait(timeout:.now()+20) == .success,"release failing xattr queue") }
        need(entered.wait(timeout:.now()+20) == .success,"hold failing xattr queue")
        for index in 0..<2 {
            done.enter(); fv.setXattrResultForTesting(FSFileName(string:"note"),value:data,item:failedItem,policy:.alwaysSet,caller:caller) { result,error in
                need(result == nil && code(error) == Int(ENOMEM),"queued xattr returns first failure")
                if index == 0 { fv.diagnosticBeforePrepare = nil }; done.leave()
            }
        }
        resume.signal(); need(done.wait(timeout:.now()+20) == .success,"drain failing xattr queue")
        need(anchorMatches(fv.anchor,anchor) && fv.diagnosticSnapshot().0.commits == 0 && code(failed.sync()) == Int(ENOMEM),"no later xattr commit after delivery failure")
        failed.serial {}
        need(fv.linkBudgetForTesting.0 == 0 && fv.linkBudgetForTesting.1 == 0,"failed xattr tickets returned")
        releaseXattrDirectory(failed,failedItems); failed.close(); need(reopenedXattr(failedFixture,inode:failedInode) == Data("value".utf8),"queued failure preserves reopened xattr")
        let recovered = reopenedXattrMetadata(failedFixture,inode:failedInode); xattrMetadataUnchanged(failedMetadata,recovered)
        need(sameBytes(failedMetadata.change,recovered.change),"queued abort preserves original ctime")
        let budgetFixture = try Fixture(parent,"xattr-admission-\(kind)",directory:true,xattrProfile:true), budgetMount = try Mounted(budgetFixture), bv = budgetMount.volume
        let budgetItems = xattrItems(budgetMount), budgetItem = budgetItems[kind], budgetInode = (budgetItem as! StallionItem).inode
        let blocked = DispatchSemaphore(value:0), unblock = DispatchSemaphore(value:0), drained = DispatchGroup()
        bv.enqueue { blocked.signal(); need(unblock.wait(timeout:.now()+20) == .success,"release saturated xattr queue") }
        need(blocked.wait(timeout:.now()+20) == .success,"hold saturated xattr queue")
        for _ in 0..<ReadOnlyLimits.callbacks {
            drained.enter(); bv.enqueue(rejected:{ _ in need(false,"fill xattr callback budget") }) { drained.leave() }
        }
        let full = bv.linkBudgetForTesting
        need(code(setXattr(budgetMount,value:data,item:budgetItem).1) == Int(EAGAIN) && bv.linkBudgetForTesting.0 == full.0 &&
             bv.linkBudgetForTesting.1 == full.1,"xattr saturation rejects without consuming a ticket")
        unblock.signal(); need(drained.wait(timeout:.now()+20) == .success,"drain saturated xattr queue")
        let cutoff = DispatchSemaphore(value:0), continueCutoff = DispatchSemaphore(value:0), completed = DispatchGroup()
        bv.enqueue { cutoff.signal(); need(continueCutoff.wait(timeout:.now()+20) == .success,"release xattr unmount cutoff") }
        need(cutoff.wait(timeout:.now()+20) == .success,"hold xattr before unmount")
        completed.enter(); bv.setXattrResultForTesting(FSFileName(string:"note"),value:data,item:budgetItem,policy:.alwaysSet,caller:caller) { result,error in
            need(result != nil && error == nil,"precutoff xattr commits"); completed.leave()
        }
        completed.enter(); bv.unmount { completed.leave() }
        need(code(setXattr(budgetMount,value:data,policy:.delete,item:budgetItem).1) == Int(EAGAIN),"postcutoff xattr immediately refused")
        continueCutoff.signal(); need(completed.wait(timeout:.now()+20) == .success,"xattr and ordered unmount complete")
        need(code(setXattr(budgetMount,value:data,item:budgetItem).1) == Int(ENXIO) && bv.linkBudgetForTesting.0 == 0 &&
             bv.linkBudgetForTesting.1 == 0,"unmounted xattr refuses and releases all tickets")
        releaseXattrDirectory(budgetMount,budgetItems); budgetMount.close(); need(reopenedXattr(budgetFixture,inode:budgetInode) == data,"only precutoff xattr persists")
    }
}

#endif

#endif
#if STALLION_MOUNT_TRACE && STALLION_CONTEXT_HANDLERS && STALLION_WRITE_DIAGNOSTIC
func accessBranchChecks(_ parent: URL) throws {
    for writable in [false, true] { for privileged in [false, true] {
    let caller = CallerIdentity(uid: privileged ? 0 : Int(geteuid()), gid: privileged ? 0 : Int(getegid()))
    for scenario in 0..<6 {
        let f = try Fixture(parent, "access-branch-\(writable)-\(privileged)-\(scenario)", mode: 0,
                            acl: scenario == 2, owner: scenario == 1 ? geteuid() + 1 : geteuid())
        let resource = SeekResource(url: f.url, writable: true)
        let m = try Mounted(f, writable: writable, suppliedResource: resource), v = m.volume
        need(v.owner == geteuid(), "actual captured volume owner")
        var constructors = 0
        m.serial {
            v.rejectResultForTesting = { _ in constructors += 1; return false }
            v.getAccessBoundaryForTesting = {
                if scenario == 3 { resource.observationsBeforeRevocation = 0 }
                if scenario == 4 { sfs_image_clear_read_cache(m.coreHandle); fault(8, 1) }
                return scenario == 5 ? POSIXError(.EACCES) : nil
            }
        }
        func get() -> (FSGetAttributesResult?, Error?) {
            MountTrace.shared.resetForTesting()
            let request = FSItem.GetAttributesRequest(); request.wantedAttributes = .type
            return wait { done in v.attributesResultForTesting(request, item: m.file, caller: caller) { done(($0, $1)) } }
        }
        let result = get(); m.serial {}
        let expected = [0, Int(EACCES), Int(ENOTSUP), Int(EACCES), Int(EIO), Int(EACCES)][scenario]
        need(code(result.1) == expected && (result.0 != nil) == (expected == 0), "access branch \(scenario) result \(code(result.1)) expected \(expected)")
        need(constructors == (expected == 0 ? 1 : 0), "denial precedes result constructor")
        let records = MountTrace.shared.accessRecordsForTesting()
        need(records.count == 1, "one branch observation")
        let a = records[0]
        need(a.contains(" n=\(expected)") && a.contains(" u=\(caller.uid) g=\(caller.gid) "), "copied identity and access outcome")
        let branch = [" s=4 r=0 p=1 ", " s=1 r=0 p=0 ", " s=5 r=0 p=1 ", " s=2 r=2 p=0 ", " s=4 r=0 p=1 ", " s=2 r=1 p=0 "][scenario]
        need(a.contains(branch), "actual branch observation")
        if scenario == 0 { need(a.contains(" x=10 f=5 e=0 d=0 n=0"), "actual absent ACL receipt") }
        if scenario == 4 { need(hits() == 1 && a.contains(" x=2 ") && a.contains(" e=5 "), "actual core IO receipt") }
        need(MountTrace.shared.recordsForTesting().last!.contains(" s=\(expected == 0 ? 8 : 5) "), "unchanged outer stage")
        // A latched failure at metadata on the next GET never reaches ownerAccess.
        if scenario >= 3 {
            m.serial { v.getAccessBoundaryForTesting = nil; resource.observationsBeforeRevocation = nil; fault(0, 0) }
            let again = get()
            need(code(again.1) == expected && MountTrace.shared.accessRecordsForTesting().isEmpty, "earlier latch does not invent access evidence")
        }
        m.serial { v.getAccessBoundaryForTesting = nil; resource.observationsBeforeRevocation = nil; fault(0, 0) }
        m.close()
    }
    } }
}
func deliveryTraceChecks(_ parent: URL) throws {
    try synchronizeCompatibility(parent)
    let trace = DeliveryTrace.shared
    trace.resetForTesting()
    let secret = NSError(domain: "PRIVATE PATH NAME", code: Int.min,
                         userInfo: [NSLocalizedDescriptionKey: "PRIVATE DATA"])
    DispatchQueue.concurrentPerform(iterations: 100) { _ in
        trace.first(volume: .max, site: .max, origin: .max, error: secret, result: sfs_result())
        trace.sync(volume: .max, stage: .max, flags: .max, validation: secret, admission: secret,
                   retained: secret, volumeError: secret, core: secret, recheck: secret, outcome: secret)
        trace.sync(stage: 2, flags: 1, outcome: nil)
    }
    let rows = trace.recordsForTesting()
    need(rows.count == 32 && rows.filter { $0.contains("cap=1") }.count == 3, "independent concurrent caps")
    need(rows.allSatisfy { $0.utf8.count <= 512 && $0.allSatisfy { $0.isASCII } && !$0.contains("PRIVATE") }, "bounded scalar privacy")
    for row in rows {
        let fields = row.split(separator: " ").dropFirst()
        var keys = Set<String>()
        for field in fields {
            let parts = field.split(separator: "=", omittingEmptySubsequences: false)
            need(parts.count == 2 && keys.insert(String(parts[0])).inserted, "unique scalar fields")
            let values = parts[1].split(separator: ",", omittingEmptySubsequences: false)
            need(values.count == 1 || values.count == 2, "scalar or error pair")
            need(values.allSatisfy { value in
                let digits = value.first == "-" ? value.dropFirst() : value[...]
                return !digits.isEmpty && digits.allSatisfy { parts[0] == "f" ? $0.isHexDigit : $0.isNumber }
            }, "numeric schema")
        }
    }
    need(rows.filter { $0.hasPrefix("SMD1 l=1 ") }.count == 8, "reserved first-failure budget")
    let f = try Fixture(parent, "delivery-trace"), m = try Mounted(f)
    trace.resetForTesting()
    need(m.sync() == nil, "successful sync unchanged")
    need(trace.recordsForTesting().last!.contains("c=0,0 h=0,0 out=0,0"), "no invented error")
    need(code(m.sync(FSSyncFlags(rawValue: 0)!)) == Int(EINVAL), "zero flags unchanged")
    need(trace.recordsForTesting().last!.contains("v=1,22 a=1,22 r=0,0"), "invalid flags attributed")
    for _ in 0..<100 { MountTrace.shared.emit(4, 5) }
    need(MountTrace.shared.id() == 0, "old channel saturated")
    need(code(m.write(Data(), at: -1).1) == Int(EINVAL), "first write validation")
    let first = trace.recordsForTesting().filter { $0.hasPrefix("SMD1 l=1 ") }
    need(first.count == 1 && first[0].contains("err=1,22"), "first delivery captured")
    need(code(m.write(Data([1]), at: off_t.max).1) == Int(EFBIG), "second validation reply preserved")
    for raw in [1, 0x10001] {
        need(code(m.sync(FSSyncFlags(rawValue: raw)!)) == Int(EINVAL), "sync preserves sticky first delivery")
        need(trace.recordsForTesting().last!.contains("f=\(String(raw,radix:16)) v=0,0 a=0,0 r=1,22"), "valid flags sticky attribution")
    }
    for raw in [3, 0x10003] {
        need(code(m.sync(FSSyncFlags(rawValue: raw)!)) == Int(EINVAL), "combined flags unchanged")
        need(trace.recordsForTesting().last!.contains("v=1,22 a=1,22 r=1,22"), "invalid flags and sticky both visible")
    }
    need(trace.recordsForTesting().filter { $0.hasPrefix("SMD1 l=1 ") } == first, "first failure remains sticky")
    m.close()
    for marker in [0, 0x10000] {
    let queued = try Mounted(Fixture(parent, "delivery-queued-\(marker)"))
    trace.resetForTesting()
    let held = DispatchSemaphore(value: 0), release = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
    queued.volume.enqueue { held.signal(); need(release.wait(timeout: .now()+20) == .success, "release queued sync") }
    need(held.wait(timeout: .now()+20) == .success, "hold queued sync")
    let raw = marker == 0 ? 1 : 0x10002
    queued.volume.synchronize(flags: FSSyncFlags(rawValue: raw)!) { need(code($0) == Int(EINVAL), "admitted sync retained error"); done.signal() }
    let _: (Int, Error?) = wait { callback in
        queued.volume.writeCountForTesting(contents: Data(), to: queued.file, at: -1) { callback(($0, $1)) }
    }
    release.signal(); need(done.wait(timeout: .now()+20) == .success, "queued sync reply")
    need(trace.recordsForTesting().last!.contains("s=2 k=0 f=\(String(raw,radix:16)) v=0,0 a=0,0 r=1,22 b=0,0 c=0,0 h=1,22 out=1,22"), "admitted retained attribution preserves raw flags")
    queued.close()
    let active = try Mounted(Fixture(parent, "delivery-active-\(marker)"))
    trace.resetForTesting()
    let missing: Error? = wait { done in
        active.volume.lookupItem(named: FSFileName(string: "absent"), inDirectory: active.root) { _, _, error in done(error) }
    }
    need(code(missing) == Int(ENOENT), "prior benign lookup failure")
    need(active.volume.diagnosticSnapshot().2 == nil && trace.recordsForTesting().isEmpty,
         "prior lookup creates no delivery failure")
    active.serial { var r = sfs_result(); need(sfs_image_begin(active.coreHandle, &r) == SFS_OK, "owned synthetic transaction") }
    let activeRaw = marker == 0 ? 1 : 0x10004
    need(code(active.sync(FSSyncFlags(rawValue: activeRaw)!)) == Int(EIO), "sync rejects active transaction")
    let suppliedRows = trace.recordsForTesting().filter { $0.hasPrefix("SMD1 l=1 ") }
    need(suppliedRows.count == 1 && suppliedRows[0].contains("err=1,5 x=10 p=5 e=0"),
         "supplied retained receipt predates first delivery error")
    need(trace.recordsForTesting().last!.contains("s=2 k=3 f=\(String(activeRaw,radix:16)) v=0,0 a=0,0 r=0,0 b=0,0 c=1,5 h=1,5 out=1,5"), "current own sync guard and final recheck despite prior receipt")
    active.serial { var r = sfs_result(); need(sfs_image_abort(active.coreHandle, &r) == SFS_OK, "abort owned transaction") }
    active.close()
    }
    let failedWrite = try Mounted(Fixture(parent, "delivery-core-write"))
    trace.resetForTesting()
    fault(1, 1)
    need(code(failedWrite.write(Data([1])).1) == Int(ENOSPC) && hits() > 0, "synthetic first core write failure")
    fault(0, 0)
    let failureRows = trace.recordsForTesting().filter { $0.hasPrefix("SMD1 l=1 ") }
    need(failureRows.count == 1 && !failureRows[0].contains("origin=0 ") &&
         failureRows[0].contains("err=1,28 x=\(SFS_IO.rawValue) p=\(SFS_PHASE_RECORDS.rawValue) e=28"), "first write callsite and supplied receipt in controlled fault case")
    need(code(failedWrite.sync()) == Int(ENOSPC), "first core write error sticky")
    failedWrite.close()
    print("PASS delivery trace privacy, caps, concurrency, sync attribution and sticky errors")
}
func mountTraceChecks(_ parent: URL) throws {
    try accessBranchChecks(parent)
    let trace = MountTrace.shared
    let wideAccess = MountTrace.Access(load: .max, callback: .max, inode: .max,
        caller: CallerIdentity(uid: Int.min, gid: Int.min), owner: .max, metadataUID: .max, mask: .max)
    wideAccess.stage = .max; wideAccess.readyFailure = .max; wideAccess.corePresent = true
    wideAccess.status = .max; wideAccess.phase = .max; wideAccess.systemErrno = .min
    let wideText = wideAccess.payload(error: NSError(domain: NSPOSIXErrorDomain, code: Int.min))
    need(wideText.utf8.count <= 256 && wideText.allSatisfy { $0.isASCII }, "maximum numeric access payload")
    trace.resetForTesting()
    DispatchQueue.concurrentPerform(iterations: 256) { _ in
        let a = MountTrace.Access(load: 1, callback: 2, inode: 1,
            caller: CallerIdentity(uid: 1, gid: 1), owner: 1, metadataUID: 1, mask: 128)
        trace.emitAccess(a, error: NSError(domain: "PRIVATE STRING", code: 13))
    }
    need(trace.accessRecordsForTesting().count == 8 && trace.recordsForTesting().count == 1 && trace.id() == 1,
         "independent concurrent access cap without SMT reservations or IDs")
    need(trace.accessRecordsForTesting().allSatisfy { !$0.contains("PRIVATE") && $0.contains(" d=2 n=13") }, "numeric domain only")
    let widest = MountTrace.payload(.max, .max, .max, .max, .max, .max, .max, Int.min, .max, .max, .max, .max, .max, Int.min)
    need(widest.utf8.count <= 256, "maximum-width payload")
    trace.resetForTesting()
    DispatchQueue.concurrentPerform(iterations: 256) { _ in
        let load = trace.id(), callback = trace.id()
        trace.emit(1, 4, load: load, callback: callback)
    }
    let rows = trace.recordsForTesting()
    need(rows.count == 64 && rows.filter { $0.contains(" e=5 ") }.count == 1, "63 ordinary including startup plus one overflow")
    need(rows.reduce(0) { $0 + $1.utf8.count } <= 16384 && rows.allSatisfy { $0.utf8.count <= 256 }, "application payload bounds")
    let seq = rows.map { $0.split(separator:" ")[2] }
    need(Set(seq).count == 64, "concurrent sequence reservations unique")
    let ids = rows.filter { $0.contains(" e=1 ") }.map { $0.split(separator:" ")[7] }
    need(Set(ids).count == ids.count, "concurrent callback IDs unique")
    let loads = rows.filter { $0.contains(" e=1 ") }.map { $0.split(separator:" ")[6] }
    need(Set(loads).count == loads.count && Set(loads.map { String($0.dropFirst(2)) }).isDisjoint(with: Set(ids.map { String($0.dropFirst(2)) })), "concurrent load IDs unique and distinct from callback IDs")
    trace.emit(1, 4); need(trace.recordsForTesting().count == 64, "no repeated overflow")
    let f = try Fixture(parent, "mount-trace"), m = try Mounted(f), v = m.volume
    let caller = CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))
    func get(_ raw: FSItem.Attribute, who: CallerIdentity? = nil, item: FSItem? = nil, expected: Int, stage: Int, reset: Bool = true) {
        if reset { trace.resetForTesting() }
        let request = FSItem.GetAttributesRequest(); request.wantedAttributes = raw
        var count = 0
        let result: (FSGetAttributesResult?, Error?) = wait { done in
            v.attributesResultForTesting(request,item:item ?? m.file,caller:who ?? caller) {
                if reset && stage >= 5 { need(trace.accessRecordsForTesting().count == 1, "access emitted before reply") }
                count += 1; done(($0,$1))
            }
            if stage == 1 { need(count == 1,"GET enqueue refusal synchronous") }
        }
        m.serial {}
        need(count == 1 && code(result.1) == expected && (result.0 == nil) == (expected != 0), "GET exactly once and atomic outcome")
        need(request.wantedAttributes == raw, "original mask unchanged")
        if reset {
            let records = trace.recordsForTesting()
            let entry = records.filter { $0.contains(" e=1 o=4 ") }, reply = records.filter { $0.contains(" e=3 o=4 ") }
            need(entry.count == 1 && reply.count == 1, "GET paired evidence")
            let mask = " m=\(String(UInt(bitPattern:raw.rawValue),radix:16)) "
            need(entry[0].contains(mask) && reply[0].contains(mask) && reply[0].contains(" s=\(stage) ") && reply[0].contains(" n=\(expected)"), "original mask and exact stage survive failure")
            need(entry[0].split(separator:" ")[7] == reply[0].split(separator:" ")[7], "callback association")
        }
    }
    contextualGetBoundary(m)
    get([.size,.fileID], expected:0, stage:8)
    for raw: FSItem.Attribute in [.supportsLimitedXAttrs,.inhibitKernelOffloadedIO,[.size,.supportsLimitedXAttrs],[.size,.inhibitKernelOffloadedIO],.backupTime,.addedTime] {
        get(raw,expected:Int(ENOTSUP),stage:2)
    }
    get(FSItem.Attribute(rawValue: 1 << 18),expected:Int(ENOTSUP),stage:6)
    for raw in [0x10000, 0x20000, 0x30040] {
        get(FSItem.Attribute(rawValue:raw),expected:Int(ENOTSUP),stage:2)
    }
    get(.supportsLimitedXAttrs,item:FSItem(),expected:Int(ENOTSUP),stage:2)
    get(.size,who:CallerIdentity(uid:Int(geteuid())+1,gid:Int(getegid())),expected:Int(EACCES),stage:5)
    m.serial { v.rejectResultForTesting = { $0 == "FSGetAttributesResult" } }
    get(.size,expected:Int(EIO),stage:7)
    m.serial { v.rejectResultForTesting = nil }
    // Block the owner queue: admitted GET must defer its reply.
    let held = DispatchSemaphore(value:0), release = DispatchSemaphore(value:0), done = DispatchSemaphore(value:0)
    v.enqueue { held.signal(); need(release.wait(timeout:.now()+20) == .success,"release trace queue") }
    need(held.wait(timeout:.now()+20) == .success,"hold trace queue")
    let request = FSItem.GetAttributesRequest();request.wantedAttributes = .size
    v.attributesResultForTesting(request,item:m.file,caller:caller) { _, error in need(error == nil,"queued GET outcome");done.signal() }
    need(done.wait(timeout:.now()) == .timedOut,"admitted GET is deferred")
    release.signal();need(done.wait(timeout:.now()+20) == .success,"queued GET delivered")
    for arguments in [Array(repeating:"x",count:65),[String(repeating:"x",count:1025)]] {
        trace.resetForTesting();var count = 0
        v.mount(arguments:arguments) { error in count += 1;need(code(error)==Int(E2BIG),"mount E2BIG") }
        need(count == 1 && trace.recordsForTesting().last!.contains(" s=9 "),"synchronous argument refusal")
    }
    trace.resetForTesting()
    let force: Error? = wait { v.mount(arguments:["-f"],replyHandler:$0) }
    need(code(force)==Int(ENOTSUP) && trace.recordsForTesting().last!.contains(" s=10 "),"force stage")
    trace.resetForTesting();for _ in 0..<100 { trace.emit(4,5) }
    get(.size,expected:0,stage:8,reset:false)
    need(trace.recordsForTesting().count == 64,"saturated emitter preserves reply")
    trace.resetForTesting(discard:true)
    get(.size,expected:0,stage:8,reset:false)
    need(trace.recordsForTesting().isEmpty && trace.accessRecordsForTesting().isEmpty,"discarded emitters preserve reply")
    let _: Bool = wait { done in v.unmount { done(true) } }
    trace.resetForTesting();get(.size,expected:Int(ENXIO),stage:1)
    need(trace.accessRecordsForTesting().isEmpty, "queue rejection has no access observation")
    // Restore with ordinary callback, then use existing deterministic cleanup.
    let mounted: Error? = wait { v.mount(arguments:[],replyHandler:$0) };need(mounted == nil,"restore test callback state")
    m.close()
    // Activation constructor rejection must roll back inactive state.
    let af = try Fixture(parent,"trace-activation"), fs = fixtureFileSystem()
    let resource = FSPathURLResource(url:af.url,writable:false)
    let loaded: (FSVolume?,Error?) = wait { done in fs.loadResource(resource:resource,arguments:[]) { done(($0,$1)) } }
    need(loaded.1 == nil,"activation fixture load");let av = loaded.0 as! StallionVolume
    for arguments in [["-o"], ["--rdonly"], ["-o","rw,noowners"], Array(repeating:"x",count:65)] {
        trace.resetForTesting(); var count = 0
        av.activateArgumentsForTesting(arguments) { result,error in
            need(result == nil && error != nil,"malformed activation options refused"); count += 1
        }
        let rows = trace.recordsForTesting()
        let entry = rows.filter { $0.contains(" e=1 o=2 ") }, reply = rows.filter { $0.contains(" e=3 o=2 ") }
        need(count == 1 && entry.count == 1 && reply.count == 1,"malformed activation paired callback and reply")
        need(reply[0].contains(" s=9 ") && entry[0].split(separator:" ")[7] == reply[0].split(separator:" ")[7],"activation arguments stage and callback identity")
    }
    let _: Bool = wait { done in av.enqueue { av.rejectResultForTesting = { $0 == "FSActivateResult" };done(true) } }
    trace.resetForTesting()
    let active: (FSActivateResult?,Error?) = wait { done in av.activateResultForTesting { done(($0,$1)) } }
    need(active.0 == nil && code(active.1)==Int(EIO),"activation constructor error")
    need(trace.recordsForTesting().last!.contains(" s=7 z=0 "),"activation rollback precedes reply")
    let unloaded: Error? = wait { fs.unloadResource(resource:resource,replyHandler:$0) };need(unloaded == nil,"activation fixture closed")
    // Every synchronous load exit and deferred open/configuration failure.
    func loadFailure(_ fs: StallionFileSystem, _ resource: FSResource, _ arguments: [String], _ expected: Int, _ stage: Int, synchronous: Bool, caseLine: UInt = #line) {
        trace.resetForTesting();var count = 0
        let done = DispatchSemaphore(value:0)
        fs.loadResource(resource:resource,arguments:arguments) { volume, error in
            let actual = error as NSError?
            need(volume == nil && code(error)==expected,
                 "load original outcome case_line=\(caseLine) expected_stage=\(stage) expected_errno=\(expected) volume_nil=\(volume == nil) actual_domain=\(actual?.domain ?? "none") actual_errno=\(code(error))"); count += 1;done.signal()
        }
        if synchronous { need(count == 1,"load early reply synchronous") }
        need(done.wait(timeout:.now()+20) == .success,"load failure reply")
        let drained: Bool = wait { fs.drainResourceWorkForTesting($0) };need(drained,"load budget released")
        need(count == 1,"load exactly once")
        need(trace.recordsForTesting().last!.contains(" s=\(stage) "),"load precise selected stage")
    }
    let lr = FSPathURLResource(url:af.url,writable:false)
    loadFailure(fixtureFileSystem(),lr,Array(repeating:"-f",count:65),Int(E2BIG),9,synchronous:true)
    loadFailure(fixtureFileSystem(),lr,[String(repeating:"x",count:1025)],Int(E2BIG),9,synchronous:true)
    loadFailure(StallionExtension.fileSystemForTesting(extensionAttributes:nil),lr,[],Int(EINVAL),17,synchronous:true)
    loadFailure(fixtureFileSystem(),FSGenericURLResource(url:af.url),[],Int(EINVAL),19,synchronous:true)
    loadFailure(fixtureFileSystem(),FSPathURLResource(url:URL(fileURLWithPath:"/"+String(repeating:"x",count:4200)),writable:false),[],Int(ENAMETOOLONG),18,synchronous:true)
    loadFailure(fixtureFileSystem(),lr,["-f"],Int(ENOTSUP),10,synchronous:true)
    let revoked = FSPathURLResource(url:af.url,writable:false);revoked.revoke()
    loadFailure(fixtureFileSystem(),revoked,[],Int(EACCES),15,synchronous:false)
    let writable = FSPathURLResource(url:af.url,writable:true), configuring = fixtureFileSystem(accessPolicy:.contextualWrites)
    configuring.setLoadConfigurationHookForTesting { writable.revoke() }
    loadFailure(configuring,writable,[],Int(EACCES),16,synchronous:false)
    func recoverLoad(_ fs: StallionFileSystem) {
        fs.setLoadConfigurationHookForTesting(nil)
        let fresh = FSPathURLResource(url:af.url,writable:true)
        var replies = 0
        let recovered: (FSVolume?,Error?) = wait { done in
            fs.loadResource(resource:fresh,arguments:[]) { replies += 1;done(($0,$1)) }
        }
        need(recovered.0 != nil && recovered.1 == nil,"revoked load releases routing and image lock")
        let drained: Bool = wait { fs.drainResourceWorkForTesting($0) }
        need(drained && replies == 1,"recovered load replies once and releases budget")
        let closed: Error? = wait { fs.unloadResource(resource:fresh,replyHandler:$0) }
        need(closed == nil,"recovered load closes owned handle")
    }
    recoverLoad(configuring)
    // Ordinary read-only, explicit read-only overriding a binding, and fixture writes.
    for mode in 0..<3 {
        let denied = FSPathURLResource(url:af.url,writable:true), fs = fixtureFileSystem()
        if mode != 0 { fs.diagnosticUUID = af.identity }
        fs.setLoadConfigurationHookForTesting { denied.revoke() }
        loadFailure(fs,denied,mode == 1 ? ["--rdonly"] : [],Int(EACCES),16,synchronous:false)
        recoverLoad(fs)
    }
    // One held load permits deterministic routing and callback-budget refusals.
    let busyFS = fixtureFileSystem(), entered = DispatchSemaphore(value:0), resume = DispatchSemaphore(value:0), loadedDone = DispatchSemaphore(value:0)
    busyFS.setLoadConfigurationHookForTesting { entered.signal();need(resume.wait(timeout:.now()+20) == .success,"release load") }
    busyFS.loadResource(resource:lr,arguments:[]) { volume,error in need(volume != nil && error == nil,"held load preserved");loadedDone.signal() }
    need(entered.wait(timeout:.now()+20) == .success,"held load entered")
    trace.resetForTesting();var routingCount = 0
    busyFS.loadResource(resource:lr,arguments:[]) { volume,error in routingCount += 1;need(volume == nil && code(error)==Int(EINVAL),"routing refusal") }
    need(routingCount == 1 && trace.recordsForTesting().last!.contains(" s=20 "),"routing synchronous outside lock")
    let probes = DispatchGroup()
    for _ in 1..<ReadOnlyLimits.callbacks {
        probes.enter();busyFS.probeResource(resource:FSGenericURLResource(url:af.url)) { _,error in need(error == nil,"probe drains");probes.leave() }
    }
    trace.resetForTesting();var budgetCount = 0
    busyFS.loadResource(resource:lr,arguments:[]) { volume,error in budgetCount += 1;need(volume == nil && code(error)==Int(EAGAIN),"budget refusal") }
    need(budgetCount == 1 && trace.recordsForTesting().last!.contains(" s=1 "),"budget synchronous outside lock")
    resume.signal();need(loadedDone.wait(timeout:.now()+20) == .success && probes.wait(timeout:.now()+20) == .success,"held load and probes close")
    let busyClosed: Error? = wait { busyFS.unloadResource(resource:lr,replyHandler:$0) };need(busyClosed == nil,"load ownership closed")
    trace.resetForTesting();var activationCount = 0
    av.activateResultForTesting { result,error in activationCount += 1;need(result == nil && code(error)==Int(ENXIO),"activation enqueue rejection") }
    need(activationCount == 1 && trace.recordsForTesting().last!.contains(" s=1 "),"activation rejection synchronous")
    trace.resetForTesting();var mountCount = 0
    av.mount(arguments:[]) { error in mountCount += 1;need(code(error)==Int(ENXIO),"mount enqueue rejection") }
    need(mountCount == 1 && trace.recordsForTesting().last!.contains(" s=1 "),"mount rejection synchronous")
    print("PASS mount trace masks, stages, replies, rollback, concurrent IDs, cap and discarded emitter")
}
#endif

#if STALLION_WRITE_DIAGNOSTIC && STALLION_CONTEXT_HANDLERS
func directoryOpenChecks(_ parent: URL, baseline: Bool) throws {
    let owner = CallerIdentity(uid: Int(geteuid()), gid: Int(getegid()))
    let foreign = CallerIdentity(uid: owner.uid + 1, gid: owner.gid)
    for writable in [true, false] {
        for policy in 0..<(baseline ? 1 : 3) {
            let f = try Fixture(parent, "directory-open-\(writable)-\(policy)", mode: policy == 1 ? 0o100 : 0o700,
                                acl: policy == 2, directory: true, xattrProfile: true)
            let m = try Mounted(f, writable: writable), v = m.volume
            let nested = namespaceLookup(m, "dir")
            func open(_ item: FSItem, _ modes: FSVolume.OpenModes, _ caller: CallerIdentity = owner) -> Int {
                code(wait { v.openForTesting(item, modes: modes, caller: caller, reply: $0) })
            }
            func close(_ item: FSItem, _ modes: FSVolume.OpenModes) -> Int {
                code(wait { v.closeForTesting(item, modes: modes, caller: owner, reply: $0) })
            }
            func retained(_ item: FSItem) -> FSVolume.OpenModes {
                wait { done in v.enqueue { done((item as! StallionItem).retainedModes) } }
            }
            for (name, item) in [("root", m.root), ("nested", nested)] {
                let result = open(item, .read)
                if baseline {
                    need(result == Int(EINVAL), "baseline directory read must reproduce EINVAL")
                    need(retained(item).isEmpty, "failed baseline does not grant modes")
                    print("BASELINE \(name) writable=\(writable) read errno=\(result)")
                    continue
                }
                if policy != 0 {
                    need(result == Int(policy == 1 ? EACCES : ENOTSUP), "directory owner mode or ACL denial")
                    need(retained(item).isEmpty, "denied policy does not grant modes")
                    continue
                }
                need(result == 0 && retained(item) == .read, "directory read grants retained read")
                need(close(item, .read) == 0 && retained(item) == .read, "partial close retains read")
                for modes: FSVolume.OpenModes in [.write, [.read, .write]] {
                    need(open(item, modes) == Int(writable ? EISDIR : EROFS), "directory writes refused")
                    need(retained(item) == .read, "failed open preserves retained read")
                }
                for modes: FSVolume.OpenModes in [[], FSVolume.OpenModes(rawValue: 128)] {
                    need(open(item, modes) == Int(EINVAL) && retained(item) == .read, "invalid modes preserve grant")
                }
                need(open(item, .read, foreign) == Int(EACCES) && retained(item) == .read, "nonowner cannot open")
                need(close(item, .write) != 0 && retained(item) == .read, "invalid close preserves grant")
                need(close(item, []) == 0 && retained(item).isEmpty, "close to empty removes grant")
                need(close(item, .read) == Int(EINVAL) && retained(item).isEmpty, "close cannot invent read grant")
            }
            if !baseline && policy == 0 {
                need(open(m.file, .read) == 0, "regular read preserved")
                need(open(m.file, [.read, .write]) == (writable ? 0 : Int(EROFS)), "regular write policy preserved")
                need(close(m.file, []) == 0, "regular close preserved")
                need(open(FSItem(), .read) == Int(EINVAL), "foreign item refused")
                need(open(StallionItem((nested as! StallionItem).inode), .read) == Int(EINVAL), "noncanonical item refused")
                if writable {
                    let own = nested as! StallionItem, pin = own.pin
                    m.serial { own.pin = nil }
                    need(open(nested, .read) == Int(EINVAL) && retained(nested).isEmpty, "missing pin refuses grant")
                    m.serial { own.pin = pin }
                    let e: Error? = wait { v.reclaimForTesting(nested, eligible: true, replyHandler: $0) }
                    need(e == nil && open(nested, .read) == Int(EINVAL), "forgotten item refused")
                }
                need(open(m.root, .read) == 0, "read grant before revocation")
                m.resource.revoke()
                need(open(m.root, .read) != 0 && retained(m.root) == .read, "revoked resource preserves existing grant")
                need(close(m.root, []) == 0 && retained(m.root).isEmpty, "revoked close drains retained read")
            }
            if writable && (baseline || policy != 0) {
                let e: Error? = wait { v.reclaimForTesting(nested, eligible: true, replyHandler: $0) }
                need(e == nil, "nested pin released")
            }
            m.close()
            need(f.contents() == Data("original".utf8), "open and close preserve file bytes")
        }
    }
    print(baseline ? "PASS directory rejection baseline" : "PASS directory open/close policy and lifetime regressions")
}
#endif

@main struct Driver {
    static func main() throws {
#if STALLION_WRITE_DIAGNOSTIC && STALLION_CONTEXT_HANDLERS
        if CommandLine.arguments.count == 3 && ["--directory-open", "--directory-open-baseline"].contains(CommandLine.arguments[1]) {
            try directoryOpenChecks(URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true),
                                    baseline: CommandLine.arguments[1] == "--directory-open-baseline")
            return
        }
#endif
#if STALLION_MOUNT_TRACE && STALLION_CONTEXT_HANDLERS && STALLION_WRITE_DIAGNOSTIC
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--delivery-trace" {
            try deliveryTraceChecks(URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)); return
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--mount-trace" {
            try mountTraceChecks(URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true));return
        }
#endif
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--factory-policy" {
            try factoryPolicyChecks(URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true))
            print("PASS public factory access selection, refusal and persistence")
            return
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--access-policy" {
            try accessPolicyChecks(URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true))
            print("PASS immutable read-only selection, contextual open grants and retained-write delivery")
            return
        }
#if STALLION_WRITE_DIAGNOSTIC
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--sync-focused" {
            let parent = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
            try synchronizeCompatibility(parent); try failures(parent); try admission(parent)
            print("PASS synchronization compatibility, durability, failures and admission")
            return
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--get-boundary" {
            let parent = URL(fileURLWithPath: CommandLine.arguments[2], isDirectory: true)
#if STALLION_CONTEXT_HANDLERS
            try privilegedMetadataPolicyValues(); try privilegedMetadataHandlers(parent)
            try contextualPolicyValues(); try contextualResults(parent); try rejectedHandlerResults(parent)
#endif
            _ = try attributes(parent)
            print("PASS GET boundary and strict attribute regressions")
            return
        }
#if STALLION_CONTEXT_HANDLERS
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--metadata-isolation" {
            let parent = URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true)
            try contextualLinks(parent); try contextualCreates(parent); try contextualRemovals(parent)
            try contextualXattrRefusals(parent)
            print("PASS existing namespace and xattr mutation denial regressions")
            return
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--xattr-unhooked" {
            let parent = URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true)
            try contextualXattrValues(parent); try contextualXattrKinds(parent)
            print("PASS contextual xattr policies, binary values and persistence with unhooked core")
            return
        }
        if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--xattr-focused" {
            let parent = URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true)
            try contextualXattrValues(parent); try contextualXattrKinds(parent); try contextualXattrKindPolicy(parent); try contextualXattrKindIdentity(parent); try contextualXattrDetachedKinds(parent); try contextualXattrRefusals(parent); try contextualXattrFailures(parent); try contextualXattrQueue(parent)
            print("PASS contextual xattr policies, authorization, failure atomicity and queued admission")
            return
        }
#endif
        need(CommandLine.arguments.count == 2, "owned empty parent required")
        let parent = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
#if STALLION_CONTEXT_HANDLERS
        try contextualPolicyValues(); try contextualResults(parent); try rejectedHandlerResults(parent); try queuedResizeAfterIncompleteSnapshot(parent); try contextualLinks(parent); try contextualCreates(parent); try contextualRemovals(parent); try contextualDirectories(parent); try contextualRenames(parent); try contextualSymlinkCreation(parent); try contextualMetadata(parent)
        try contextualXattrValues(parent); try contextualXattrKinds(parent); try contextualXattrKindPolicy(parent); try contextualXattrKindIdentity(parent); try contextualXattrDetachedKinds(parent); try contextualXattrRefusals(parent); try contextualXattrFailures(parent); try contextualXattrQueue(parent)
        try contextualSeeks(parent)
        let seekOracle = try nativeSeekOracle(parent)
#else
        let legacyFixture = try Fixture(parent,"legacy-metadata-access"), legacy = try Mounted(legacyFixture)
        for rights: FSVolume.AccessMask in [[.writeAttributes],[.writeSecurity],[.takeOwnership]] {
            let result: (FSCheckAccessResult?,Error?) = wait { done in legacy.volume.accessForTesting(legacy.file,access:rights,caller:CallerIdentity(uid:Int(geteuid()),gid:Int(getegid()))) { done(($0,$1)) } }
            need(result.0 == nil && code(result.1) == Int(EACCES),"legacy access policy does not acquire contextual metadata/security rights")
        }
        legacy.close()
#endif
        try executionProfileRefusals(parent); try successfulWrites(parent); let unavailable = try attributes(parent)
        try failures(parent); try admission(parent); try lifetimeAndBinding(parent); try accessPolicyChecks(parent)
        try queuedResizeAfterDeliveryFailure(parent)
        try retainedTraceSnapshot(parent); try preparedReplyFailure(parent); try detachedTokenRoutes(parent)
        try pinOwnershipLimits(parent); try reclaimErrorAndRoot(parent)
        for (index, spec) in [(UInt32(0o400), false, geteuid()), (UInt32(0o6600), false, geteuid()), (UInt32(0o600), true, geteuid()), (UInt32(0o600), false, geteuid() + 1)].enumerated() {
            let f = try Fixture(parent, "access-\(index)", mode: spec.0, acl: spec.1, owner: spec.2), m = try Mounted(f)
            need(code(m.write(Data([1])).1) == Int(spec.1 ? ENOTSUP : EACCES), "owner-mode/setid/ACL write refusal")
            m.close(); need(f.contents() == Data("original".utf8), "denied image unchanged")
        }
        print("PASS existing-file diagnostic real-core writes, attributes, failures and admission")
        print("UNQUALIFIED installed default-cache routing and syscall error propagation")
        print("SDK unconstructible capability request fields: \(unavailable.map(String.init).joined(separator: ","))")
#if STALLION_CONTEXT_HANDLERS
        print("RMDIR requested mask: 0x\(String(UInt(bitPattern: FSRemoveItemResult.requestedAttributes.wantedAttributes.rawValue),radix:16)); final-link branch: actual-result success")
        print("RENAME requested mask: 0x\(String(UInt(bitPattern: FSRenameItemResult.requestedAttributes.wantedAttributes.rawValue),radix:16)); replacement and same-inode branches: actual-result success")
        print("METADATA requested mask: 0x\(String(UInt(bitPattern: FSSetAttributesResult.requestedAttributes.wantedAttributes.rawValue),radix:16)); mode, flags and timestamp branches: actual-result success")
        print("XATTR supported kinds: file, root, directory, symlink; value/names/freeSpace constructors: actual-result success")
        print("INITIAL TIMES file/directory/symlink: exact selected/default times, two-role results and commit-only consumption success")
#if STALLION_CONTEXT_WRITES
        print("OWNER EXECUTION contextual owner policy and FSCheckAccessResult: actual-result success")
#endif
        print("SEEK contextual layout policy and FSSeekRegionResult: actual-result success")
        print("SEEK APFS oracle: \(seekOracle)")
#endif
#if STALLION_CONTEXT_HANDLERS && STALLION_RESULT_MASK_TRACE
        print("PASS contextual hardlinks, two-role results, refusal, rollback and queued delivery gates")
        print("PASS contextual empty-file creation, publication reuse, two-role results and outcome-specific cleanup")
        print("PASS contextual exact-ID removal, two-role results, returned ownership and failure gates")
        print("PASS contextual empty directories, nesting, publication reuse and kind-specific failures")
        print("PASS contextual non-overwriting rename, three-role results, exact identities and rollback")
        print("PASS contextual symbolic-link creation, exact target bytes and shared publication cleanup")
#endif
#else
        fatalError("only --access-policy is available without private diagnostics")
#endif
    }
}
