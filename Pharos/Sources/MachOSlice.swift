import Foundation

/// Enumerates supported Mach-O architectures without changing physical slice
/// indices. Full load-command and location validation is performed separately.
enum MachOArchitectures {
    enum Architecture: String {
        case ppc32 = "PPC32", ppc64 = "PPC64", i386 = "i386", x86_64 = "x86-64"

        var profileID: String {
            switch self {
            case .ppc32: return "pharos.ppc32be.macosx.v1"
            case .ppc64: return "pharos.ppc64be.macosx.v1"
            case .i386: return "pharos.i386.macosx.v1"
            case .x86_64: return "pharos.x86_64.macosx.v1"
            }
        }
        var languageID: String {
            switch self {
            case .ppc32: return "PowerPC:BE:32:default"
            case .ppc64: return "PowerPC:BE:64:default"
            case .i386: return "x86:LE:32:default"
            case .x86_64: return "x86:LE:64:default"
            }
        }
        var compilerSpec: String { self == .ppc32 || self == .ppc64 ? "macosx" : "gcc" }
        static func from(profileID: String) -> Architecture? {
            [Architecture.ppc32, .ppc64, .i386, .x86_64].first { $0.profileID == profileID }
        }
    }
    struct Slice {
        let index: UInt32
        let architecture: Architecture
        let offset: UInt64
        let size: UInt64
    }
    enum Invalid: Error { case malformed, unsupported }

    static func enumerate(_ data: Data) throws -> [Slice] {
        let bytes = [UInt8](data)
        func integer(_ position: Int, _ width: Int, _ bigEndian: Bool) throws -> UInt64 {
            guard position >= 0, width > 0, position <= bytes.count, width <= bytes.count - position else { throw Invalid.malformed }
            var value: UInt64 = 0
            for i in 0..<width { value = (value << 8) | UInt64(bytes[position + (bigEndian ? i : width - 1 - i)]) }
            return value
        }
        func header(_ start: Int, _ size: UInt64) throws -> (Architecture?, UInt32) {
            guard size >= 28, UInt64(start) <= UInt64(bytes.count), size <= UInt64(bytes.count) - UInt64(start) else { throw Invalid.malformed }
            let magic = try integer(start, 4, true)
            let be: Bool, wide: Bool
            switch magic {
            case 0xfeedface: be = true; wide = false
            case 0xcefaedfe: be = false; wide = false
            case 0xfeedfacf: be = true; wide = true
            case 0xcffaedfe: be = false; wide = true
            default: throw Invalid.malformed
            }
            if wide && size < 32 { throw Invalid.malformed }
            let cpu = UInt32(try integer(start + 4, 4, be))
            let arch: Architecture?
            switch (cpu, be, wide) {
            case (18, true, false): arch = .ppc32
            case (0x01000012, true, true): arch = .ppc64
            case (7, false, false): arch = .i386
            case (0x01000007, false, true): arch = .x86_64
            default: arch = nil
            }
            return (arch, cpu)
        }
        let magic = try integer(0, 4, true)
        let fat: (Bool, Bool)?
        switch magic {
        case 0xcafebabe: fat = (true, false)
        case 0xbebafeca: fat = (false, false)
        case 0xcafebabf: fat = (true, true)
        case 0xbfbafeca: fat = (false, true)
        default: fat = nil
        }
        guard let (be, wide) = fat else {
            let (arch, _) = try header(0, UInt64(bytes.count))
            guard let arch else { throw Invalid.unsupported }
            return [Slice(index: 0, architecture: arch, offset: 0, size: UInt64(bytes.count))]
        }
        let count = try integer(4, 4, be), stride: UInt64 = wide ? 32 : 20
        guard count > 0, count <= (UInt64(bytes.count) - 8) / stride else { throw Invalid.malformed }
        let end = 8 + count * stride
        var ranges = [(UInt64, UInt64)](), result = [Slice]()
        for i in 0..<count {
            let p = Int(8 + i * stride)
            let cpu = UInt32(try integer(p, 4, be))
            let offset = try integer(p + 8, wide ? 8 : 4, be)
            let size = try integer(p + (wide ? 16 : 12), wide ? 8 : 4, be)
            guard offset >= end, offset <= UInt64(bytes.count), size <= UInt64(bytes.count) - offset, size > 0 else { throw Invalid.malformed }
            guard !ranges.contains(where: { offset < $0.1 && $0.0 < offset + size }) else { throw Invalid.malformed }
            ranges.append((offset, offset + size))
            let (arch, actualCPU) = try header(Int(offset), size)
            guard cpu == actualCPU else { throw Invalid.malformed }
            if let arch { result.append(Slice(index: UInt32(i), architecture: arch, offset: offset, size: size)) }
        }
        guard !result.isEmpty else { throw Invalid.unsupported }
        return result
    }
}

/// Shared admission errors for malformed or unsupported source locations.
enum MachOSlice {
    enum AdmissionError: LocalizedError {
        case malformed, unsupported, wrongSlice, notFound, ambiguous, invalidEntry
        var errorDescription: String? {
            switch self {
            case .malformed: return "The executable has malformed Mach-O metadata."
            case .unsupported: return "This executable format is not supported."
            case .wrongSlice: return "The selected physical slice is not supported."
            case .notFound: return "The exact requested symbol or section was not found."
            case .ambiguous: return "The exact requested symbol or section is ambiguous."
            case .invalidEntry: return "The requested location is not a valid code entry."
            }
        }
    }
}

/// Architecture-aware source locations for the expanded analysis path. All
/// offsets refer to the selected thin file, never to a Ghidra memory image.
struct GeneralMachOSlice {
    struct Candidate { let name: String; let location: Location }
    struct Section {
        let segment: String, name: String
        let address: UInt64, size: UInt64, fileOffset: UInt64
        let flags: UInt32
    }
    struct Location {
        let sectionIndex: UInt32, segment: String, section: String
        let sectionOffset: UInt64, fileOffset: UInt64, linkedVA: UInt64
    }
    let bytes: Data
    let architecture: MachOArchitectures.Architecture
    let fileType: UInt32
    let sections: [Section]
    private let symbols: (offset: Int, count: Int, strings: Int, stringSize: Int)?
    private let bigEndian: Bool, wide: Bool

    static func select(_ input: Data, index: UInt32) throws -> GeneralMachOSlice {
        guard let selected = try MachOArchitectures.enumerate(input).first(where: { $0.index == index }) else { throw MachOSlice.AdmissionError.wrongSlice }
        let start = Int(selected.offset), end = Int(selected.offset + selected.size)
        return try GeneralMachOSlice(bytes: input.subdata(in: start..<end), architecture: selected.architecture)
    }
    private init(bytes: Data, architecture: MachOArchitectures.Architecture) throws {
        let b = [UInt8](bytes), be = architecture == .ppc32 || architecture == .ppc64
        let wide = architecture == .ppc64 || architecture == .x86_64
        func integer(_ p: Int, _ n: Int) throws -> UInt64 {
            guard p >= 0, p <= b.count, n <= b.count - p else { throw MachOSlice.AdmissionError.malformed }
            var value: UInt64 = 0
            for i in 0..<n { value = (value << 8) | UInt64(b[p + (be ? i : n - 1 - i)]) }
            return value
        }
        func name(_ p: Int) throws -> String {
            guard p >= 0, p <= b.count, 16 <= b.count - p,
                  let s = String(bytes:b[p..<p+16].prefix { $0 != 0 }, encoding:.utf8) else { throw MachOSlice.AdmissionError.malformed }
            return s
        }
        let count = Int(try integer(16,4)), commandBytes = Int(try integer(20,4)), header = wide ? 32 : 28
        guard header <= b.count, commandBytes <= b.count - header else { throw MachOSlice.AdmissionError.malformed }
        let commandEnd = header + commandBytes
        var cursor = header, parsedSections = [Section]()
        var table: (offset: Int, count: Int, strings: Int, stringSize: Int)?
        for _ in 0..<count {
            guard cursor <= commandEnd, commandEnd - cursor >= 8 else { throw MachOSlice.AdmissionError.malformed }
            let cmd = try integer(cursor,4), length = Int(try integer(cursor+4,4))
            guard length >= 8, length <= commandEnd - cursor else { throw MachOSlice.AdmissionError.malformed }
            if cmd == 1 || cmd == 0x19 {
                let is64 = cmd == 0x19, base = is64 ? 72 : 56, sectionSize = is64 ? 80 : 68
                guard is64 == wide, length >= base else { throw MachOSlice.AdmissionError.malformed }
                let n = Int(try integer(cursor + (is64 ? 64 : 48),4))
                guard n <= (length - base) / sectionSize else { throw MachOSlice.AdmissionError.malformed }
                let segmentOffset = try integer(cursor + (is64 ? 40 : 32), is64 ? 8 : 4)
                let segmentSize = try integer(cursor + (is64 ? 48 : 36), is64 ? 8 : 4)
                guard segmentOffset <= UInt64(b.count), segmentSize <= UInt64(b.count) - segmentOffset else { throw MachOSlice.AdmissionError.malformed }
                for i in 0..<n {
                    let p = cursor + base + i * sectionSize
                    let address = try integer(p+32,is64 ? 8 : 4), size = try integer(p+(is64 ? 40 : 36),is64 ? 8 : 4)
                    let offset = try integer(p+(is64 ? 48 : 40),4), flags = UInt32(try integer(p+(is64 ? 64 : 56),4))
                    if size > 0 && ![1,12,18].contains(flags & 0xff) {
                        guard offset >= segmentOffset, offset <= segmentOffset + segmentSize,
                              size <= segmentOffset + segmentSize - offset else { throw MachOSlice.AdmissionError.malformed }
                    }
                    parsedSections.append(Section(segment:try name(p+16), name:try name(p), address:address, size:size, fileOffset:offset, flags:flags))
                }
            } else if cmd == 2 {
                guard length >= 24, table == nil else { throw MachOSlice.AdmissionError.malformed }
                let off = Int(try integer(cursor+8,4)), n = Int(try integer(cursor+12,4))
                let str = Int(try integer(cursor+16,4)), size = Int(try integer(cursor+20,4)), entrySize = wide ? 16 : 12
                guard off <= b.count, n <= (b.count-off)/entrySize, str <= b.count, size <= b.count-str else { throw MachOSlice.AdmissionError.malformed }
                table = (off,n,str,size)
            }
            cursor += length
        }
        guard cursor == commandEnd else { throw MachOSlice.AdmissionError.malformed }
        self.bytes = bytes; self.architecture = architecture; self.fileType = UInt32(try integer(12,4))
        self.sections = parsedSections; self.symbols = table; self.bigEndian = be; self.wide = wide
    }
    private func location(_ section: Section, index: Int, offset: UInt64) throws -> Location {
        let ppc = architecture == .ppc32 || architecture == .ppc64, minimum: UInt64 = ppc ? 4 : 1
        guard (section.flags & 0x80000400) != 0 || (section.segment == "__TEXT" && section.name == "__text"),
              ![1,12,18].contains(section.flags & 0xff), (!ppc || offset % 4 == 0),
              offset <= section.size, minimum <= section.size - offset,
              section.fileOffset <= UInt64(bytes.count), offset <= UInt64(bytes.count) - section.fileOffset,
              minimum <= UInt64(bytes.count) - section.fileOffset - offset,
              section.address <= UInt64.max - offset else { throw MachOSlice.AdmissionError.invalidEntry }
        return Location(sectionIndex:UInt32(index+1), segment:section.segment, section:section.name,
                        sectionOffset:offset, fileOffset:section.fileOffset+offset, linkedVA:section.address+offset)
    }
    func resolveVA(_ address: UInt64) throws -> Location {
        let matches = sections.enumerated().filter { address >= $0.element.address && address - $0.element.address < $0.element.size }
        guard !matches.isEmpty else { throw MachOSlice.AdmissionError.notFound }
        guard matches.count == 1, let match = matches.first else { throw MachOSlice.AdmissionError.ambiguous }
        return try location(match.element, index:match.offset, offset:address-match.element.address)
    }
    func resolveSection(segment: String, section: String, offset: UInt64) throws -> Location {
        let matches = sections.enumerated().filter {
            $0.element.segment.utf8.elementsEqual(segment.utf8) && $0.element.name.utf8.elementsEqual(section.utf8)
        }
        guard !matches.isEmpty else { throw MachOSlice.AdmissionError.notFound }
        guard matches.count == 1, let match = matches.first else { throw MachOSlice.AdmissionError.ambiguous }
        return try location(match.element, index:match.offset, offset:offset)
    }
    func resolveSymbol(_ symbol: String) throws -> Location {
        guard let table = symbols else { throw MachOSlice.AdmissionError.notFound }
        let b = [UInt8](bytes), stride = wide ? 16 : 12
        func integer(_ p: Int, _ n: Int) -> UInt64 {
            var result: UInt64 = 0
            for i in 0..<n { result = (result << 8) | UInt64(b[p + (bigEndian ? i : n-1-i)]) }
            return result
        }
        var found: Location?
        for i in 0..<table.count {
            let p = table.offset+i*stride, stringIndex = Int(integer(p,4)), type = b[p+4], ordinal = Int(b[p+5])
            guard type & 0xe0 == 0, type & 0x0e == 0x0e, ordinal > 0, ordinal <= sections.count else { continue }
            guard stringIndex < table.stringSize else { throw MachOSlice.AdmissionError.malformed }
            let start = table.strings+stringIndex, end = table.strings+table.stringSize
            guard let stop = b[start..<end].firstIndex(of:0), let name = String(bytes:b[start..<stop],encoding:.utf8) else { throw MachOSlice.AdmissionError.malformed }
            guard name.utf8.elementsEqual(symbol.utf8) else { continue }
            let section = sections[ordinal-1], value = integer(p+8,wide ? 8 : 4)
            guard value >= section.address else { throw MachOSlice.AdmissionError.malformed }
            let entry = try location(section,index:ordinal-1,offset:value-section.address)
            guard found == nil else { throw MachOSlice.AdmissionError.ambiguous }
            found = entry
        }
        guard let found else { throw MachOSlice.AdmissionError.notFound }
        return found
    }

    /// List symbol-backed code entries. Aliases at one address are coalesced;
    /// stripped binaries can still be analysed with an explicit address.
    func codeSymbols() throws -> [Candidate] {
        guard let table = symbols else { return [] }
        let b = [UInt8](bytes), stride = wide ? 16 : 12
        func integer(_ p: Int, _ n: Int) -> UInt64 {
            var result: UInt64 = 0
            for i in 0..<n { result = (result << 8) | UInt64(b[p + (bigEndian ? i : n-1-i)]) }
            return result
        }
        var entries = [Candidate](), seen = Set<String>()
        for i in 0..<table.count {
            let p = table.offset + i * stride, str = Int(integer(p,4)), type = b[p+4], ordinal = Int(b[p+5])
            guard type & 0xe0 == 0, type & 0x0e == 0x0e, ordinal > 0, ordinal <= sections.count else { continue }
            guard str < table.stringSize else { throw MachOSlice.AdmissionError.malformed }
            let start = table.strings + str, end = table.strings + table.stringSize
            guard let stop = b[start..<end].firstIndex(of:0), let name = String(bytes:b[start..<stop],encoding:.utf8) else { throw MachOSlice.AdmissionError.malformed }
            guard !name.isEmpty else { continue }
            let section = sections[ordinal-1], value = integer(p+8,wide ? 8 : 4)
            guard value >= section.address, let loc = try? location(section,index:ordinal-1,offset:value-section.address) else { continue }
            let key = "\(ordinal):\(loc.sectionOffset)"
            if seen.insert(key).inserted { entries.append(Candidate(name:name, location:loc)) }
        }
        return entries
    }
}
