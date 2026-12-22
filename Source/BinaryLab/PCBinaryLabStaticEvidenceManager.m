#import "PCPharosContract.h"
#import "PCBinaryLabStaticEvidenceManager.h"
#import "PCBundleExecutableName.h"   /* Rev5 W1-12-001 */
#import "PCTargetABI.h"
#import "PCPPCSemanticAnalyzer.h"
#import "PCBinaryLabProcessRunner.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include "../Stage16/PCLineageCore.h"   /* G5C9 DH-12: pc_ln_durable_sync */
#include "../Changes/PCDurableFile.h"
#include "PCMutationJournal.h"          /* G5C16 RD-14: PCStaticWriteNewRegularFile is a recording point (amend-provenance §7.2) */
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#import "PCBoundedFileRead.h"           /* R2 F-READ: the one failure-classifying bounded reader */

#define PC_LC_SEGMENT 0x1UL
#define PC_LC_SYMTAB 0x2UL
#define PC_LC_DYSYMTAB 0xbUL
#define PC_LC_LOAD_DYLIB 0xcUL
#define PC_LC_ID_DYLIB 0xdUL
#define PC_LC_PREBOUND_DYLIB 0x10UL /* LC_PREBOUND_DYLIB */
#define PC_LC_TWOLEVEL_HINTS 0x16UL /* LC_TWOLEVEL_HINTS */
#define PC_LC_PREBIND_CKSUM 0x17UL
#define PC_LC_LOAD_WEAK_DYLIB (0x18UL | 0x80000000UL)
#define PC_LC_SEGMENT_64 0x19UL
#define PC_LC_UUID 0x1bUL /* LC_UUID */
#define PC_LC_RPATH (0x1cUL | 0x80000000UL)
#define PC_LC_REEXPORT_DYLIB (0x1fUL | 0x80000000UL)
#define PC_LC_LAZY_LOAD_DYLIB 0x20UL
#define PC_LC_DYLD_INFO 0x22UL
#define PC_LC_DYLD_INFO_ONLY (0x22UL | 0x80000000UL)
#define PC_LC_LOAD_UPWARD_DYLIB (0x23UL | 0x80000000UL)
#define PC_MH_TWOLEVEL 0x80UL
#define PC_MH_FORCE_FLAT 0x100UL
#define PC_N_STAB 0xe0U
#define PC_N_TYPE 0x0eU
#define PC_N_EXT 0x01U
#define PC_N_UNDF 0x00U
#define PC_N_PBUD 0x0cU
#define PC_N_WEAK_REF 0x0040U
#define PC_DYNAMIC_LOOKUP_ORDINAL 0xfeU
#define PC_EXECUTABLE_ORDINAL 0xffU

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the STATIC_EVIDENCE emitter family; the old untyped helper is deleted (G6). */
static NSDictionary *PCStaticModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"STATIC_EVIDENCE", code, provenance, disposition, message);
}

static NSDictionary *PCStaticHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"STATIC_EVIDENCE", code, invariant, facts, message);
}

static NSDictionary *PCStaticStage(NSString *stage)
{
    return [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
}

static NSDictionary *PCStaticOK(NSString *action, NSDictionary *result)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"ok",
            (action != nil ? action : @"binary_lab_static_evidence"), @"action",
            (result != nil ? result : [NSDictionary dictionary]), @"result", nil];
}

static NSDictionary *PCStaticOKWithWorkspaceMutation(NSString *action, NSDictionary *result, BOOL workspaceMutated)
{
    NSMutableDictionary *envelope = [NSMutableDictionary dictionaryWithDictionary:PCStaticOK(action, result)];
    if (workspaceMutated) {
        [envelope setObject:[NSNumber numberWithBool:YES] forKey:@"workspace_mutated"];
        [envelope setObject:[NSNumber numberWithBool:YES] forKey:@"rebuild_required"];
    }
    return envelope;
}

static BOOL PCStaticWriteNewRegularFileBody(NSData *data, NSString *destination, BOOL *workspaceMutated);

/* G5C16 RD-14 (amend-provenance §7.1/§7.2): the ObjC direct user of the durability primitive is a labelled recording
 * point: the attempted write is noted (PC_MJ_WRITE) before the temporary is created, so the call's journal names it. */
static BOOL PCStaticWriteNewRegularFile(NSData *data, NSString *destination, BOOL *workspaceMutated)
{
    BOOL ok;
    int saved;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_WRITE, ([destination isKindOfClass:[NSString class]] ? (const char *)[destination fileSystemRepresentation] : ""));
    ok = PCStaticWriteNewRegularFileBody(data, destination, workspaceMutated);
    saved = errno;
    pc_mj_labelled_leave();
    errno = saved;
    return ok;
}

static BOOL PCStaticWriteNewRegularFileBody(NSData *data, NSString *destination, BOOL *workspaceMutated)
{
    NSString *parent;
    NSString *temporary;
    const unsigned char *bytes;
    NSUInteger length;
    NSUInteger offset;
    int fd;
    ssize_t written;
    BOOL wroteAll = YES;
    struct stat st;

    if (workspaceMutated != NULL) *workspaceMutated = NO;
    if (![data isKindOfClass:[NSData class]] || ![destination isKindOfClass:[NSString class]] || [destination length] == 0U) return NO;
    parent = [destination stringByDeletingLastPathComponent];
    temporary = [parent stringByAppendingPathComponent:
        [NSString stringWithFormat:@".pantheon-archive-materialize-%@", [[NSProcessInfo processInfo] globallyUniqueString]]];
    fd = open([temporary fileSystemRepresentation], O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return NO;

    bytes = (const unsigned char *)[data bytes];
    length = [data length];
    offset = 0U;
    while (offset < length) {
        written = write(fd, bytes + offset, length - offset);
        if (written <= 0) { wroteAll = NO; break; }
        offset += (NSUInteger)written;
    }
    if (wroteAll && pc_ln_durable_sync(fd) != 0) wroteAll = NO;   /* G5C9 DH-12: F_FULLFSYNC, the one durability primitive */
    if (close(fd) != 0) wroteAll = NO;
    if (!wroteAll) {
        if (unlink([temporary fileSystemRepresentation]) != 0 &&
            lstat([temporary fileSystemRepresentation], &st) == 0 && workspaceMutated != NULL)
            *workspaceMutated = YES;
        return NO;
    }

    /* link(2) publishes without overwrite: an existing regular file, symlink,
       broken symlink or special leaf makes publication fail closed. */
    if (link([temporary fileSystemRepresentation], [destination fileSystemRepresentation]) != 0) {
        if (unlink([temporary fileSystemRepresentation]) != 0 &&
            lstat([temporary fileSystemRepresentation], &st) == 0 && workspaceMutated != NULL)
            *workspaceMutated = YES;
        return NO;
    }
    if (workspaceMutated != NULL) *workspaceMutated = YES;
    (void)unlink([temporary fileSystemRepresentation]);
    if (pc_df_sync_parent_directory([destination fileSystemRepresentation]) != 0) return NO;   /* G5C9 DH-12: the entry is durable */
    if (lstat([destination fileSystemRepresentation], &st) != 0 || !S_ISREG(st.st_mode)) {
        if (unlink([destination fileSystemRepresentation]) == 0) {
            if (workspaceMutated != NULL) *workspaceMutated = NO;
        }
        return NO;
    }
    return YES;
}

static unsigned long PCReadLE32(const unsigned char *p)
{
    if (p == NULL) return 0UL;
    return ((unsigned long)p[0]) |
           ((unsigned long)p[1] << 8) |
           ((unsigned long)p[2] << 16) |
           ((unsigned long)p[3] << 24);
}

static unsigned int PCReadLE16(const unsigned char *p)
{
    if (p == NULL) return 0U;
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8);
}

static unsigned int PCRead16Endian(const unsigned char *p, BOOL little)
{
    if (p == NULL) return 0U;
    if (little) return PCReadLE16(p);
    return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static unsigned long PCRead32Endian(const unsigned char *p, BOOL little)
{
    return (little ? PCReadLE32(p) : PCTargetReadBE32(p));
}

static NSString *PCArchitectureName(unsigned long cpuType)
{
    if (cpuType == 18UL) return @"ppc";
    if (cpuType == 0x01000012UL) return @"ppc64";
    if (cpuType == 7UL) return @"i386";
    if (cpuType == 0x01000007UL) return @"x86_64";
    return [NSString stringWithFormat:@"cpu-0x%08lx", cpuType & 0xffffffffUL];
}

static NSString *PCUUIDString(const unsigned char *p)
{
    if (p == NULL) return @"";
    return [NSString stringWithFormat:
            @"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7],p[8],p[9],p[10],p[11],p[12],p[13],p[14],p[15]];
}

static NSString *PCStringFromLoadCommand(const unsigned char *base,
                                          unsigned long commandOffset,
                                          unsigned long commandSize,
                                          unsigned long stringOffset,
                                          unsigned long dataLength)
{
    unsigned long start;
    unsigned long end;
    unsigned long i;
    NSData *data;
    NSString *value;
    if (stringOffset >= commandSize) return nil;
    start = commandOffset + stringOffset;
    if (start >= dataLength) return nil;
    end = commandOffset + commandSize;
    if (end > dataLength) end = dataLength;
    i = start;
    while (i < end && base[i] != 0U) i++;
    if (i <= start) return @"";
    data = [NSData dataWithBytes:(base + start) length:(NSUInteger)(i - start)];
    value = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (value == nil)
        value = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return value;
}

static BOOL PCDataContainsASCII(NSData *data, const char *needle)
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    NSUInteger length = [data length];
    size_t nlen = strlen(needle);
    NSUInteger i;
    if (nlen == 0U || length < nlen) return NO;
    for (i = 0U; i + nlen <= length; i++) {
        if (memcmp(bytes + i, needle, nlen) == 0) return YES;
    }
    return NO;
}


static NSString *PCFixedASCIIString(const unsigned char *bytes, unsigned int maximumLength)
{
    unsigned int length = 0U;
    NSData *data;
    NSString *value;
    if (bytes == NULL) return @"";
    while (length < maximumLength && bytes[length] != 0U) length++;
    data = [NSData dataWithBytes:bytes length:length];
    value = [[[NSString alloc] initWithData:data encoding:NSASCIIStringEncoding] autorelease];
    return (value != nil ? value : @"");
}

static int PCReadULEB128(const unsigned char *bytes, unsigned long limit, unsigned long *cursor, PCTargetUInt32 *value)
{
    PCTargetUInt32 result = 0U;
    unsigned int shift = 0U;
    unsigned int count = 0U;
    if (bytes == NULL || cursor == NULL || value == NULL) return 0;
    while (*cursor < limit && count < 5U) {
        unsigned char byte = bytes[*cursor];
        (*cursor)++;
        result |= ((PCTargetUInt32)(byte & 0x7fU)) << shift;
        if ((byte & 0x80U) == 0U) { *value = result; return 1; }
        shift += 7U;
        count++;
    }
    return 0;
}

static int PCReadSLEB128(const unsigned char *bytes, unsigned long limit, unsigned long *cursor, PCTargetSInt32 *value)
{
    PCTargetUInt32 result = 0U;
    unsigned int shift = 0U;
    unsigned char byte = 0U;
    unsigned int count = 0U;
    if (bytes == NULL || cursor == NULL || value == NULL) return 0;
    while (*cursor < limit && count < 5U) {
        byte = bytes[*cursor];
        (*cursor)++;
        result |= ((PCTargetUInt32)(byte & 0x7fU)) << shift;
        shift += 7U;
        count++;
        if ((byte & 0x80U) == 0U) break;
    }
    if ((byte & 0x80U) != 0U) return 0;
    if (shift < 32U && (byte & 0x40U) != 0U) result |= (~0U << shift);
    *value = (PCTargetSInt32)result;
    return 1;
}

static int PCReadEHEncoded32(const unsigned char *bytes,
                             unsigned long limit,
                             unsigned long *cursor,
                             unsigned char encoding,
                             PCTargetUInt32 fieldVMAddress,
                             BOOL little,
                             PCTargetUInt32 *value)
{
    unsigned int format = (unsigned int)(encoding & 0x0fU);
    unsigned int application = (unsigned int)(encoding & 0x70U);
    PCTargetUInt32 unsignedValue = 0U;
    PCTargetSInt32 signedValue = 0;
    unsigned long at;
    if (bytes == NULL || cursor == NULL || value == NULL || encoding == 0xffU || (encoding & 0x80U) != 0U) return 0;
    at = *cursor;
    if (format == 0U || format == 3U) {
        if (at + 4UL > limit) return 0;
        unsignedValue = PCRead32Endian(bytes + at, little);
        *cursor += 4UL;
    } else if (format == 0x0bU) {
        if (at + 4UL > limit) return 0;
        signedValue = (PCTargetSInt32)PCRead32Endian(bytes + at, little);
        unsignedValue = (PCTargetUInt32)signedValue;
        *cursor += 4UL;
    } else if (format == 1U) {
        if (!PCReadULEB128(bytes, limit, cursor, &unsignedValue)) return 0;
    } else if (format == 9U) {
        if (!PCReadSLEB128(bytes, limit, cursor, &signedValue)) return 0;
        unsignedValue = (PCTargetUInt32)signedValue;
    } else return 0;
    if (application == 0x10U) unsignedValue = fieldVMAddress + unsignedValue; /* DW_EH_PE_pcrel */
    else if (application != 0U) return 0;
    *value = unsignedValue;
    return 1;
}

static NSDictionary *PCParseEHFrameSection(NSData *data,
                                             unsigned long sliceOffset,
                                             unsigned long sliceSize,
                                             unsigned long sectionFileOffset,
                                             unsigned long sectionSize,
                                             PCTargetUInt32 sectionVMAddress,
                                             BOOL little)
{
    const unsigned char *fileBytes = (const unsigned char *)[data bytes];
    unsigned long fileLength = (unsigned long)[data length];
    unsigned long absoluteStart = 0UL;
    unsigned long absoluteEnd;
    unsigned long cursor = 0UL;
    NSMutableDictionary *cieEncodings = [NSMutableDictionary dictionary];
    NSMutableArray *ranges = [NSMutableArray array];
    NSMutableArray *warnings = [NSMutableArray array];
    unsigned int unsupported = 0U;
    unsigned int entries = 0U;
    BOOL terminated = NO;  /* W3G5-09: the zero-length terminator was reached */
    BOOL abandoned = NO;   /* LT (W1-15-018): the walk stopped before the section's end or terminator */
    /* Both ranges are proved with subtraction before constructing absolute offsets. */
    if (sliceOffset > fileLength || sliceSize > fileLength - sliceOffset ||
        sectionFileOffset > sliceSize || sectionSize > sliceSize - sectionFileOffset)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"complete",@"EH_FRAME_SECTION_BOUNDS_INVALID",@"parserWarning",nil];
    absoluteStart = sliceOffset + sectionFileOffset;
    absoluteEnd = absoluteStart + sectionSize;
    while (absoluteStart + cursor + 4UL <= absoluteEnd && entries < 200000U) {
        unsigned long entryOffset = cursor;
        PCTargetUInt32 length = PCRead32Endian(fileBytes + absoluteStart + cursor, little);
        unsigned long entryEnd;
        PCTargetUInt32 cieID;
        cursor += 4UL;
        if (length == 0U) { terminated = YES; break; }
        if (length == 0xffffffffU) { [warnings addObject:@"EH_FRAME_64BIT_LENGTH_UNSUPPORTED"]; unsupported++; abandoned = YES; break; }
        if ((unsigned long)length > sectionSize - cursor) { [warnings addObject:@"EH_FRAME_ENTRY_TRUNCATED"]; abandoned = YES; break; }
        entryEnd = cursor + (unsigned long)length;
        if (cursor + 4UL > entryEnd) { [warnings addObject:@"EH_FRAME_SHORT_ENTRY"]; abandoned = YES; break; }
        cieID = PCRead32Endian(fileBytes + absoluteStart + cursor, little);
        if (cieID == 0U) {
            unsigned long p = cursor + 4UL;
            unsigned char version;
            NSString *augmentation;
            unsigned long augStart;
            PCTargetUInt32 uleb;
            PCTargetSInt32 sleb;
            unsigned char fdeEncoding = 0U; /* absolute target pointer by default */
            if (p >= entryEnd) { cursor = entryEnd; entries++; continue; }
            version = fileBytes[absoluteStart + p++];
            augStart = p;
            while (p < entryEnd && fileBytes[absoluteStart + p] != 0U) p++;
            if (p >= entryEnd) { [warnings addObject:@"EH_FRAME_CIE_AUGMENTATION_UNTERMINATED"]; cursor = entryEnd; entries++; continue; }
            augmentation = PCFixedASCIIString(fileBytes + absoluteStart + augStart, (unsigned int)(p - augStart));
            p++;
            if (!PCReadULEB128(fileBytes + absoluteStart, entryEnd, &p, &uleb) ||
                !PCReadSLEB128(fileBytes + absoluteStart, entryEnd, &p, &sleb)) {
                [warnings addObject:@"EH_FRAME_CIE_LEB_INVALID"]; cursor = entryEnd; entries++; continue;
            }
            if (version == 1U) { if (p >= entryEnd) { cursor = entryEnd; entries++; continue; } p++; }
            else if (!PCReadULEB128(fileBytes + absoluteStart, entryEnd, &p, &uleb)) { cursor = entryEnd; entries++; continue; }
            if ([augmentation hasPrefix:@"z"]) {
                PCTargetUInt32 augmentationLength = 0U;
                unsigned long augmentationEnd;
                unsigned int ai;
                if (!PCReadULEB128(fileBytes + absoluteStart, entryEnd, &p, &augmentationLength) || (unsigned long)augmentationLength > entryEnd - p) {
                    [warnings addObject:@"EH_FRAME_CIE_AUGMENTATION_LENGTH_INVALID"]; cursor = entryEnd; entries++; continue;
                }
                augmentationEnd = p + (unsigned long)augmentationLength;
                for (ai = 1U; ai < [augmentation length] && p < augmentationEnd; ai++) {
                    unichar ch = [augmentation characterAtIndex:ai];
                    if (ch == 'R') fdeEncoding = fileBytes[absoluteStart + p++];
                    else if (ch == 'L') p++;
                    else if (ch == 'P') {
                        unsigned char personalityEncoding = fileBytes[absoluteStart + p++];
                        PCTargetUInt32 ignored = 0U;
                        PCTargetUInt32 fieldVM = sectionVMAddress + (PCTargetUInt32)p;
                        if (!PCReadEHEncoded32(fileBytes + absoluteStart, augmentationEnd, &p, personalityEncoding, fieldVM, little, &ignored)) {
                            [warnings addObject:@"EH_FRAME_UNSUPPORTED_POINTER_ENCODING"]; unsupported++; p = augmentationEnd; break;
                        }
                    } else if (ch == 'S') { }
                    else { [warnings addObject:@"EH_FRAME_UNKNOWN_CIE_AUGMENTATION"]; unsupported++; p = augmentationEnd; break; }
                }
                p = augmentationEnd;
            }
            [cieEncodings setObject:[NSNumber numberWithUnsignedInt:fdeEncoding] forKey:[NSNumber numberWithUnsignedLong:entryOffset]];
        } else {
            unsigned long ciePointerFieldOffset = cursor;
            unsigned long cieOffset;
            NSNumber *encodingNumber;
            unsigned char encoding;
            unsigned long p = cursor + 4UL;
            PCTargetUInt32 initialLocation = 0U;
            PCTargetUInt32 addressRange = 0U;
            PCTargetUInt32 fieldVM;
            if ((unsigned long)cieID > ciePointerFieldOffset) { [warnings addObject:@"EH_FRAME_FDE_CIE_POINTER_INVALID"]; cursor = entryEnd; entries++; continue; }
            cieOffset = ciePointerFieldOffset - (unsigned long)cieID;
            encodingNumber = [cieEncodings objectForKey:[NSNumber numberWithUnsignedLong:cieOffset]];
            if (encodingNumber == nil) { [warnings addObject:@"EH_FRAME_FDE_CIE_NOT_FOUND"]; unsupported++; cursor = entryEnd; entries++; continue; }
            encoding = (unsigned char)[encodingNumber unsignedIntValue];
            fieldVM = sectionVMAddress + (PCTargetUInt32)p;
            if (!PCReadEHEncoded32(fileBytes + absoluteStart, entryEnd, &p, encoding, fieldVM, little, &initialLocation)) {
                [warnings addObject:@"EH_FRAME_UNSUPPORTED_POINTER_ENCODING"]; unsupported++; cursor = entryEnd; entries++; continue;
            }
            /* Address range uses only the encoding's format, not pcrel/application bits. */
            if (!PCReadEHEncoded32(fileBytes + absoluteStart, entryEnd, &p, (unsigned char)(encoding & 0x0fU), 0U, little, &addressRange)) {
                [warnings addObject:@"EH_FRAME_UNSUPPORTED_RANGE_ENCODING"]; unsupported++; cursor = entryEnd; entries++; continue;
            }
            [ranges addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                [NSNumber numberWithUnsignedLong:initialLocation],@"initialLocation",
                [NSNumber numberWithUnsignedLong:addressRange],@"addressRange",
                [NSNumber numberWithUnsignedLong:(initialLocation + addressRange)],@"endAddress",
                [NSNumber numberWithUnsignedLong:entryOffset],@"fdeSectionOffset",nil]];
        }
        cursor = entryEnd;
        entries++;
    }
    /* LT (W1-15-018): complete was (cursor <= sectionSize), true on every path; it is now false when the walk was abandoned
     * (64-bit length, truncated or short entry) or stopped at the entry cap with section bytes left. */
    if (entries >= 200000U && absoluteStart + cursor + 4UL <= absoluteEnd) { [warnings addObject:@"EH_FRAME_ENTRY_CAP_REACHED"]; abandoned = YES; }
    /* W3G5-09/10: every warning marks an entry that was skipped or only partly decoded, an unsupported entry is not decoded, and
     * 1-3 bytes left after the last entry without a terminator were never walked: none of these is a complete section. */
    if (!terminated && !abandoned && absoluteStart + cursor < absoluteEnd) { [warnings addObject:@"EH_FRAME_TRAILING_BYTES_NOT_WALKED"]; abandoned = YES; }
    return [NSDictionary dictionaryWithObjectsAndKeys:ranges,@"ehFrameFDERanges",warnings,@"parserWarnings",
            [NSNumber numberWithUnsignedInt:unsupported],@"unsupportedCount",
            [NSNumber numberWithBool:(!abandoned && unsupported == 0U && [warnings count] == 0U)],@"complete",
            [NSNumber numberWithUnsignedInt:entries],@"entryCount",nil];
}

static NSDictionary *PCInspectMachOSliceWithSymbolLimit(NSData *data,
                                                         unsigned long sliceOffset,
                                                         unsigned long sliceSize,
                                                         unsigned int symbolRecordLimit)
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    unsigned long total = (unsigned long)[data length];
    unsigned long magicBE;
    BOOL little = NO;
    BOOL is64 = NO;
    unsigned long headerSize;
    unsigned long ncmds;
    unsigned long cpuType;
    unsigned long cpuSubtype;
    unsigned long headerFlags;
    unsigned long commandOffset, commandEnd, commandBytes;
    unsigned long i;
    unsigned long symoff = 0UL, nsyms = 0UL, stroff = 0UL, strsize = 0UL;
    unsigned int stabsCount = 0U;
    NSMutableArray *loadCommands = [NSMutableArray array];
    NSMutableArray *dependencies = [NSMutableArray array];
    NSMutableArray *dependencyRecords = [NSMutableArray array];
    NSMutableArray *rpaths = [NSMutableArray array];
    NSMutableArray *sectionRecords = [NSMutableArray array];
    NSMutableArray *ehFrameResults = [NSMutableArray array];
    NSMutableArray *symbolRecords = [NSMutableArray array];
    NSString *uuid = @"";
    BOOL hasTwoLevelHints = NO;
    unsigned long twoLevelHintCount = 0UL;
    BOOL hasPrebinding = NO;
    BOOL hasDyldInfo = NO;
    BOOL malformed = NO;
    BOOL symbolRecordsTruncated = NO;
    BOOL symbolRecordsNotRequested = NO;
    BOOL symbolTableInvalid = NO;
    BOOL symbolNamesInvalid = NO;
    NSData *sliceData = nil;

    if (sliceOffset > total || sliceSize > total - sliceOffset || sliceSize < 28UL)
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"valid",@"slice bounds invalid",@"error",nil];
    magicBE = PCTargetReadBE32(bytes + sliceOffset);
    if (magicBE == 0xfeedfaceUL) { little = NO; is64 = NO; }
    else if (magicBE == 0xcefaedfeUL) { little = YES; is64 = NO; }
    else if (magicBE == 0xfeedfacfUL) { little = NO; is64 = YES; }
    else if (magicBE == 0xcffaedfeUL) { little = YES; is64 = YES; }
    else return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"valid",@"not Mach-O",@"error",nil];

    headerSize = (is64 ? 32UL : 28UL);
    if (sliceSize < headerSize) return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"valid",@"short header",@"error",nil];
    cpuType = PCRead32Endian(bytes + sliceOffset + 4UL, little);
    cpuSubtype = PCRead32Endian(bytes + sliceOffset + 8UL, little);
    headerFlags = PCRead32Endian(bytes + sliceOffset + 24UL, little);
    ncmds = PCRead32Endian(bytes + sliceOffset + 16UL, little);
    commandBytes = PCRead32Endian(bytes + sliceOffset + 20UL, little);
    if (ncmds > 65535UL) { ncmds = 65535UL; malformed = YES; } /* W1-15-010 family: a capped walk is never complete */
    commandOffset = sliceOffset + headerSize;
    if (commandBytes > sliceSize - headerSize) { malformed = YES; commandEnd = commandOffset; }
    else commandEnd = commandOffset + commandBytes;
    for (i = 0UL; i < ncmds; i++) {
        unsigned long cmd, cmdsize;
        NSString *name;
        if (commandOffset > commandEnd || commandEnd - commandOffset < 8UL) { malformed = YES; break; }
        cmd = PCRead32Endian(bytes + commandOffset, little);
        cmdsize = PCRead32Endian(bytes + commandOffset + 4UL, little);
        if (cmdsize < 8UL || cmdsize > commandEnd - commandOffset) { malformed = YES; break; } /* W1-16-001: no wrap on 32-bit unsigned long (PPC) */
        name = [NSString stringWithFormat:@"0x%08lx", cmd & 0xffffffffUL];
        if (cmd == PC_LC_UUID && cmdsize >= 24UL) {
            uuid = PCUUIDString(bytes + commandOffset + 8UL);
            name = @"LC_UUID";
        } else if (cmd == PC_LC_SYMTAB && cmdsize >= 24UL) {
            symoff = PCRead32Endian(bytes + commandOffset + 8UL, little);
            nsyms = PCRead32Endian(bytes + commandOffset + 12UL, little);
            stroff = PCRead32Endian(bytes + commandOffset + 16UL, little);
            strsize = PCRead32Endian(bytes + commandOffset + 20UL, little);
            name = @"LC_SYMTAB";
        } else if (cmd == PC_LC_DYSYMTAB) name = @"LC_DYSYMTAB";
        else if (cmd == PC_LC_TWOLEVEL_HINTS) {
            hasTwoLevelHints = YES;
            if (cmdsize >= 16UL) twoLevelHintCount = PCRead32Endian(bytes + commandOffset + 12UL, little);
            name = @"LC_TWOLEVEL_HINTS";
        }
        else if (cmd == PC_LC_PREBOUND_DYLIB) { hasPrebinding = YES; name = @"LC_PREBOUND_DYLIB"; }
        else if (cmd == PC_LC_PREBIND_CKSUM) { hasPrebinding = YES; name = @"LC_PREBIND_CKSUM"; }
        else if (cmd == PC_LC_DYLD_INFO || cmd == PC_LC_DYLD_INFO_ONLY) { hasDyldInfo = YES; name = @"LC_DYLD_INFO"; }
        else if (cmd == PC_LC_LOAD_DYLIB || cmd == PC_LC_ID_DYLIB || cmd == PC_LC_LOAD_WEAK_DYLIB ||
                 cmd == PC_LC_REEXPORT_DYLIB || cmd == PC_LC_LAZY_LOAD_DYLIB || cmd == PC_LC_LOAD_UPWARD_DYLIB) {
            unsigned long pathOffset = (cmdsize >= 12UL ? PCRead32Endian(bytes + commandOffset + 8UL, little) : 0UL);
            NSString *dep = PCStringFromLoadCommand(bytes, commandOffset, cmdsize, pathOffset, total);
            unsigned long currentVersion = (cmdsize >= 24UL ? PCRead32Endian(bytes + commandOffset + 16UL, little) : 0UL);
            unsigned long compatibilityVersion = (cmdsize >= 24UL ? PCRead32Endian(bytes + commandOffset + 20UL, little) : 0UL);
            if (cmd == PC_LC_ID_DYLIB) name = @"LC_ID_DYLIB";
            else if (cmd == PC_LC_LOAD_WEAK_DYLIB) name = @"LC_LOAD_WEAK_DYLIB";
            else if (cmd == PC_LC_REEXPORT_DYLIB) name = @"LC_REEXPORT_DYLIB";
            else if (cmd == PC_LC_LAZY_LOAD_DYLIB) name = @"LC_LAZY_LOAD_DYLIB";
            else if (cmd == PC_LC_LOAD_UPWARD_DYLIB) name = @"LC_LOAD_UPWARD_DYLIB";
            else name = @"LC_LOAD_DYLIB";
            if (dep != nil && [dep length] > 0U) {
                [dependencies addObject:dep];
                [dependencyRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:dep,@"path",name,@"loadCommand",
                    [NSNumber numberWithBool:(cmd == PC_LC_LOAD_WEAK_DYLIB)],@"weakLoad",
                    [NSNumber numberWithUnsignedLong:currentVersion],@"currentVersionRaw",
                    [NSNumber numberWithUnsignedLong:compatibilityVersion],@"compatibilityVersionRaw",nil]];
            } else {
                /* An ordinal-consuming load command whose path cannot be read
                 * still occupies its two-level library ordinal; dropping it
                 * would shift every later ordinal onto the wrong provider. */
                malformed = YES;
                [dependencyRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"",@"path",name,@"loadCommand",
                    [NSNumber numberWithBool:(cmd == PC_LC_LOAD_WEAK_DYLIB)],@"weakLoad",
                    [NSNumber numberWithBool:YES],@"loadCommandPathInvalid",nil]];
            }
        } else if (cmd == PC_LC_RPATH) {
            unsigned long pathOffset = (cmdsize >= 12UL ? PCRead32Endian(bytes + commandOffset + 8UL, little) : 0UL);
            NSString *rp = PCStringFromLoadCommand(bytes, commandOffset, cmdsize, pathOffset, total);
            if (rp != nil && [rp length] > 0U) [rpaths addObject:rp];
            name = @"LC_RPATH";
        } else if (cmd == PC_LC_SEGMENT && cmdsize >= 56UL) {
            unsigned long nsects = PCRead32Endian(bytes + commandOffset + 48UL, little);
            unsigned long sectionOffset = commandOffset + 56UL;
            unsigned long sectionIndex;
            name = @"LC_SEGMENT";
            if (nsects > 4096UL) { nsects = 4096UL; malformed = YES; }   /* W3G5-08: a capped section walk is never complete */
            for (sectionIndex = 0UL; sectionIndex < nsects && sectionOffset + 68UL <= commandOffset + cmdsize; sectionIndex++, sectionOffset += 68UL) {
                NSString *sectionName = PCFixedASCIIString(bytes + sectionOffset, 16U);
                NSString *segmentName = PCFixedASCIIString(bytes + sectionOffset + 16UL, 16U);
                PCTargetUInt32 sectionAddress = PCRead32Endian(bytes + sectionOffset + 32UL, little);
                PCTargetUInt32 sectionLength = PCRead32Endian(bytes + sectionOffset + 36UL, little);
                PCTargetUInt32 fileOffset = PCRead32Endian(bytes + sectionOffset + 40UL, little);
                NSDictionary *sectionRecord = [NSDictionary dictionaryWithObjectsAndKeys:sectionName,@"sectionName",segmentName,@"segmentName",
                    [NSNumber numberWithUnsignedLong:sectionAddress],@"address",[NSNumber numberWithUnsignedLong:sectionLength],@"size",
                    [NSNumber numberWithUnsignedLong:fileOffset],@"fileOffset",nil];
                [sectionRecords addObject:sectionRecord];
                if ([sectionName isEqualToString:@"__eh_frame"] && sectionLength > 0U)
                    [ehFrameResults addObject:PCParseEHFrameSection(data, sliceOffset, sliceSize, fileOffset, sectionLength, sectionAddress, little)];
            }
            if (sectionIndex < nsects) malformed = YES;   /* W3G5-08: the declared section table overruns the command's own cmdsize */
        } else if (cmd == PC_LC_SEGMENT_64) name = @"LC_SEGMENT_64";
        [loadCommands addObject:name];
        commandOffset += cmdsize;
    }
    if (commandOffset != commandEnd) malformed = YES;

    /* MACHO_SYMBOL_SEMANTICS: nlist (12 bytes) and nlist_64 (16
     * bytes) are both decoded; a prebound undefined symbol (N_PBUD) is an
     * IMPORT, never a definition; and the scan is reported complete only when
     * every external symbol record was actually examined. */
    if (symoff > 0UL && nsyms > 0UL) {
        unsigned long entrySize = (is64 ? 16UL : 12UL);
        unsigned long j;
        unsigned long declaredSymbols = nsyms;
        unsigned long maxSymbols;
        unsigned int emittedSymbols = 0U;
        if (symoff >= sliceSize || stroff >= sliceSize || strsize > sliceSize - stroff) {
            symbolTableInvalid = YES;
            nsyms = 0UL;
        } else {
            maxSymbols = (sliceSize - symoff) / entrySize;
            if (nsyms > maxSymbols) nsyms = maxSymbols;
            if (nsyms > 200000UL) nsyms = 200000UL;
            if (nsyms < declaredSymbols) symbolRecordsTruncated = YES;
        }
        if (symbolRecordLimit == 0U) symbolRecordsNotRequested = YES;
        for (j = 0UL; j < nsyms; j++) {
            unsigned long noff = sliceOffset + symoff + j * entrySize;
            unsigned long strx;
            unsigned long long nvalue;
            unsigned char ntype;
            unsigned int ndesc;
            BOOL undefinedSymbol;
            BOOL preboundUndefined;
            if (noff + entrySize > sliceOffset + sliceSize) { symbolRecordsTruncated = YES; break; }
            strx = PCRead32Endian(bytes + noff, little);
            ntype = bytes[noff + 4UL];
            ndesc = PCRead16Endian(bytes + noff + 6UL, little);
            if (is64) {
                unsigned long long hi = PCRead32Endian(bytes + noff + (little ? 12UL : 8UL), little);
                unsigned long long lo = PCRead32Endian(bytes + noff + (little ? 8UL : 12UL), little);
                nvalue = (hi << 32) | lo;
            } else nvalue = PCRead32Endian(bytes + noff + 8UL, little);
            if ((ntype & PC_N_STAB) != 0U) { stabsCount++; continue; }
            if ((ntype & PC_N_EXT) == 0U) continue;
            if (symbolRecordLimit == 0U) continue;
            if (emittedSymbols >= symbolRecordLimit) { symbolRecordsTruncated = YES; continue; }
            preboundUndefined = ((ntype & PC_N_TYPE) == PC_N_PBUD);
            undefinedSymbol = ((((ntype & PC_N_TYPE) == PC_N_UNDF) && nvalue == 0ULL) || preboundUndefined);
            if (strsize == 0UL || strx >= strsize) { symbolNamesInvalid = YES; continue; }
            {
                unsigned long stringStart = sliceOffset + stroff + strx;
                unsigned long stringLimit = sliceOffset + stroff + strsize;
                unsigned long stringEnd = stringStart;
                NSString *symbolName = nil;
                while (stringEnd < stringLimit && stringEnd < sliceOffset + sliceSize && bytes[stringEnd] != 0U) stringEnd++;
                /* Audit HX-02: a name must end with its NUL inside the string table, as the Pharos parser requires. */
                if (stringEnd >= stringLimit || stringEnd >= sliceOffset + sliceSize) { symbolNamesInvalid = YES; continue; }
                if (stringEnd > stringStart)
                    symbolName = [[[NSString alloc] initWithBytes:(bytes + stringStart) length:(NSUInteger)(stringEnd - stringStart) encoding:NSUTF8StringEncoding] autorelease];
                if ([symbolName length] == 0U) { symbolNamesInvalid = YES; continue; }
                [symbolRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    symbolName,@"name",
                    [NSNumber numberWithBool:undefinedSymbol],@"undefined",
                    [NSNumber numberWithBool:!undefinedSymbol],@"defined",
                    [NSNumber numberWithBool:preboundUndefined],@"preboundUndefined",
                    [NSNumber numberWithBool:YES],@"external",
                    [NSNumber numberWithBool:((ndesc & PC_N_WEAK_REF) != 0U)],@"weakReference",
                    [NSNumber numberWithUnsignedInt:((ndesc >> 8) & 0xffU)],@"libraryOrdinal",
                    [NSNumber numberWithUnsignedInt:ndesc],@"descriptionRaw",
                    [NSNumber numberWithUnsignedLongLong:nvalue],@"value",nil]];
                emittedSymbols++;
            }
        }
    }
    if (stroff + strsize > sliceSize) strsize = 0UL;
    sliceData = [NSData dataWithBytesNoCopy:(void *)(bytes + sliceOffset) length:(NSUInteger)sliceSize freeWhenDone:NO];

    return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"valid",
            PCArchitectureName(cpuType), @"architecture",
            [NSNumber numberWithUnsignedLong:cpuType], @"cpuType",
            [NSNumber numberWithUnsignedLong:cpuSubtype], @"cpuSubtype",
            [NSNumber numberWithUnsignedLong:headerFlags], @"machHeaderFlags",
            [NSNumber numberWithBool:((headerFlags & PC_MH_TWOLEVEL) != 0UL)], @"twoLevelNamespace",
            [NSNumber numberWithBool:((headerFlags & PC_MH_FORCE_FLAT) != 0UL)], @"forceFlatNamespace",
            [NSNumber numberWithBool:is64], @"is64Bit",
            uuid, @"LC_UUID",
            loadCommands, @"loadCommands",
            dependencies, @"dependencies",
            dependencyRecords, @"dependencyRecords",
            rpaths, @"rpaths",
            sectionRecords, @"sections",
            ehFrameResults, @"ehFrameAnalysis",
            [NSNumber numberWithBool:hasTwoLevelHints], @"hasLC_TWOLEVEL_HINTS",
            [NSNumber numberWithUnsignedLong:twoLevelHintCount], @"LC_TWOLEVEL_HINTSCount",
            [NSNumber numberWithBool:hasPrebinding], @"hasPrebindingMetadata",
            [NSNumber numberWithBool:hasDyldInfo], @"hasLC_DYLD_INFO",
            [NSNumber numberWithUnsignedInt:stabsCount], @"STABSRecordCount",
            [NSNumber numberWithBool:(symoff > 0UL && nsyms > 0UL && strsize > 0UL)], @"hasSymbolTable",
            symbolRecords, @"symbolRecords",
            [NSNumber numberWithBool:(!symbolRecordsTruncated && !symbolRecordsNotRequested && !symbolTableInvalid && !symbolNamesInvalid)], @"symbolRecordScanComplete",
            [NSNumber numberWithBool:!symbolRecordsNotRequested], @"symbolRecordsRequested",
            [NSNumber numberWithBool:symbolTableInvalid], @"symbolTableBoundsInvalid",
            [NSNumber numberWithBool:symbolNamesInvalid], @"symbolNamesInvalid",
            [NSNumber numberWithBool:PCDataContainsASCII(sliceData, "__eh_frame")], @"has__eh_frame",
            [NSNumber numberWithBool:PCDataContainsASCII(sliceData, "__debug_info")], @"hasDWARF",
            @"SLICE_BYTES_ONLY", @"markerSearchScope",
            [NSNumber numberWithBool:malformed], @"malformedLoadCommands",
            [NSNumber numberWithBool:(!malformed && !symbolTableInvalid)], @"complete",
            [NSNumber numberWithBool:NO], @"truncated",
            nil];
}

static NSDictionary *PCInspectMachODataWithSymbolLimit(NSData *data, unsigned int symbolRecordLimit)
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    unsigned long length = (unsigned long)[data length];
    unsigned long magic;
    NSMutableArray *slices = [NSMutableArray array];
    if (length < 4UL) return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"recognized",@"short file",@"reason",nil];
    magic = PCTargetReadBE32(bytes);
    if (magic == 0xcafebabeUL || magic == 0xbebafecaUL) {
        /* W1-15-010/W1-15-011/W1-15-022: the fat walk reports what it could not inspect.  The declared architecture
         * count, dropped (out-of-bounds) slices and a truncated or over-cap fat table are disclosed, and the top-level
         * complete is YES only when every declared slice was inspected and each slice is itself complete. */
        if (length < 8UL)
            return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"recognized",@"FAT_MACH_O",@"kind",slices,@"slices",
                [NSNumber numberWithBool:YES],@"fatTableTruncated",[NSNumber numberWithBool:NO],@"complete",@"incomplete FAT header",@"reason",nil];
        BOOL fatLittle = (magic == 0xbebafecaUL);
        unsigned long declared = PCRead32Endian(bytes + 4UL, fatLittle);
        unsigned long nfat = declared;
        unsigned long i, dropped = 0UL;
        BOOL tableTruncated = NO, complete = YES;
        if (nfat > 64UL) { nfat = 64UL; tableTruncated = YES; }
        for (i = 0UL; i < nfat; i++) {
            unsigned long off = 8UL + i * 20UL;
            unsigned long sliceOffset, sliceSize;
            if (off + 20UL > length) { tableTruncated = YES; break; }
            sliceOffset = PCRead32Endian(bytes + off + 8UL, fatLittle);
            sliceSize = PCRead32Endian(bytes + off + 12UL, fatLittle);
            if (sliceOffset <= length && sliceSize <= length - sliceOffset)
                [slices addObject:PCInspectMachOSliceWithSymbolLimit(data, sliceOffset, sliceSize, symbolRecordLimit)];
            else dropped++;
        }
        if (tableTruncated || dropped > 0UL || declared == 0UL) complete = NO;
        for (i = 0UL; i < (unsigned long)[slices count]; i++)
            if (![[[slices objectAtIndex:i] objectForKey:@"complete"] boolValue]) complete = NO;
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"recognized",@"FAT_MACH_O",@"kind",slices,@"slices",
                [NSNumber numberWithUnsignedLong:declared],@"declaredArchitectureCount",[NSNumber numberWithUnsignedLong:dropped],@"droppedSliceCount",
                [NSNumber numberWithBool:tableTruncated],@"fatTableTruncated",[NSNumber numberWithBool:complete],@"complete",nil];
    }
    if (magic == 0xfeedfaceUL || magic == 0xcefaedfeUL || magic == 0xfeedfacfUL || magic == 0xcffaedfeUL) {
        NSDictionary *slice = PCInspectMachOSliceWithSymbolLimit(data, 0UL, length, symbolRecordLimit);
        [slices addObject:slice];
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"recognized",@"MACH_O",@"kind",slices,@"slices",
                [NSNumber numberWithUnsignedLong:1UL],@"declaredArchitectureCount",
                [NSNumber numberWithBool:[[slice objectForKey:@"complete"] boolValue]],@"complete",nil];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"recognized",@"not Mach-O",@"reason",nil];
}

static NSDictionary *PCInspectMachOData(NSData *data)
{
    return PCInspectMachODataWithSymbolLimit(data, 0U);
}

static NSString *PCStaticNormalizedArchitectureName(NSString *architecture)
{
    NSString *lower;
    if (![architecture isKindOfClass:[NSString class]]) return @"";
    lower=[architecture lowercaseString];
    if ([lower isEqualToString:@"powerpc"] || [lower isEqualToString:@"ppc32"]) return @"ppc";
    if ([lower isEqualToString:@"x86"] || [lower isEqualToString:@"intel"]) return @"i386";
    return lower;
}

static BOOL PCStaticMachOHasSingleCompleteCensus(NSDictionary *macho)
{
    NSArray *slices=[macho objectForKey:@"slices"];
    id declared=[macho objectForKey:@"declaredArchitectureCount"], kind=[macho objectForKey:@"kind"];
    if ([kind isEqual:@"FAT_MACH_O"]) {
        if (![[macho objectForKey:@"fatTableTruncated"] isKindOfClass:[NSNumber class]] ||
            ![[macho objectForKey:@"droppedSliceCount"] isKindOfClass:[NSNumber class]]) return NO;
    } else if (![kind isEqual:@"MACH_O"]) return NO;
    return [slices isKindOfClass:[NSArray class]] && [slices count]==1U &&
        [declared isKindOfClass:[NSNumber class]] && [declared unsignedLongValue]==1UL &&
        ![[macho objectForKey:@"fatTableTruncated"] boolValue] && ![[macho objectForKey:@"droppedSliceCount"] unsignedLongValue];
}

static NSDictionary *PCStaticMachOSliceForArchitecture(NSDictionary *macho, NSString *architecture)
{
    NSArray *slices=[macho objectForKey:@"slices"];
    NSEnumerator *enumerator;
    NSDictionary *slice;
    NSString *normalized=PCStaticNormalizedArchitectureName(architecture);
    if (![slices isKindOfClass:[NSArray class]] || [slices count] == 0U) return nil;
    if ([normalized length] == 0U)
        return (PCStaticMachOHasSingleCompleteCensus(macho) ? [slices objectAtIndex:0U] : nil);
    {
        /* Audit HX-01: an architecture name selects a slice only when it names exactly one (a universal file may carry
         * ppc7400 and ppc970 slices that are both "ppc"); otherwise nothing is chosen by table order. */
        NSDictionary *match=nil;
        enumerator=[slices objectEnumerator];
        while ((slice=[enumerator nextObject])!=nil)
            if ([[slice objectForKey:@"architecture"] isEqualToString:normalized]) {
                if (match!=nil) return nil;
                match=slice;
            }
        return match;
    }
}

/* Use an implicit architecture only when the declared census proves one slice.
 * An unrecognized non-Mach-O keeps the existing no-image closure path. */
static NSString *PCStaticLoadClosureArchitecture(NSDictionary *macho, NSString *requestedArchitecture)
{
    NSArray *slices=[macho objectForKey:@"slices"];
    NSString *requested = PCStaticNormalizedArchitectureName(requestedArchitecture);
    if ([requested length] > 0U) return requested;
    if (![[macho objectForKey:@"recognized"] boolValue]) return @"";
    if (!PCStaticMachOHasSingleCompleteCensus(macho)) return nil;
    {
        id only = [slices objectAtIndex:0U];
        return PCStaticNormalizedArchitectureName([only isKindOfClass:[NSDictionary class]] ? [only objectForKey:@"architecture"] : nil);
    }
}

static BOOL PCValueContainsString(id value, NSString *needle)
{
    NSEnumerator *e;
    id child;
    if ([value isKindOfClass:[NSString class]])
        return ([(NSString *)value caseInsensitiveCompare:needle] == NSOrderedSame);
    if ([value isKindOfClass:[NSArray class]]) {
        e = [(NSArray *)value objectEnumerator];
        while ((child = [e nextObject]) != nil) if (PCValueContainsString(child, needle)) return YES;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        e = [[(NSDictionary *)value allValues] objectEnumerator];
        while ((child = [e nextObject]) != nil) if (PCValueContainsString(child, needle)) return YES;
    }
    return NO;
}


static char **PCStaticStringArrayCreate(NSArray *values)
{
    NSUInteger count = [values count];
    char **result = (char **)calloc(count + 1U, sizeof(char *));
    NSUInteger i;
    if (result == NULL) return NULL;
    for (i = 0U; i < count; i++) {
        NSString *value = [values objectAtIndex:i];
        const char *utf8 = [value UTF8String];
        if (utf8 == NULL) utf8 = "";
        result[i] = strdup(utf8);
        if (result[i] == NULL) {
            NSUInteger j;
            for (j = 0U; j < i; j++) free(result[j]);
            free(result);
            return NULL;
        }
    }
    return result;
}

static void PCStaticStringArrayFree(char **values)
{
    unsigned int i = 0U;
    if (values == NULL) return;
    while (values[i] != NULL) { free(values[i]); i++; }
    free(values);
}

/* R2 F-READ: the shared reader (truncating at maximumBytes).  failure (may be NULL) says why a read failed, for PCStaticReadFailureRefusal. */
static NSData *PCStaticReadBoundedFileFailure(NSString *path, unsigned long maximumBytes, BOOL *truncated, pc_bfr_failure *failure)
{
    return PCBFRReadData(path, 0ULL, 0ULL, (unsigned long long)maximumBytes, YES, NULL, truncated, failure);
}

static NSData *PCStaticReadBoundedFile(NSString *path, unsigned long maximumBytes, BOOL *truncated)
{
    return PCStaticReadBoundedFileFailure(path, maximumBytes, truncated, NULL);
}

/* R2 F-READ: STATIC_EVIDENCE_ARGUMENT_INVALID only for a property of the model's path or range; a file that changed or failed to
 * read is EXTERNAL_SPECIMEN_UNSTABLE (ENVIRONMENT), descriptor/memory exhaustion STATIC_EVIDENCE_HOST_OPERATION_FAILED (HOST). */
static NSDictionary *PCStaticReadFailureRefusal(pc_bfr_failure failure, NSString *path, NSString *message)
{
    return PCBFRFailureRefusal(@"STATIC_EVIDENCE", @"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_DISP_MODEL_OBLIGATION,
        @"STATIC_EVIDENCE_HOST_OPERATION_FAILED", failure, path, message);
}


/* F3b-007: a model-reachable property list (bundle Info.plist, SystemVersion.plist under a chosen root) is parsed
 * under the same 2 MiB input bound the reconstruction manager applies to its plists (A1 size limit), not the ~0UL
 * sentinel, which allocated and parsed a file of any size.  An oversize plist reads as absent (nil), as before. */
#ifndef PC_BOUND_PROPERTY_LIST_BYTES
#define PC_BOUND_PROPERTY_LIST_BYTES (2UL * 1024UL * 1024UL)
#endif
static NSDictionary *PCStaticReadBoundDictionaryPropertyList(NSString *path)
{
    BOOL truncated = NO;
    NSData *data = PCStaticReadBoundedFile(path, PC_BOUND_PROPERTY_LIST_BYTES, &truncated);
    if (data == nil || truncated) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static NSString *PCStaticSHA256Data(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;
    if (data == nil) return @"";
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) sprintf(hex + (i * 2U), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static NSArray *PCStaticNormalizedDependencyRoots(NSArray *dependencyRoots)
{
    NSMutableArray *roots=[NSMutableArray array];
    if (dependencyRoots==nil) return roots;
    if (![dependencyRoots isKindOfClass:[NSArray class]] || [dependencyRoots count]==0U) return nil;
    for (id root in dependencyRoots) {
        BOOL isDir=NO;
        if (![root isKindOfClass:[NSString class]] || ![root isAbsolutePath]) return nil;
        NSString *normalized=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (![[NSFileManager defaultManager] fileExistsAtPath:normalized isDirectory:&isDir] || !isDir ||
            access([normalized fileSystemRepresentation],R_OK|X_OK)!=0) return nil;
        if (![roots containsObject:normalized]) [roots addObject:normalized];
    }
    return roots;
}

static BOOL PCStaticPathInDependencyRoots(NSString *path, NSArray *roots)
{
    NSString *actual=[[[path stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    for (NSString *root in roots) {
        NSString *prefix=([root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"]);
        if ([actual isEqual:root] || [actual hasPrefix:prefix]) return YES;
    }
    return NO;
}

static NSString *PCStaticBundleExecutablePath(NSString *path, NSDictionary **bundleInfoOut)
{
    BOOL isDir=NO;
    NSDictionary *bundleInfo=nil;
    NSString *binaryPath=path;
    if (bundleInfoOut != NULL) *bundleInfoOut=nil;
    if (![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir]) return nil;
    if (!isDir) return path;
    {
        NSArray *infoCandidates=[NSArray arrayWithObjects:
            [path stringByAppendingPathComponent:@"Contents/Info.plist"],
            [path stringByAppendingPathComponent:@"Resources/Info.plist"],
            [path stringByAppendingPathComponent:@"Info.plist"],nil];
        NSEnumerator *enumerator=[infoCandidates objectEnumerator];
        NSString *infoPath;
        while ((infoPath=[enumerator nextObject])!=nil && bundleInfo==nil)
            bundleInfo=PCStaticReadBoundDictionaryPropertyList(infoPath);
    }
    if (bundleInfo != nil) {
        NSString *executable=[bundleInfo objectForKey:@"CFBundleExecutable"];
        if (PCBundleExecutableNameIsPlain(executable)) {
            NSArray *candidates=[NSArray arrayWithObjects:
                [path stringByAppendingPathComponent:[NSString stringWithFormat:@"Contents/MacOS/%@",executable]],
                [path stringByAppendingPathComponent:executable],
                [path stringByAppendingPathComponent:[NSString stringWithFormat:@"Versions/Current/%@",executable]],nil];
            NSEnumerator *enumerator=[candidates objectEnumerator];
            NSString *candidate;
            binaryPath=nil;
            while ((candidate=[enumerator nextObject])!=nil) {
                BOOL candidateDir=NO;
                if ([[NSFileManager defaultManager] fileExistsAtPath:candidate isDirectory:&candidateDir] && !candidateDir) {
                    binaryPath=candidate;
                    break;
                }
            }
        }
    }
    if (bundleInfoOut != NULL) *bundleInfoOut=bundleInfo;
    return binaryPath;
}

static void PCStaticAppendUniqueCandidate(NSMutableArray *candidates, NSString *candidate, BOOL rootBound)
{
    if (![candidate isKindOfClass:[NSString class]] || [candidate length]==0U) return;
    NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:[candidate stringByStandardizingPath],@"path",
        [NSNumber numberWithBool:rootBound],@"rootBound",nil];
    if (![candidates containsObject:entry]) [candidates addObject:entry];
}

static NSString *PCStaticExpandLoaderToken(NSString *value, NSString *loaderDirectory, NSString *executableDirectory)
{
    if (![value isKindOfClass:[NSString class]]) return nil;
    if ([value hasPrefix:@"@loader_path/"])
        return [loaderDirectory stringByAppendingPathComponent:[value substringFromIndex:[@"@loader_path/" length]]];
    if ([value isEqualToString:@"@loader_path"]) return loaderDirectory;
    if ([value hasPrefix:@"@executable_path/"])
        return [executableDirectory stringByAppendingPathComponent:[value substringFromIndex:[@"@executable_path/" length]]];
    if ([value isEqualToString:@"@executable_path"]) return executableDirectory;
    if ([value isAbsolutePath]) return value;
    return nil;
}

static NSString *PCStaticResolveDependencyPath(NSString *dependencyPath,
                                                NSString *loaderBinaryPath,
                                                NSString *rootExecutablePath,
                                                NSArray *rpaths,
                                                NSArray *dependencyRoots,
                                                NSMutableArray *attemptedPaths)
{
    NSString *loaderDirectory=[loaderBinaryPath stringByDeletingLastPathComponent];
    NSString *executableDirectory=[rootExecutablePath stringByDeletingLastPathComponent];
    NSMutableArray *candidates=[NSMutableArray array];
    NSArray *roots=dependencyRoots;
    NSEnumerator *enumerator;
    NSString *candidate;
    if (![dependencyPath isKindOfClass:[NSString class]] || [dependencyPath length] == 0U) return nil;

    if ([dependencyPath hasPrefix:@"@rpath/"] || [dependencyPath isEqualToString:@"@rpath"]) {
        NSString *suffix=([dependencyPath isEqualToString:@"@rpath"] ? @"" : [dependencyPath substringFromIndex:[@"@rpath/" length]]);
        NSEnumerator *rpathEnumerator=([rpaths isKindOfClass:[NSArray class]] ? [rpaths objectEnumerator] : nil);
        NSString *rpath;
        while ((rpath=[rpathEnumerator nextObject])!=nil) {
            NSString *expanded=PCStaticExpandLoaderToken(rpath,loaderDirectory,executableDirectory);
            if (expanded != nil && [rpath isAbsolutePath] && [roots count]>0U) {
                NSString *absolute=[[expanded stringByAppendingPathComponent:suffix] stringByStandardizingPath];
                NSString *relative=([absolute length]>1U ? [absolute substringFromIndex:1U] : @"");
                for (NSString *root in roots) {
                    NSString *rebased=[[root stringByAppendingPathComponent:relative] stringByStandardizingPath];
                    PCStaticAppendUniqueCandidate(candidates,rebased,YES);
                }
            } else if (expanded != nil) {
                NSString *relativeCandidate=[[expanded stringByAppendingPathComponent:suffix] stringByStandardizingPath];
                PCStaticAppendUniqueCandidate(candidates,relativeCandidate,NO);
            }
        }
    } else if ([dependencyPath hasPrefix:@"@loader_path"] || [dependencyPath hasPrefix:@"@executable_path"]) {
        PCStaticAppendUniqueCandidate(candidates,PCStaticExpandLoaderToken(dependencyPath,loaderDirectory,executableDirectory),NO);
    } else if ([dependencyPath isAbsolutePath]) {
        if ([roots count] > 0U) {
            enumerator=[roots objectEnumerator];
            while ((candidate=[enumerator nextObject])!=nil) {
                NSString *suffix=([dependencyPath length] > 1U ? [dependencyPath substringFromIndex:1U] : @"");
                NSString *rebased=[[candidate stringByAppendingPathComponent:suffix] stringByStandardizingPath];
                PCStaticAppendUniqueCandidate(candidates,rebased,YES);
            }
        } else PCStaticAppendUniqueCandidate(candidates,dependencyPath,NO);
    } else {
        PCStaticAppendUniqueCandidate(candidates,[loaderDirectory stringByAppendingPathComponent:dependencyPath],NO);
    }

    enumerator=[candidates objectEnumerator];
    NSDictionary *route;
    while ((route=[enumerator nextObject])!=nil) {
        BOOL isDir=NO, rootBound=[[route objectForKey:@"rootBound"] boolValue];
        candidate=[route objectForKey:@"path"];
        if (attemptedPaths != nil && ![attemptedPaths containsObject:candidate]) [attemptedPaths addObject:candidate];
        if (rootBound && !PCStaticPathInDependencyRoots(candidate,roots)) continue;
        if ([[NSFileManager defaultManager] fileExistsAtPath:candidate isDirectory:&isDir]) {
            NSString *resolved=PCStaticBundleExecutablePath(candidate,NULL);
            if ([resolved length] > 0U && (!rootBound || PCStaticPathInDependencyRoots(resolved,roots)))
                return [resolved stringByStandardizingPath];
        }
    }
    return nil;
}

static BOOL PCStaticDependencyRecordConsumesOrdinal(NSDictionary *record)
{
    NSString *command=[record objectForKey:@"loadCommand"];
    return ![command isEqualToString:@"LC_ID_DYLIB"];
}

static NSDictionary *PCStaticClosureImageRecord(NSString *path,
                                                 NSString *architecture,
                                                 unsigned int symbolLimit,
                                                 unsigned int depth,
                                                 NSString **errorReason)
{
    BOOL truncated=NO;
    NSData *data=PCStaticReadBoundedFile(path,64UL*1024UL*1024UL,&truncated);
    NSDictionary *macho;
    NSDictionary *slice;
    NSMutableArray *defined=[NSMutableArray array];
    NSMutableArray *undefined=[NSMutableArray array];
    NSEnumerator *symbolEnumerator;
    NSDictionary *symbol;
    if (errorReason != NULL) *errorReason=nil;
    if (data == nil) { if (errorReason != NULL) *errorReason=@"READ_FAILED"; return nil; }
    if (truncated) { if (errorReason != NULL) *errorReason=@"IMAGE_EXCEEDS_64_MIB_BOUND"; return nil; }
    macho=PCInspectMachODataWithSymbolLimit(data,symbolLimit);
    if (![[macho objectForKey:@"recognized"] boolValue]) { if (errorReason != NULL) *errorReason=@"NOT_MACH_O"; return nil; }
    slice=PCStaticMachOSliceForArchitecture(macho,architecture);
    if (slice == nil) { if (errorReason != NULL) *errorReason=@"ARCHITECTURE_NOT_PRESENT_OR_AMBIGUOUS"; return nil; }
    symbolEnumerator=[(NSArray *)[slice objectForKey:@"symbolRecords"] objectEnumerator];
    while ((symbol=[symbolEnumerator nextObject])!=nil) {
        NSString *name=[symbol objectForKey:@"name"];
        if (![name isKindOfClass:[NSString class]]) continue;
        if ([[symbol objectForKey:@"undefined"] boolValue]) [undefined addObject:symbol];
        else if ([[symbol objectForKey:@"defined"] boolValue] && ![defined containsObject:name]) [defined addObject:name];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        path,@"path",[NSNumber numberWithUnsignedInt:depth],@"depth",architecture,@"architecture",
        PCStaticSHA256Data(data),@"sha256",@"FILESYSTEM_HASHED",@"imageIdentitySource",
        slice,@"machOSlice",[macho objectForKey:@"complete"],@"machOContainerComplete",defined,@"definedSymbols",undefined,@"undefinedSymbols",
        [NSNumber numberWithUnsignedInteger:[(NSArray *)[slice objectForKey:@"symbolRecords"] count]],@"symbolRecordCount",
        [NSNumber numberWithBool:[[slice objectForKey:@"symbolRecordScanComplete"] boolValue]],@"symbolRecordScanComplete",
        [NSMutableArray array],@"resolvedDependencies",nil];
}

static BOOL PCStaticProviderDefinesSymbol(NSDictionary *imagesByPath,
                                          NSString *providerPath,
                                          NSString *symbolName,
                                          NSMutableSet *visited,
                                          unsigned int depth,
                                          unsigned int maxDepth,
                                          NSString **providerEvidencePath)
{
    NSDictionary *image;
    NSArray *defined;
    NSEnumerator *dependencyEnumerator;
    NSDictionary *dependency;
    if (providerEvidencePath != NULL) *providerEvidencePath=nil;
    if (![providerPath isKindOfClass:[NSString class]] || [visited containsObject:providerPath] || depth > maxDepth) return NO;
    [visited addObject:providerPath];
    image=[imagesByPath objectForKey:providerPath];
    if (![image isKindOfClass:[NSDictionary class]]) return NO;
    defined=[image objectForKey:@"definedSymbols"];
    if ([defined containsObject:symbolName]) {
        if (providerEvidencePath != NULL) *providerEvidencePath=providerPath;
        return YES;
    }
    dependencyEnumerator=[(NSArray *)[image objectForKey:@"resolvedDependencies"] objectEnumerator];
    while ((dependency=[dependencyEnumerator nextObject])!=nil) {
        if ([[dependency objectForKey:@"loadCommand"] isEqualToString:@"LC_REEXPORT_DYLIB"]) {
            NSString *reexportPath=[dependency objectForKey:@"resolvedPath"];
            if (PCStaticProviderDefinesSymbol(imagesByPath,reexportPath,symbolName,visited,depth+1U,maxDepth,providerEvidencePath)) return YES;
        }
    }
    return NO;
}

static BOOL PCStaticSafeArchiveMemberName(NSString *member)
{
    NSArray *components;
    NSEnumerator *enumerator;
    NSString *component;
    if (![member isKindOfClass:[NSString class]] || [member length] == 0U || [member isAbsolutePath]) return NO;
    if ([member rangeOfString:@"\\"].location != NSNotFound) return NO;
    components = [member pathComponents];
    enumerator = [components objectEnumerator];
    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@".."] || [component isEqualToString:@"."] || [component length] == 0U) return NO;
    }
    return YES;
}

/* LT (Haiku W1-15-013): unzip and tar take a member operand as a PATTERN (unzip expands * ? [ ], so "*" concatenated every member
 * into the "exact" member's bytes) and a leading '-' as an option.  An exact member is materialized only when its name is literal. */
static BOOL PCStaticArchiveMemberIsLiteral(NSString *member)
{
    NSUInteger i, n;
    if (![member isKindOfClass:[NSString class]] || [member length] == 0U || [member hasPrefix:@"-"]) return NO;
    n = [member length];
    for (i = 0U; i < n; i++) {
        unichar c = [member characterAtIndex:i];
        if (c == '*' || c == '?' || c == '[' || c == ']' || c < 0x20U) return NO;
    }
    return YES;
}

/* W2P6-08: tar and unzip take the member operand as a MATCH operand: a directory name matches everything beneath it, a duplicated
 * name emits every copy, and a symlink or other non-regular member emits nothing with exit status 0.  Before an operand is trusted as
 * ONE regular member, the whole listing must contain exactly one entry of exactly that name, nothing beneath it, and (verbose listing)
 * a regular-file type for it.  Returns nil when the listing proves the operand is one listed member, else the refusal status. */
static NSString *PCStaticArchiveExactMemberListingRefusal(NSArray *entries, NSString *member, BOOL listingComplete)
{
    NSEnumerator *enumerator;
    NSDictionary *entry;
    NSString *directoryPrefix = [member stringByAppendingString:@"/"];
    NSUInteger matches = 0U;
    BOOL beneath = NO;
    if (!listingComplete) return @"ARCHIVE_MEMBER_LISTING_INCOMPLETE_UNSUPPORTED_SAFE";
    enumerator = [entries objectEnumerator];
    while ((entry = [enumerator nextObject]) != nil) {
        NSString *name = [entry objectForKey:@"name"];
        if (![name isKindOfClass:[NSString class]]) continue;
        if ([name isEqualToString:member]) matches++;
        else if ([name hasPrefix:directoryPrefix]) beneath = YES;
    }
    if (beneath) return @"ARCHIVE_MEMBER_IS_DIRECTORY_UNSUPPORTED_SAFE";
    if (matches > 1U) return @"ARCHIVE_MEMBER_NAME_AMBIGUOUS_UNSUPPORTED_SAFE";
    if (matches == 0U) return @"ARCHIVE_MEMBER_NOT_A_LISTED_MEMBER_SAFE";
    return nil;
}

/* The verbose listing line for a member begins with a permission string whose first character is the type ('-' regular, 'd', 'l', 'h'...)
 * and ends with the member name (tar adds " -> target" for a symlink).  Exactly one line must name the member and it must be '-'. */
static BOOL PCStaticArchiveVerboseListingSaysRegular(NSArray *lines, NSString *member)
{
    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line;
    NSString *tail = [@" " stringByAppendingString:member];
    NSString *linkMid = [tail stringByAppendingString:@" -> "];
    NSUInteger matches = 0U, regular = 0U;
    while ((line = [enumerator nextObject]) != nil) {
        unichar type;
        BOOL isLink;
        if ([line length] < 2U) continue;
        type = [line characterAtIndex:0];
        if (type != '-' && type != 'd' && type != 'l' && type != 'h' && type != 'c' && type != 'b' && type != 'p' && type != 's') continue;
        isLink = ([line rangeOfString:linkMid].location != NSNotFound);
        if (type == 'l' || type == 'h') {
            if (!isLink) continue;   /* a link line names the member only before " -> "; a link whose TARGET is the member does not match */
        } else if (!isLink && ![line hasSuffix:tail]) continue;
        matches++;
        if (type == '-' && !isLink) regular++;
    }
    return (matches == 1U && regular == 1U);
}

static NSString *PCStaticArchiveFormat(NSString *path, NSData *prefix)
{
    const unsigned char *bytes = (const unsigned char *)[prefix bytes];
    NSUInteger length = [prefix length];
    NSString *lower = [path lowercaseString];
    if (length >= 8U && memcmp(bytes, "!<arch>\n", 8U) == 0) return @"BSD_AR";
    if (length >= 4U && memcmp(bytes, "xar!", 4U) == 0) return @"XAR";
    if (length >= 4U && bytes[0] == 'P' && bytes[1] == 'K' &&
        ((bytes[2] == 3U && bytes[3] == 4U) || (bytes[2] == 5U && bytes[3] == 6U) || (bytes[2] == 7U && bytes[3] == 8U))) return @"ZIP";
    if (length >= 262U && memcmp(bytes + 257U, "ustar", 5U) == 0) return @"TAR";
    if ([lower hasSuffix:@".tar"] || [lower hasSuffix:@".tgz"] || [lower hasSuffix:@".tar.gz"] ||
        [lower hasSuffix:@".tar.bz2"] || [lower hasSuffix:@".tbz"] || [lower hasSuffix:@".tbz2"]) return @"TAR";
    if ([lower hasSuffix:@".zip"]) return @"ZIP";
    if ([lower hasSuffix:@".xar"] || [lower hasSuffix:@".pkg"]) return @"XAR";
    return @"UNKNOWN";
}

@implementation PCBinaryLabStaticEvidenceManager

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
    return self;
}

- (void)dealloc
{
    [_workspaceRoot release];
    [super dealloc];
}

static PCPPCProcessorClass PCStaticCPUClass(NSString *name)
{
    NSString *upper = ([name isKindOfClass:[NSString class]] ? [name uppercaseString] : @"");
    if ([upper isEqualToString:@"G4"] || [upper isEqualToString:@"PPC_G4"]) return PC_PPC_CPU_G4;
    if ([upper isEqualToString:@"G5"] || [upper isEqualToString:@"970"] || [upper isEqualToString:@"PPC_970"]) return PC_PPC_CPU_970;
    return PC_PPC_CPU_GENERIC;
}

/* B-07 / L-4: an unrecognised cpu_class used to map to GENERIC without a word, so a typo ("G3", "G 5") silently changed which
 * instructions count as supported.  The documented labels are GENERIC, G4 and G5/970; anything else is a model argument error. */
static BOOL PCStaticCPUClassRecognised(NSString *name)
{
    NSString *upper = ([name isKindOfClass:[NSString class]] ? [name uppercaseString] : @"");
    return ([upper isEqualToString:@"GENERIC"] || [upper isEqualToString:@"PPC_GENERIC"] ||
            [upper isEqualToString:@"G4"] || [upper isEqualToString:@"PPC_G4"] ||
            [upper isEqualToString:@"G5"] || [upper isEqualToString:@"970"] || [upper isEqualToString:@"PPC_970"]);
}

/* R2 F-READ: an exact, non-empty range of at most 4 MiB through the shared reader (a longer range is OVER_LIMIT, an empty one RANGE). */
static NSData *PCStaticReadRangeFailure(NSString *path, unsigned long long offset, unsigned int length, pc_bfr_failure *failure)
{
    if (length == 0U) { if (failure != NULL) *failure = PC_BFR_RANGE; return nil; }
    return PCBFRReadData(path, offset, (unsigned long long)length, 4ULL * 1024ULL * 1024ULL, NO, NULL, NULL, failure);
}


static PCPPCInstruction *PCStaticDecodePPCWords(NSData *data, unsigned int *countOut)
{
    if (countOut != NULL) *countOut = 0U;
    if (data == nil || ([data length] % 4U) != 0U || [data length] == 0U) return NULL;
    unsigned int count = (unsigned int)([data length] / 4U);
    PCPPCInstruction *words = (PCPPCInstruction *)calloc(count, sizeof(PCPPCInstruction));
    if (words == NULL) return NULL;
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    unsigned int i;
    for (i = 0U; i < count; i++) words[i] = (PCPPCInstruction)PCTargetReadBE32(bytes + (i * 4U));
    if (countOut != NULL) *countOut = count;
    return words;
}

- (NSDictionary *)comparePPCCodeSemanticsLeftPath:(NSString *)leftPath
                                  leftOffset:(unsigned long long)leftOffset
                                  leftLength:(unsigned int)leftLength
                                   rightPath:(NSString *)rightPath
                                 rightOffset:(unsigned long long)rightOffset
                                 rightLength:(unsigned int)rightLength
                                     cpuClass:(NSString *)cpuClass
{
    if ((leftLength % 4U) != 0U || (rightLength % 4U) != 0U || leftLength == 0U || rightLength == 0U)
        return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"PPC semantic ranges must be non-empty and 4-byte aligned.");
    if (!PCStaticCPUClassRecognised(cpuClass))
        return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"cpu_class must be GENERIC, G4 or G5/970; an unrecognised label is not silently treated as GENERIC.");
    pc_bfr_failure leftFailure = PC_BFR_OK, rightFailure = PC_BFR_OK;
    NSData *leftData = PCStaticReadRangeFailure(leftPath, leftOffset, leftLength, &leftFailure);
    if (leftData == nil) return PCStaticReadFailureRefusal(leftFailure, leftPath, @"Could not read the complete bounded PPC code ranges.");   /* R2 F-READ */
    NSData *rightData = PCStaticReadRangeFailure(rightPath, rightOffset, rightLength, &rightFailure);
    if (rightData == nil) return PCStaticReadFailureRefusal(rightFailure, rightPath, @"Could not read the complete bounded PPC code ranges.");
    unsigned int leftCount = 0U, rightCount = 0U;
    /* R2: both ranges are read, non-empty and 4-byte aligned here, so a NULL decode is only calloc failing: Pantheon's fault, never the model's input. */
    PCPPCInstruction *left = PCStaticDecodePPCWords(leftData, &leftCount);
    PCPPCInstruction *right = PCStaticDecodePPCWords(rightData, &rightCount);
    if (left == NULL || right == NULL) { if (left != NULL) free(left); if (right != NULL) free(right); return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCStaticStage(@"comparePPCCodeSemanticsLeftPath"), @"Could not allocate PPC instruction buffers."); }
    PCPPCSemanticComparison c = PCPPCCompareInstructionSequences(left, leftCount, right, rightCount, PCStaticCPUClass(cpuClass));
    NSDictionary *correspondenceCase = [NSDictionary dictionaryWithObjectsAndKeys:
        @"CORRESPONDENCE_CASE",@"recordType",
        [NSArray arrayWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"PPC_INSTRUCTION_SEMANTICS",@"component",@"CLAIM_CAPABLE",@"authority",[NSNumber numberWithUnsignedInt:c.exactSemanticClassMatches],@"matchingUnits",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"ORDERING_AND_ATOMIC_SEMANTICS",@"component",@"CLAIM_CAPABLE",@"authority",[NSNumber numberWithBool:(c.criticalOrderingDifference || c.atomicProtocolDifference)],@"contradictionObserved",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"LAYOUT_ADJACENCY",@"component",@"SEARCH_PRIORITY_ONLY",@"authority",@"NOT_EVALUATED_BY_THIS_TOOL",@"state",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"DEBUG_SYMBOL_STRING_RUNTIME_ANCHORS",@"component",@"CORROBORATING",@"authority",@"REQUIRES_INDEPENDENT_EVIDENCE",@"state",nil],nil],@"components",
        [NSNumber numberWithBool:NO],@"implementationIdentityEstablished",
        [NSNumber numberWithBool:NO],@"concurrencyCorrespondenceEstablished",
        @"No evidence-count arithmetic promotes this case; the claim type validator decides authority.",@"validatorPolicy",nil];
    free(left); free(right);
    return PCStaticOK(@"binary_lab_compare_ppc_code_semantics", [NSDictionary dictionaryWithObjectsAndKeys:
        leftPath,@"leftPath",rightPath,@"rightPath",[NSNumber numberWithUnsignedInt:c.leftInstructionCount],@"leftInstructionCount",
        [NSNumber numberWithUnsignedInt:c.rightInstructionCount],@"rightInstructionCount",[NSNumber numberWithUnsignedInt:c.comparableInstructionCount],@"comparableInstructionCount",
        [NSNumber numberWithUnsignedInt:c.exactSemanticClassMatches],@"exactSemanticClassMatches",
        [NSNumber numberWithUnsignedInt:c.discriminatingSemanticClassMatches],@"discriminatingSemanticClassMatches",
        @"exactSemanticClassMatches includes unclassified OTHER/OTHER pairs; discriminatingSemanticClassMatches excludes them.",@"matchCountSemantics",[NSNumber numberWithUnsignedInt:c.discriminatingSignalCount],@"discriminatingSignalCount",
        [NSNumber numberWithBool:c.criticalOrderingDifference],@"criticalOrderingDifference",[NSNumber numberWithBool:c.atomicProtocolDifference],@"atomicProtocolDifference",
        [NSNumber numberWithBool:c.memorySemanticDifference],@"memorySemanticDifference",[NSNumber numberWithBool:c.conditionSemanticDifference],@"conditionSemanticDifference",
        [NSNumber numberWithBool:c.byteOrderSemanticDifference],@"byteOrderSemanticDifference",
        [NSNumber numberWithBool:c.lowInformationRegion],@"lowInformationRegion",[NSNumber numberWithUnsignedInt:c.unsupportedCount],@"unsupportedCount",
        [NSNumber numberWithBool:c.complete],@"complete",@"NO_MASTER_SCORE",@"confidencePolicy",
        @"Semantic correspondence does not establish concurrency correspondence.",@"concurrencyInvariant",
        @"Strings/CFStrings, relocations, debug identity and runtime participation remain independent Correspondence Case components.",@"attributionBoundary",correspondenceCase,@"correspondenceCase",nil]);
}

- (NSDictionary *)reconstructPPCCallGraphAtPath:(NSString *)absolutePath
                                          offset:(unsigned long long)offset
                                          length:(unsigned int)length
                                     baseAddress:(unsigned int)baseAddress
                                        cpuClass:(NSString *)cpuClass
                                        maxEdges:(unsigned int)maxEdges
{
    if ((length % 4U) != 0U || length == 0U || maxEdges == 0U || maxEdges > 4096U)
        return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"PPC call-graph range must be non-empty/aligned and max_edges must be 1-4096.");
    if (!PCStaticCPUClassRecognised(cpuClass))
        return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"cpu_class must be GENERIC, G4 or G5/970; an unrecognised label is not silently treated as GENERIC.");
    if ((unsigned long long)baseAddress + (unsigned long long)length > 0x100000000ULL)
        return PCStaticModelRefusal(@"PPC_ADDRESS_DOMAIN_OVERFLOW", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"base_address + length crosses the 32-bit PPC target address space; addresses would wrap.");
    pc_bfr_failure readFailure = PC_BFR_OK;
    NSData *data = PCStaticReadRangeFailure(absolutePath, offset, length, &readFailure);
    if (data == nil) return PCStaticReadFailureRefusal(readFailure, absolutePath, @"Could not read the bounded PPC call-graph range.");   /* R2 F-READ */
    unsigned int wordCount = 0U;
    PCPPCInstruction *words = PCStaticDecodePPCWords(data, &wordCount);   /* read, non-empty and aligned: NULL is only calloc failing (HOST) */
    if (words == NULL) return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCStaticStage(@"reconstructPPCCallGraphAtPath"), @"Could not allocate PPC instruction buffers.");
    PCPPCGraphEdge *edges = (PCPPCGraphEdge *)calloc(maxEdges + 1U, sizeof(PCPPCGraphEdge));
    if (edges == NULL) { free(words); return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCStaticStage(@"reconstructPPCCallGraphAtPath"), @"Could not allocate bounded call-graph storage."); }
    int graphAllocationFailed = 0;   /* W3G5-05: the island table is a calloc; its failure is Pantheon's (HOST), never a short or spurious graph */
    unsigned int edgeCount = PCPPCBuildCallGraphChecked(words, wordCount, baseAddress, edges, maxEdges + 1U, PCStaticCPUClass(cpuClass), &graphAllocationFailed);
    if (graphAllocationFailed) { free(edges); free(words); return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCStaticStage(@"reconstructPPCCallGraphAtPath"), @"Could not allocate the branch-island table for the call graph."); }
    BOOL truncated = (edgeCount > maxEdges);
    if (truncated) edgeCount = maxEdges;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:edgeCount];
    unsigned int i;
    for (i = 0U; i < edgeCount; i++) {
        NSString *kind = (edges[i].kind == PC_PPC_EDGE_DIRECT_CALL ? @"DIRECT_CALL" :
                          (edges[i].kind == PC_PPC_EDGE_TAIL_CALL ? @"BRANCH_TAIL_CALL_CANDIDATE" :
                          (edges[i].kind == PC_PPC_EDGE_BRANCH_ISLAND_RESOLVED ? @"BRANCH_ISLAND_RESOLVED" : @"UNRESOLVED_INDIRECT")));
        [out addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedLong:edges[i].sourceAddress],@"sourceAddress",[NSNumber numberWithUnsignedLong:edges[i].targetAddress],@"targetAddress",kind,@"kind",nil]];
    }
    free(edges); free(words);
    return PCStaticOK(@"binary_lab_reconstruct_ppc_call_graph", [NSDictionary dictionaryWithObjectsAndKeys:
        absolutePath,@"path",[NSNumber numberWithUnsignedInt:wordCount],@"instructionCount",out,@"edges",
        [NSNumber numberWithBool:!truncated],@"complete",[NSNumber numberWithBool:truncated],@"truncated",
        @"A measured link-to-next plus mflr is not emitted as a call; nonlink branches are tail-call candidates, and indirect dispatch remains unresolved unless independent relocation/stub/runtime evidence identifies it.",@"normalizationRule",nil]);
}

- (NSDictionary *)inspectDebugMaterialAtAbsolutePath:(NSString *)absolutePath maxBytes:(unsigned long)maxBytes
{
    struct stat st;
    NSString *path;
    NSData *data;
    NSDictionary *macho;
    BOOL truncated = NO;
    if (![absolutePath isKindOfClass:[NSString class]] || [absolutePath length] == 0U) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"absolute_path is required.");
    path = [absolutePath stringByStandardizingPath];
    if (lstat((const char *)[path fileSystemRepresentation], &st) != 0) return PCStaticReadFailureRefusal(pc_bfr_failure_for_lstat_errno(errno), path, @"Debug-material path does not exist.");   /* R2 F-READ: lstat errno split */
    if (S_ISDIR(st.st_mode)) {
        NSMutableArray *interesting=[NSMutableArray array], *pending=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"",@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_ino],@"ino",nil]];
        unsigned int scanned=0U, maxEntries=5000U, unreadable=0U;
        NSTimeInterval started=[NSDate timeIntervalSinceReferenceDate]; BOOL limitHit=NO;
        while ([pending count]>0U && !limitHit) {
            NSDictionary *bound=[[[pending lastObject] retain] autorelease]; [pending removeLastObject];
            NSString *directory=[bound objectForKey:@"path"], *fullDirectory=([directory length] ? [path stringByAppendingPathComponent:directory] : path);
            struct stat before, opened, after; DIR *dir; struct dirent *entry;
            if (lstat([fullDirectory fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode) || (unsigned long long)before.st_dev!=[[bound objectForKey:@"dev"] unsignedLongLongValue] || (unsigned long long)before.st_ino!=[[bound objectForKey:@"ino"] unsignedLongLongValue]) { unreadable++; continue; }
            dir=opendir([fullDirectory fileSystemRepresentation]); if (dir==NULL) { unreadable++; continue; }
            if (fstat(dirfd(dir),&opened)!=0 || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino || !S_ISDIR(opened.st_mode)) { closedir(dir); unreadable++; continue; }
            NSMutableArray *names=[NSMutableArray array]; BOOL failed=NO;
            while ((errno=0,entry=readdir(dir))!=NULL) {
                if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
                if ([names count]>=maxEntries-scanned || ([NSDate timeIntervalSinceReferenceDate]-started)>=30.0) { limitHit=YES; break; }
                NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
                if (name==nil) { failed=YES; break; } [names addObject:name];
            }
            if (errno!=0 || fstat(dirfd(dir),&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) failed=YES;
            if (closedir(dir)!=0) failed=YES;
            if (failed) unreadable++;
            [names sortUsingSelector:@selector(compare:)];
            NSUInteger priorInteresting=[interesting count], priorPending=[pending count];
            for (NSString *name in names) {
                if (scanned>=maxEntries || ([NSDate timeIntervalSinceReferenceDate]-started)>=30.0) { limitHit=YES; break; }
                NSString *relative=([directory length] ? [directory stringByAppendingPathComponent:name] : name), *full=[path stringByAppendingPathComponent:relative];
                struct stat child; scanned++;
                if (lstat([full fileSystemRepresentation],&child)!=0) { unreadable++; continue; }
                if (S_ISLNK(child.st_mode)) continue;
                if (S_ISDIR(child.st_mode)) [pending addObject:[NSDictionary dictionaryWithObjectsAndKeys:relative,@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)child.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)child.st_ino],@"ino",nil]];
                if ([relative hasSuffix:@".dSYM"] || [relative hasSuffix:@".framework"])
                    [interesting addObject:[NSDictionary dictionaryWithObjectsAndKeys:relative,@"path",@"DEBUG_BUNDLE_CANDIDATE",@"classification",nil]];
                else if (S_ISREG(child.st_mode) && ([relative hasSuffix:@".o"] || [relative hasSuffix:@".a"] || [relative hasSuffix:@".dylib"] || [relative hasSuffix:@".debug"]))
                    [interesting addObject:[NSDictionary dictionaryWithObjectsAndKeys:relative,@"path",@"DEBUG_BINARY_CANDIDATE",@"classification",nil]];
            }
            if (lstat([fullDirectory fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) {
                unreadable++;
                [interesting removeObjectsInRange:NSMakeRange(priorInteresting,[interesting count]-priorInteresting)];
                [pending removeObjectsInRange:NSMakeRange(priorPending,[pending count]-priorPending)];
            }
        }
        return PCStaticOK(@"binary_lab_inspect_debug_material",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"DIRECTORY_DEBUG_MATERIAL",@"kind",
             @"DEBUG_DIRECTORY_RECURSIVE_BOUNDED",@"scanPolicy",interesting,@"interestingEntries",
             [NSNumber numberWithUnsignedInt:scanned],@"scannedEntries",[NSNumber numberWithUnsignedInt:maxEntries],@"maximumEntries",
             [NSNumber numberWithUnsignedInt:unreadable],@"unreadableEntryCount",
             [NSNumber numberWithBool:(!limitHit && unreadable == 0U)],@"complete",[NSNumber numberWithBool:limitHit],@"truncated",
             (limitHit?@"DIRECTORY_SCAN_LIMIT":@""),@"resourceLimitHit",nil]);
    }
    if (!S_ISREG(st.st_mode)) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Debug-material inspection accepts a regular file or directory.");
    if (maxBytes == 0UL) maxBytes = 64UL * 1024UL * 1024UL;
    {
        pc_bfr_failure readFailure = PC_BFR_OK;
        data = PCStaticReadBoundedFileFailure(path, maxBytes, &truncated, &readFailure);
        if (data == nil) return PCStaticReadFailureRefusal(readFailure, path, @"Could not read debug material.");   /* R2 F-READ */
    }
    if (truncated)
        return PCStaticOK(@"binary_lab_inspect_debug_material",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",[NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithBool:YES],@"truncated",@"RESOURCE_LIMIT_FILE_TOO_LARGE",@"resourceLimitHit",nil]);
    if ([data length] >= 8U && memcmp([data bytes], "!<arch>\n", 8U) == 0)
        return PCStaticOK(@"binary_lab_inspect_debug_material",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"BSD_AR_ARCHIVE",@"kind",[NSNumber numberWithBool:YES],@"archiveSymbolTableCandidate",[NSNumber numberWithBool:YES],@"complete",nil]);
    NSDictionary *pef=PCPharosInspectPEF(data);
    if (pef!=nil)
        return PCStaticOK(@"binary_lab_inspect_debug_material",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"PEF",@"kind",pef,@"pef",
             [NSNumber numberWithBool:YES],@"complete",[NSNumber numberWithBool:NO],@"truncated",nil]);
    macho = PCInspectMachOData(data);
    return PCStaticOK(@"binary_lab_inspect_debug_material",
        [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",macho,@"machO",@"UUID_BUILD_IDENTITY_COMPONENT",@"uuidAuthority",[NSNumber numberWithBool:YES],@"complete",[NSNumber numberWithBool:NO],@"truncated",nil]);
}

- (NSString *)prepareOwnedWorkspaceDirectoryForRelativePath:(NSString *)relative workspaceMutated:(BOOL *)workspaceMutated
{
    NSString *resolvedRoot;
    NSString *standardRoot;
    NSString *standardCandidate;
    NSString *rootPrefix;
    NSArray *components;
    NSEnumerator *enumerator;
    NSString *component;
    NSString *current;
    struct stat rootStat;

    if (workspaceMutated != NULL) *workspaceMutated = NO;
    if (![relative isKindOfClass:[NSString class]] || [relative isAbsolutePath]) return nil;
    standardRoot = [_workspaceRoot stringByStandardizingPath];
    resolvedRoot = [[standardRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([resolvedRoot length] == 0U || stat([resolvedRoot fileSystemRepresentation], &rootStat) != 0 || !S_ISDIR(rootStat.st_mode)) return nil;
    if ([relative length] == 0U) return resolvedRoot;

    standardCandidate = [[standardRoot stringByAppendingPathComponent:relative] stringByStandardizingPath];
    rootPrefix = [standardRoot hasSuffix:@"/"] ? standardRoot : [standardRoot stringByAppendingString:@"/"];
    if (![standardCandidate hasPrefix:rootPrefix]) return nil;

    components = [relative pathComponents];
    enumerator = [components objectEnumerator];
    current = resolvedRoot;
    while ((component = [enumerator nextObject]) != nil) {
        NSString *next;
        NSString *resolvedNext;
        NSString *resolvedPrefix;
        struct stat leafStat;
        BOOL created = NO;
        BOOL directory = NO;

        if ([component length] == 0U || [component isEqualToString:@"."] || [component isEqualToString:@".."] || [component isEqualToString:@"/"]) return nil;
        next = [[current stringByAppendingPathComponent:component] stringByStandardizingPath];
        if (lstat([next fileSystemRepresentation], &leafStat) != 0) {
            if (errno != ENOENT) return nil;
            if (![[NSFileManager defaultManager] createDirectoryAtPath:next attributes:nil]) return nil;
            created = YES;
            if (workspaceMutated != NULL) *workspaceMutated = YES;
            if (lstat([next fileSystemRepresentation], &leafStat) != 0 || !S_ISDIR(leafStat.st_mode)) return nil;
        } else if (!S_ISDIR(leafStat.st_mode) && !S_ISLNK(leafStat.st_mode)) {
            return nil;
        }

        resolvedNext = [[next stringByResolvingSymlinksInPath] stringByStandardizingPath];
        resolvedPrefix = [resolvedRoot hasSuffix:@"/"] ? resolvedRoot : [resolvedRoot stringByAppendingString:@"/"];
        if (![resolvedNext hasPrefix:resolvedPrefix]) return nil;
        if (![[NSFileManager defaultManager] fileExistsAtPath:resolvedNext isDirectory:&directory] || !directory) return nil;
        if (created && lstat([resolvedNext fileSystemRepresentation], &leafStat) != 0) return nil;
        current = resolvedNext;
    }
    return current;
}

- (NSString *)safeWorkspaceDestinationForRelativePath:(NSString *)relative workspaceMutated:(BOOL *)workspaceMutated
{
    NSString *standardRoot;
    NSString *standardCandidate;
    NSString *rootPrefix;
    NSString *leaf;
    NSString *parentRelative;
    NSString *resolvedParent;
    NSArray *components;
    NSEnumerator *enumerator;
    NSString *component;

    if (workspaceMutated != NULL) *workspaceMutated = NO;
    if (![relative isKindOfClass:[NSString class]] || [relative length] == 0U || [relative isAbsolutePath]) return nil;
    components = [relative pathComponents];
    enumerator = [components objectEnumerator];
    while ((component = [enumerator nextObject]) != nil) {
        if ([component length] == 0U || [component isEqualToString:@"."] || [component isEqualToString:@".."] || [component isEqualToString:@"/"]) return nil;
    }
    standardRoot = [_workspaceRoot stringByStandardizingPath];
    standardCandidate = [[standardRoot stringByAppendingPathComponent:relative] stringByStandardizingPath];
    rootPrefix = [standardRoot hasSuffix:@"/"] ? standardRoot : [standardRoot stringByAppendingString:@"/"];
    if (![standardCandidate hasPrefix:rootPrefix]) return nil;

    leaf = [relative lastPathComponent];
    if ([leaf length] == 0U || [leaf isEqualToString:@"."] || [leaf isEqualToString:@".."]) return nil;
    parentRelative = [relative stringByDeletingLastPathComponent];
    if ([parentRelative isEqualToString:@"."]) parentRelative = @"";
    resolvedParent = [self prepareOwnedWorkspaceDirectoryForRelativePath:parentRelative workspaceMutated:workspaceMutated];
    if (resolvedParent == nil) return nil;
    return [[resolvedParent stringByAppendingPathComponent:leaf] stringByStandardizingPath];
}


- (NSDictionary *)runArchiveTool:(NSString *)executable
                       arguments:(NSArray *)arguments
                    standardOut:(NSString *)stdoutPath
                    standardErr:(NSString *)stderrPath
                 maximumOutput:(unsigned long)maximumOutput
                 limitExceeded:(BOOL *)limitExceeded
{
    NSMutableArray *argvStrings = [NSMutableArray arrayWithObject:executable];
    char **argv;
    char *envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
    PCBinaryLabProcessLimits limits;
    PCBinaryLabProcessResult processResult;
    if (limitExceeded != NULL) *limitExceeded = NO;
    if (arguments != nil) [argvStrings addObjectsFromArray:arguments];
    argv = PCStaticStringArrayCreate(argvStrings);
    if (argv == NULL) return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCStaticStage(@"runArchiveTool"), @"Could not allocate archive-tool arguments.");
    PCBinaryLabProcessLimitsDefault(&limits);
    /* Archive inspection is scientific work, not an elapsed- or CPU-time budget. */
    limits.wallClockSeconds = 0U;
    limits.cpuSeconds = 0U;
    limits.dataBytes = 256UL * 1024UL * 1024UL;
    limits.stackBytes = 8UL * 1024UL * 1024UL;
    limits.outputBytes = (maximumOutput > 0UL ? maximumOutput : 8UL * 1024UL * 1024UL);
    limits.maxOpenFiles = 24U;
    limits.maxProcesses = 2U;
    processResult = PCBinaryLabRunProcess([executable fileSystemRepresentation], argv, envp,
                                           [_workspaceRoot fileSystemRepresentation],
                                           [stdoutPath fileSystemRepresentation],
                                           [stderrPath fileSystemRepresentation], &limits);
    PCStaticStringArrayFree(argv);
    if (limitExceeded != NULL) *limitExceeded = processResult.outputLimitExceeded ? YES : NO;
    return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:processResult.launched],@"launched",
            [NSNumber numberWithInt:processResult.exitStatus],@"exitStatus",
            [NSNumber numberWithBool:processResult.timedOut],@"timedOut",
            [NSNumber numberWithBool:processResult.limitSetupFailed],@"limitSetupFailed",
            [NSNumber numberWithBool:(processResult.processGroupResidual ? YES : NO)],@"processGroupResidual",
            [NSNumber numberWithBool:(processResult.captureComplete ? YES : NO)],@"captureComplete",nil];
}

- (NSArray *)archiveEntriesFromListingData:(NSData *)listing
                                maxEntries:(unsigned int)maxEntries
                                  complete:(BOOL *)complete
{
    NSString *text = [[[NSString alloc] initWithData:listing encoding:NSUTF8StringEncoding] autorelease];
    NSMutableArray *entries = [NSMutableArray array];
    NSArray *lines;
    NSEnumerator *enumerator;
    NSString *line;
    if (complete != NULL) *complete = YES;
    if (text == nil) text = [[[NSString alloc] initWithData:listing encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text == nil) { if (complete != NULL) *complete = NO; return entries; }
    lines = [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    enumerator = [lines objectEnumerator];
    while ((line = [enumerator nextObject]) != nil) {
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSString *classification;
        if ([trimmed length] == 0U) continue;
        if ([entries count] >= maxEntries) { if (complete != NULL) *complete = NO; break; }
        classification = (([trimmed rangeOfString:@"preinstall" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                           [trimmed rangeOfString:@"postinstall" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                           [trimmed rangeOfString:@"/Scripts/" options:NSCaseInsensitiveSearch].location != NSNotFound) ?
                          @"PACKAGE_SCRIPT_INERT" : @"ARCHIVE_MEMBER");
        [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:trimmed,@"name",classification,@"classification",nil]];
    }
    return entries;
}

/* Return 1 for measured captures, 0 for unavailable, -1 for a measured cap excess. */
static int PCStaticChargeArchiveCapture(NSString *out, NSString *err, unsigned long limit, unsigned long *remaining)
{
    struct stat a, b;
    unsigned long long used;
    if (lstat([out fileSystemRepresentation], &a) != 0 || lstat([err fileSystemRepresentation], &b) != 0 ||
        !S_ISREG(a.st_mode) || !S_ISREG(b.st_mode) || a.st_size < 0 || b.st_size < 0) return 0;
    used = (unsigned long long)a.st_size + (unsigned long long)b.st_size;
    if (used > *remaining) { *remaining = 0UL; return -1; }
    *remaining -= (unsigned long)used;
    return used > limit ? -1 : 1;
}

/* W2P6-08: fixed-argv verbose listing (tar -tvf / unzip -Z) read only to classify the one named member; no member bytes are extracted. */
- (BOOL)archiveMemberIsRegularAtPath:(NSString *)path
                              format:(NSString *)format
                         exactMember:(NSString *)exactMember
                          executable:(NSString *)executable
                             scratch:(NSString *)scratch
                               token:(NSString *)token
                           remaining:(unsigned long *)remaining
                       totalLimitHit:(BOOL *)totalLimitHit
{
    NSString *verbosePath = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".vlist"]];
    NSString *verboseErr = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".vlist.err"]];
    NSArray *arguments;
    NSDictionary *process;
    BOOL truncated = NO;
    NSData *listing;
    NSString *text;
    unsigned long limit = (*remaining < 8UL * 1024UL * 1024UL ? *remaining : 8UL * 1024UL * 1024UL);
    BOOL outputLimited = NO; int charge; BOOL totalBound = (limit == *remaining);
    if (limit == 0UL) { *totalLimitHit = YES; return NO; }
    if ([format isEqualToString:@"ZIP"]) arguments = [NSArray arrayWithObjects:@"-Z",path,nil];
    else arguments = [NSArray arrayWithObjects:@"-tvf",path,nil];
    process = [self runArchiveTool:executable arguments:arguments standardOut:verbosePath standardErr:verboseErr maximumOutput:limit limitExceeded:&outputLimited];
    charge = PCStaticChargeArchiveCapture(verbosePath, verboseErr, limit, remaining);
    if ((charge < 0 || outputLimited) && (totalBound || *remaining == 0UL)) *totalLimitHit = YES;
    if (charge != 1 || outputLimited) return NO;
    if (![[process objectForKey:@"launched"] boolValue] || [[process objectForKey:@"exitStatus"] intValue] != 0 ||
        ![[process objectForKey:@"captureComplete"] boolValue]) return NO;
    listing = PCStaticReadBoundedFile(verbosePath, limit, &truncated);
    if (listing == nil || truncated) return NO;
    text = [[[NSString alloc] initWithData:listing encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:listing encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text == nil) return NO;
    return PCStaticArchiveVerboseListingSaysRegular([text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]], exactMember);
}

- (NSDictionary *)inspectExternalArchiveAtPath:(NSString *)path
                                        format:(NSString *)format
                                   exactMember:(NSString *)exactMember
                      destinationRelativePath:(NSString *)destinationRelativePath
                            maximumTotalBytes:(unsigned long)maximumTotalBytes
                           maximumMemberBytes:(unsigned long)maximumMemberBytes
                                  maxEntries:(unsigned int)maxEntries
{
    /* ArchiveScratch is Binary Lab's internal evidence workspace. Its
       housekeeping is not source/workspace mutation for rebuild truth. */
    NSString *scratch = [self prepareOwnedWorkspaceDirectoryForRelativePath:@"BinaryLabEvidence/ArchiveScratch" workspaceMutated:NULL];
    NSString *token = [NSString stringWithFormat:@"archive-%d-%.0f", (int)getpid(), [NSDate timeIntervalSinceReferenceDate] * 1000.0];
    NSString *listingPath;
    NSString *stderrPath;
    NSString *executable = nil;
    NSArray *arguments = nil;
    NSString *policy = @"";
    NSDictionary *process;
    BOOL listingTruncated = NO;
    BOOL totalLimitHit = NO, outputLimited = NO;
    int captureStatus;
    unsigned long remaining = maximumTotalBytes;
    unsigned long listingLimit = (remaining < 8UL * 1024UL * 1024UL ? remaining : 8UL * 1024UL * 1024UL);
    BOOL entriesComplete = YES;
    NSData *listing;
    NSArray *entries;
    BOOL materialized = NO;
    BOOL workspaceMutated = NO;
    NSString *materializedPath = @"";
    NSString *materializedSHA256 = @"";
    NSString *materializationStatus = @"INVENTORY_ONLY";
    if (scratch == nil) return PCStaticHostFault(@"STATIC_EVIDENCE_HOST_OPERATION_FAILED", @"ARCHIVE_SCRATCH_DIRECTORY_CONTAINED_HOLDS", PCStaticStage(@"inspectExternalArchiveAtPath"), @"Archive scratch directory is not safely contained beneath the workspace root.");
    listingPath = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".list"]];
    stderrPath = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".err"]];

    if ([format isEqualToString:@"XAR"] && [[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/bin/xar"]) {
        executable = @"/usr/bin/xar";
        arguments = [NSArray arrayWithObjects:@"-tf",path,nil];
        policy = @"XAR_LIST_ONLY_FIXED_ARGV";
    } else if ([format isEqualToString:@"ZIP"] && [[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/bin/unzip"]) {
        executable = @"/usr/bin/unzip";
        arguments = [NSArray arrayWithObjects:@"-Z1",path,nil];
        policy = @"ZIP_STREAM_EXACT_MEMBER";
    } else if ([format isEqualToString:@"TAR"] && [[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/bin/tar"]) {
        executable = @"/usr/bin/tar";
        arguments = [NSArray arrayWithObjects:@"-tf",path,nil];
        policy = @"TAR_STREAM_EXACT_MEMBER";
    } else {
        return PCStaticOK(@"binary_lab_inspect_archive_package",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",format,@"format",@"ARCHIVE_TOOL_UNAVAILABLE",@"parserWarning",
             [NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithBool:NO],@"truncated",[NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",nil]);
    }

    process = [self runArchiveTool:executable arguments:arguments standardOut:listingPath standardErr:stderrPath maximumOutput:listingLimit limitExceeded:&outputLimited];
    captureStatus = PCStaticChargeArchiveCapture(listingPath, stderrPath, listingLimit, &remaining);
    if ((captureStatus < 0 || outputLimited) && (listingLimit == maximumTotalBytes || remaining == 0UL)) totalLimitHit = YES;
    if (![[process objectForKey:@"launched"] boolValue] || ([[process objectForKey:@"exitStatus"] intValue] != 0 && !outputLimited) || captureStatus == 0) {
        return PCStaticOK(@"binary_lab_inspect_archive_package",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",format,@"format",policy,@"archiveToolPolicy",process,@"process",
             (captureStatus == 0 ? @"ARCHIVE_CAPTURE_UNAVAILABLE" : @"ARCHIVE_LIST_FAILED_SAFE"),@"parserWarning",[NSNumber numberWithBool:NO],@"complete",
             [NSNumber numberWithBool:(captureStatus < 0 || outputLimited)],@"truncated",(totalLimitHit?@"ARCHIVE_TOTAL_SIZE_LIMIT":((captureStatus < 0 || outputLimited)?@"LISTING_OUTPUT_LIMIT":@"")),@"resourceLimitHit",
             [NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",nil]);
    }
    listing = captureStatus < 0 ? [NSData data] : PCStaticReadBoundedFile(listingPath, listingLimit, &listingTruncated);
    if (captureStatus < 0 || outputLimited) listingTruncated = YES;
    if (![[process objectForKey:@"captureComplete"] boolValue]) listingTruncated = YES;   /* W3G5-11: output cut at the capture limit is not a whole listing */
    /* W1-15-012: an unreadable listing is a failed measurement, never an empty, complete archive. */
    if (listing == nil) {
        return PCStaticOK(@"binary_lab_inspect_archive_package",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",format,@"format",policy,@"archiveToolPolicy",process,@"process",
             @"ARCHIVE_LISTING_READ_FAILED",@"parserWarning",[NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",nil]);
    }
    entries = captureStatus < 0 ? [NSArray array] : [self archiveEntriesFromListingData:listing maxEntries:maxEntries complete:&entriesComplete];

    if ([exactMember isKindOfClass:[NSString class]] && [exactMember length] > 0U) {
        if (!PCStaticSafeArchiveMemberName(exactMember)) {
            materializationStatus = @"ARCHIVE_MEMBER_PATH_TRAVERSAL_REJECTED";
        } else if (!PCStaticArchiveMemberIsLiteral(exactMember)) {
            materializationStatus = @"ARCHIVE_MEMBER_NAME_NOT_LITERAL_UNSUPPORTED_SAFE";
        } else if ([format isEqualToString:@"XAR"]) {
            materializationStatus = @"XAR_EXACT_MATERIALIZATION_UNSUPPORTED_SAFE";
        } else if (PCStaticArchiveExactMemberListingRefusal(entries, exactMember, (!listingTruncated && entriesComplete)) != nil) {
            materializationStatus = PCStaticArchiveExactMemberListingRefusal(entries, exactMember, (!listingTruncated && entriesComplete));   /* W2P6-08 */
        } else if (![self archiveMemberIsRegularAtPath:path format:format exactMember:exactMember executable:executable scratch:scratch token:token remaining:&remaining totalLimitHit:&totalLimitHit]) {
            materializationStatus = totalLimitHit ? @"ARCHIVE_TOTAL_SIZE_LIMIT" : @"ARCHIVE_MEMBER_NOT_VERIFIED_REGULAR_UNSUPPORTED_SAFE";
        } else if (remaining == 0UL) {
            totalLimitHit = YES; materializationStatus = @"ARCHIVE_TOTAL_SIZE_LIMIT";
        } else {
            NSString *memberOut = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".member"]];
            NSString *memberErr = [scratch stringByAppendingPathComponent:[token stringByAppendingString:@".member.err"]];
            NSArray *extractArgs;
            NSDictionary *extractProcess;
            BOOL memberTruncated = NO;
            NSData *memberData;
            unsigned long memberLimit = (maximumMemberBytes < remaining ? maximumMemberBytes : remaining);
            BOOL memberOutputLimited = NO, totalBound = (memberLimit == remaining); int memberCharge;
            if ([format isEqualToString:@"ZIP"])
                extractArgs = [NSArray arrayWithObjects:@"-p",path,exactMember,nil];
            else
                extractArgs = [NSArray arrayWithObjects:@"-xOf",path,exactMember,nil];
            extractProcess = [self runArchiveTool:executable arguments:extractArgs standardOut:memberOut standardErr:memberErr maximumOutput:memberLimit limitExceeded:&memberOutputLimited];
            memberCharge = PCStaticChargeArchiveCapture(memberOut, memberErr, memberLimit, &remaining);
            if ((memberCharge < 0 || memberOutputLimited) && (totalBound || remaining == 0UL)) totalLimitHit = YES;
            memberData = memberCharge != 1 || memberOutputLimited ? nil : PCStaticReadBoundedFile(memberOut, memberLimit, &memberTruncated);
            if (memberCharge < 0 || memberOutputLimited) memberTruncated = YES;
            /* A complete capture is required even when its measured size is within the cap. */
            if ([[extractProcess objectForKey:@"launched"] boolValue] && [[extractProcess objectForKey:@"captureComplete"] boolValue] && [[extractProcess objectForKey:@"exitStatus"] intValue] == 0 &&
                !memberTruncated && memberData != nil) {
                BOOL destinationPreparationMutated = NO;
                NSString *destination = [self safeWorkspaceDestinationForRelativePath:destinationRelativePath workspaceMutated:&destinationPreparationMutated];
                struct stat destinationStat;
                if (destinationPreparationMutated) workspaceMutated = YES;
                if (destination == nil) {
                    materializationStatus = @"DESTINATION_OUTSIDE_WORKSPACE_REJECTED";
                } else if (lstat([destination fileSystemRepresentation], &destinationStat) == 0) {
                    materializationStatus = @"DESTINATION_ALREADY_EXISTS_REFUSED";
                } else if (errno != ENOENT) {
                    materializationStatus = @"DESTINATION_WRITE_FAILED";
                } else {
                    BOOL fileWriteMutated = NO;
                    if (PCStaticWriteNewRegularFile(memberData, destination, &fileWriteMutated)) {
                        materialized = YES;
                        workspaceMutated = YES;
                        materializedPath = destination;
                        materializedSHA256 = PCStaticSHA256Data(memberData);
                        materializationStatus = @"EXACT_MEMBER_STREAMED_TO_REGULAR_WORKSPACE_FILE";
                    } else {
                        if (fileWriteMutated) workspaceMutated = YES;
                        materializationStatus = @"DESTINATION_WRITE_FAILED_OR_RACED";
                    }
                }
            } else if (memberTruncated) materializationStatus = totalLimitHit ? @"ARCHIVE_TOTAL_SIZE_LIMIT" : @"MEMBER_RESOURCE_LIMIT_HIT";
            else materializationStatus = @"EXACT_MEMBER_EXTRACTION_FAILED_SAFE";
        }
    }

    return PCStaticOKWithWorkspaceMutation(@"binary_lab_inspect_archive_package",
        [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",format,@"format",policy,@"archiveToolPolicy",entries,@"entries",
         [NSNumber numberWithBool:YES],@"packageScriptsInert",[NSNumber numberWithBool:materialized],@"materializedExactMember",
         materializedPath,@"materializedPath",materializedSHA256,@"materializedSHA256",materializationStatus,@"materializationStatus",
         [NSNumber numberWithBool:(!listingTruncated && entriesComplete)],@"complete",
         [NSNumber numberWithBool:(listingTruncated || !entriesComplete)],@"truncated",
         (totalLimitHit?@"ARCHIVE_TOTAL_SIZE_LIMIT":((captureStatus < 0 || outputLimited)?@"LISTING_OUTPUT_LIMIT":(!entriesComplete?@"ENTRY_LIMIT":@""))),@"resourceLimitHit",
         [NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",nil],
        workspaceMutated);
}

- (NSDictionary *)inspectArchivePackageAtAbsolutePath:(NSString *)absolutePath
                                          exactMember:(NSString *)exactMember
                               destinationRelativePath:(NSString *)destinationRelativePath
                                    maximumTotalBytes:(unsigned long)maximumTotalBytes
                                   maximumMemberBytes:(unsigned long)maximumMemberBytes
                                           maxEntries:(unsigned int)maxEntries
{
    struct stat st;
    NSString *path = [absolutePath stringByStandardizingPath];
    NSMutableArray *entries = [NSMutableArray array];
    BOOL packageScriptInert = YES; /* PACKAGE_SCRIPT_INERT */
    if (maximumTotalBytes == 0UL) maximumTotalBytes = 256UL * 1024UL * 1024UL;
    if (maximumMemberBytes == 0UL) maximumMemberBytes = 64UL * 1024UL * 1024UL;
    if (maxEntries == 0U || maxEntries > 10000U) maxEntries = 10000U;
    if (lstat((const char *)[path fileSystemRepresentation], &st) != 0) return PCStaticReadFailureRefusal(pc_bfr_failure_for_lstat_errno(errno), path, @"Archive/package path does not exist.");   /* R2 F-READ: lstat errno split */
    if (S_ISDIR(st.st_mode)) {
        NSMutableArray *pending=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"",@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_ino],@"ino",nil]];
        unsigned int count=0U, unreadableEntries=0U, symlinkEntriesSkipped=0U;
        unsigned long total=0UL; BOOL limitHit=NO;
        while ([pending count]>0U && !limitHit) {
            NSDictionary *bound=[[[pending lastObject] retain] autorelease]; [pending removeLastObject];
            NSString *directory=[bound objectForKey:@"path"], *fullDirectory=([directory length] ? [path stringByAppendingPathComponent:directory] : path);
            struct stat before, opened, after; DIR *dir; struct dirent *entry;
            if (lstat([fullDirectory fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode) || (unsigned long long)before.st_dev!=[[bound objectForKey:@"dev"] unsignedLongLongValue] || (unsigned long long)before.st_ino!=[[bound objectForKey:@"ino"] unsignedLongLongValue]) { unreadableEntries++; continue; }
            dir=opendir([fullDirectory fileSystemRepresentation]); if (dir==NULL) { unreadableEntries++; continue; }
            if (fstat(dirfd(dir),&opened)!=0 || before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino || !S_ISDIR(opened.st_mode)) { closedir(dir); unreadableEntries++; continue; }
            NSMutableArray *names=[NSMutableArray array]; BOOL failed=NO;
            while ((errno=0,entry=readdir(dir))!=NULL) {
                if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
                if ([names count]>=maxEntries-count) { limitHit=YES; break; }
                NSString *name=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:entry->d_name length:strlen(entry->d_name)];
                if (name==nil) { failed=YES; break; } [names addObject:name];
            }
            if (errno!=0 || fstat(dirfd(dir),&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) failed=YES;
            if (closedir(dir)!=0) failed=YES;
            if (failed) unreadableEntries++;
            [names sortUsingSelector:@selector(compare:)];
            NSUInteger priorEntries=[entries count], priorPending=[pending count];
            for (NSString *name in names) {
                if (count>=maxEntries || total>maximumTotalBytes) { limitHit=YES; break; }
                NSString *rel=([directory length] ? [directory stringByAppendingPathComponent:name] : name), *full=[path stringByAppendingPathComponent:rel];
                struct stat child;
                if (lstat([full fileSystemRepresentation],&child)!=0) { unreadableEntries++; continue; }
                if (S_ISLNK(child.st_mode)) { symlinkEntriesSkipped++; continue; }
                if (S_ISDIR(child.st_mode)) [pending addObject:[NSDictionary dictionaryWithObjectsAndKeys:rel,@"path",[NSNumber numberWithUnsignedLongLong:(unsigned long long)child.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:(unsigned long long)child.st_ino],@"ino",nil]];
                if (S_ISREG(child.st_mode)) {
                    if (child.st_size<0) { unreadableEntries++; continue; }
                    unsigned long long size=(unsigned long long)child.st_size;
                    [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:rel,@"name",[NSNumber numberWithUnsignedLongLong:size],@"size",(([rel rangeOfString:@"preinstall" options:NSCaseInsensitiveSearch].location!=NSNotFound || [rel rangeOfString:@"postinstall" options:NSCaseInsensitiveSearch].location!=NSNotFound) ? @"PACKAGE_SCRIPT_INERT" : @"REGULAR_MEMBER"),@"classification",nil]];
                    if (size>(unsigned long long)maximumTotalBytes-(unsigned long long)total || size>ULONG_MAX-total) { limitHit=YES; break; } total+=(unsigned long)size;
                }
                count++;
            }
            if (lstat([fullDirectory fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) {
                unreadableEntries++;
                [entries removeObjectsInRange:NSMakeRange(priorEntries,[entries count]-priorEntries)];
                [pending removeObjectsInRange:NSMakeRange(priorPending,[pending count]-priorPending)];
            }
        }
        return PCStaticOK(@"binary_lab_inspect_archive_package",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"DIRECTORY_OR_PACKAGE",@"format",entries,@"entries",[NSNumber numberWithBool:packageScriptInert],@"packageScriptsInert",[NSNumber numberWithBool:(!limitHit && count < maxEntries && total <= maximumTotalBytes && unreadableEntries == 0U && symlinkEntriesSkipped == 0U)],@"complete",[NSNumber numberWithBool:(limitHit || count >= maxEntries || total > maximumTotalBytes)],@"truncated",[NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",[NSNumber numberWithUnsignedInt:unreadableEntries],@"unreadableEntryCount",[NSNumber numberWithUnsignedInt:symlinkEntriesSkipped],@"symlinkEntriesNotInventoried",nil]);
    }
    if (!S_ISREG(st.st_mode)) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Archive inspection accepts regular files/directories only.");
    {
        unsigned int prefixLength=(unsigned int)((st.st_size < 512) ? st.st_size : 512);
        pc_bfr_failure prefixFailure=PC_BFR_OK;
        NSData *prefix=(prefixLength>0U ? PCStaticReadRangeFailure(path,0ULL,prefixLength,&prefixFailure) : [NSData data]);
        if (prefix==nil) return PCStaticReadFailureRefusal(prefixFailure,path,@"Could not read the archive signature.");
        NSString *format = PCStaticArchiveFormat(path, prefix);
        NSData *data;
        BOOL truncated = NO;
        const unsigned char *bytes;
        unsigned long length;
        unsigned long offset = 8UL;
        unsigned long total = 0UL;
        unsigned int count = 0U;
        BOOL memberOverrun = NO;
        BOOL extracted = NO;
        unsigned long selectedStart=0UL, selectedSize=0UL;
        BOOL selected=NO;
        BOOL workspaceMutated = NO;
        NSString *extractedPath = @"";
        NSString *extractedSHA256 = @"";
        NSString *materializationStatus = @"INVENTORY_ONLY";
        if ([format isEqualToString:@"XAR"] || [format isEqualToString:@"ZIP"] || [format isEqualToString:@"TAR"]) {
            if (st.st_size < 0 || (unsigned long long)st.st_size > maximumTotalBytes)
                return PCStaticOK(@"binary_lab_inspect_archive_package", [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",format,@"format",@"ARCHIVE_TOTAL_SIZE_LIMIT",@"resourceLimitHit",[NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithBool:YES],@"truncated",[NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",nil]);
            return [self inspectExternalArchiveAtPath:path format:format exactMember:exactMember destinationRelativePath:destinationRelativePath maximumTotalBytes:maximumTotalBytes maximumMemberBytes:maximumMemberBytes maxEntries:maxEntries];
        }
        if (![format isEqualToString:@"BSD_AR"])
            return PCStaticOK(@"binary_lab_inspect_archive_package",
                [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"ARCHIVE_FORMAT_UNSUPPORTED_SAFE",@"format",[NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithBool:NO],@"truncated",@"unsupported archive encoding; no extraction attempted",@"parserWarning",nil]);
        {
            pc_bfr_failure readFailure = PC_BFR_OK;
            data = PCStaticReadBoundedFileFailure(path, maximumTotalBytes, &truncated, &readFailure);
            if (data == nil) return PCStaticReadFailureRefusal(readFailure, path, @"Could not read archive.");   /* R2 F-READ */
        }
        if (truncated)
            return PCStaticOK(@"binary_lab_inspect_archive_package",
                [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"BSD_AR",@"format",@"ARCHIVE_TOTAL_SIZE_LIMIT",@"resourceLimitHit",[NSNumber numberWithBool:NO],@"complete",[NSNumber numberWithBool:YES],@"truncated",nil]);
        bytes = (const unsigned char *)[data bytes];
        length = (unsigned long)[data length];
        if (length<8UL || memcmp(bytes,"!<arch>\n",8U)!=0) return PCStaticReadFailureRefusal(PC_BFR_UNSTABLE,path,@"Archive signature changed before the bound listing read.");
        while (offset <= length && length-offset >= 60UL && count < maxEntries && total <= maximumTotalBytes) {
            char nameBuf[17]; char sizeBuf[11]; unsigned long memberSize; unsigned long dataStart; NSString *name;
            memcpy(nameBuf, bytes + offset, 16U); nameBuf[16] = '\0';
            memcpy(sizeBuf, bytes + offset + 48UL, 10U); sizeBuf[10] = '\0';
            {
                char *end=NULL; unsigned long parsed; size_t k; int digit=0;
                if (bytes[offset+58UL]!='`' || bytes[offset+59UL]!='\n') { memberOverrun=YES; break; }
                for (k=0U;k<10U;k++) if (sizeBuf[k]>='0' && sizeBuf[k]<='9') digit=1; else if (sizeBuf[k]!=' ') { memberOverrun=YES; break; }
                if (memberOverrun || !digit) { memberOverrun=YES; break; }
                errno=0; parsed=strtoul(sizeBuf,&end,10);
                while (end!=NULL && *end==' ') end++;
                if (errno==ERANGE || end==sizeBuf || (end!=NULL && *end!='\0')) { memberOverrun=YES; break; }
                memberSize=parsed;
            }
            dataStart = offset + 60UL;
            if (memberSize > length - dataStart) { memberOverrun = YES; break; }
            while (strlen(nameBuf)>0U && nameBuf[strlen(nameBuf)-1U]==' ') nameBuf[strlen(nameBuf)-1U]='\0';
            if (strncmp(nameBuf,"#1/",3U)!=0)
                while (strlen(nameBuf)>0U && nameBuf[strlen(nameBuf)-1U]=='/') nameBuf[strlen(nameBuf)-1U]='\0';
            name = [NSString stringWithCString:nameBuf encoding:NSUTF8StringEncoding];
            if (name == nil) { memberOverrun=YES; break; }
            /* BSD 4.4 extended name "#1/<len>": the real name is the first <len>
               bytes of the member data and is not part of the member payload. */
            if (strncmp(nameBuf, "#1/", 3U) == 0) {
                char *nameEnd=NULL, *digitCursor; unsigned long nameLength;
                for (digitCursor=nameBuf+3;*digitCursor!='\0';digitCursor++) if (*digitCursor<'0' || *digitCursor>'9') { memberOverrun=YES; break; }
                if (memberOverrun) break;
                errno=0; nameLength=strtoul(nameBuf+3,&nameEnd,10);
                if (errno==ERANGE || nameEnd==nameBuf+3 || *nameEnd!='\0' || nameLength==0UL || nameLength>memberSize) { memberOverrun=YES; break; }
                {
                    NSData *nameData = [NSData dataWithBytes:(bytes + dataStart) length:(NSUInteger)nameLength];
                    NSString *longName = [[[NSString alloc] initWithData:nameData encoding:NSUTF8StringEncoding] autorelease];
                    if (longName==nil) { memberOverrun=YES; break; }
                    NSRange nul = [longName rangeOfString:[NSString stringWithFormat:@"%C", (unichar)0]];
                    if (nul.location != NSNotFound) {
                        NSUInteger k; for (k=nul.location;k<[longName length];k++) if ([longName characterAtIndex:k]!=0) { memberOverrun=YES; break; }
                        if (memberOverrun) break;
                        longName=[longName substringToIndex:nul.location];
                    }
                    if ([longName length]==0U) { memberOverrun=YES; break; }
                    name=longName;
                }
                dataStart += nameLength;
                memberSize -= nameLength;
            }
            [entries addObject:[NSDictionary dictionaryWithObjectsAndKeys:name,@"name",[NSNumber numberWithUnsignedLong:memberSize],@"size",@"REGULAR_MEMBER",@"classification",nil]];
            total += memberSize;
            if (!selected && [exactMember isKindOfClass:[NSString class]] && [exactMember isEqualToString:name]) {
                selected=YES; selectedStart=dataStart; selectedSize=memberSize;
            }
            offset = dataStart + memberSize;
            if ((offset & 1UL) != 0UL) {
                if (offset>=length || bytes[offset]!='\n') { memberOverrun=YES; break; }
                offset++;
            }
            count++;
        }
        if (offset<length && length-offset<60UL && count<maxEntries && total<=maximumTotalBytes) memberOverrun=YES;
        BOOL cleanComplete=(offset==length && !memberOverrun && total<=maximumTotalBytes);
        if ([exactMember isKindOfClass:[NSString class]] && [exactMember length]>0U) {
            NSString *refusal=PCStaticArchiveExactMemberListingRefusal(entries,exactMember,cleanComplete);
            if (refusal!=nil) materializationStatus=refusal;
            else if (selected && selectedSize<=maximumMemberBytes && total<=maximumTotalBytes) {
                BOOL destinationPreparationMutated=NO;
                NSString *dest=[self safeWorkspaceDestinationForRelativePath:destinationRelativePath workspaceMutated:&destinationPreparationMutated];
                struct stat destinationStat;
                NSData *member=[NSData dataWithBytes:bytes+selectedStart length:(NSUInteger)selectedSize];
                if (destinationPreparationMutated) workspaceMutated=YES;
                if (dest==nil) materializationStatus=@"DESTINATION_OUTSIDE_WORKSPACE_REJECTED";
                else if (lstat([dest fileSystemRepresentation],&destinationStat)==0) materializationStatus=@"DESTINATION_ALREADY_EXISTS_REFUSED";
                else if (errno!=ENOENT) materializationStatus=@"DESTINATION_WRITE_FAILED";
                else {
                    BOOL fileWriteMutated=NO;
                    if (PCStaticWriteNewRegularFile(member,dest,&fileWriteMutated)) {
                        extracted=YES; workspaceMutated=YES; extractedPath=dest; extractedSHA256=PCStaticSHA256Data(member);
                        materializationStatus=@"EXACT_MEMBER_STREAMED_TO_REGULAR_WORKSPACE_FILE";
                    } else { if (fileWriteMutated) workspaceMutated=YES; materializationStatus=@"DESTINATION_WRITE_FAILED_OR_RACED"; }
                }
            } else materializationStatus=@"MEMBER_RESOURCE_LIMIT_HIT";
        }
        return PCStaticOKWithWorkspaceMutation(@"binary_lab_inspect_archive_package",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",@"BSD_AR",@"format",entries,@"entries",(exactMember!=nil?exactMember:@""),@"exactMember",[NSNumber numberWithBool:extracted],@"materializedExactMember",extractedPath,@"materializedPath",extractedSHA256,@"materializedSHA256",materializationStatus,@"materializationStatus",[NSNumber numberWithUnsignedLong:maximumTotalBytes],@"maximumTotalBytes",[NSNumber numberWithUnsignedLong:maximumMemberBytes],@"maximumMemberBytes",[NSNumber numberWithDouble:1.0],@"compressionRatio",[NSNumber numberWithBool:cleanComplete],@"complete",[NSNumber numberWithBool:(!cleanComplete)],@"truncated",(memberOverrun?@"MEMBER_HEADER_OVERRUNS_ARCHIVE":@""),@"parserWarning",nil],
            workspaceMutated);
    }
}

- (NSDictionary *)analyzeDyldLoadTopologyAtAbsolutePath:(NSString *)absolutePath imagePath:(NSString *)imagePath
{
    return [self analyzeDyldLoadTopologyAtAbsolutePath:absolutePath
        imagePath:imagePath analysisMode:@"TOPOLOGY" architecture:nil dependencyRoots:nil
        maxDepth:8U maxImages:64U maxSymbols:20000U];
}

- (NSDictionary *)analyzeDyldLoadTopologyAtAbsolutePath:(NSString *)absolutePath
                                               imagePath:(NSString *)imagePath
                                            analysisMode:(NSString *)analysisMode
                                            architecture:(NSString *)architecture
                                         dependencyRoots:(NSArray *)dependencyRoots
                                                maxDepth:(unsigned int)maxDepth
                                               maxImages:(unsigned int)maxImages
                                              maxSymbols:(unsigned int)maxSymbols
{
    NSString *mode=([analysisMode isKindOfClass:[NSString class]] && [analysisMode length] > 0U ? [analysisMode uppercaseString] : @"TOPOLOGY");
    NSString *path=[absolutePath stringByStandardizingPath];
    NSString *normalizedArchitecture=PCStaticNormalizedArchitectureName(architecture);
    NSDictionary *bundleInfo=nil;
    NSString *binaryPath;
    BOOL isDir=NO;
    BOOL smbRegistration=NO;
    NSDictionary *debug;
    NSDictionary *macho;
    NSArray *slices;
    NSDictionary *slice=nil;
    NSString *sliceSelectionState=@"UNRESOLVED";
    NSMutableArray *nodes=[NSMutableArray array];
    NSMutableArray *edges=[NSMutableArray array];
    NSMutableArray *weakLoads=[NSMutableArray array];

    if (![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir]) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Topology path does not exist.");
    binaryPath=PCStaticBundleExecutablePath(path,&bundleInfo);
    if ([binaryPath length] == 0U) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Bundle exists but its executable could not be resolved.");
    smbRegistration=(bundleInfo != nil && PCValueContainsString(bundleInfo,@"smb"));

    debug=[self inspectDebugMaterialAtAbsolutePath:binaryPath maxBytes:64UL*1024UL*1024UL];
    if (![[debug objectForKey:@"ok"] boolValue]) return debug;
    macho=[[debug objectForKey:@"result"] objectForKey:@"machO"];
    slices=[macho objectForKey:@"slices"];
    if ([normalizedArchitecture length] > 0U) {
        slice=PCStaticMachOSliceForArchitecture(macho,normalizedArchitecture);
        /* audit HX-01; component audit C07-02 (S3, owner-approved 15 Dec): "not present" only from a complete census; an incomplete
         * one (an unread oversize root, a truncated FAT table) keeps the existing UNRESOLVED state */
        sliceSelectionState=(slice != nil ? @"EXACT_ARCHITECTURE_MATCH" :
            ([[slices valueForKey:@"architecture"] containsObject:normalizedArchitecture] ? @"REQUESTED_ARCHITECTURE_NAMES_SEVERAL_SLICES" :
             ([[macho objectForKey:@"complete"] boolValue] ? @"REQUESTED_ARCHITECTURE_NOT_PRESENT" : @"UNRESOLVED")));
    } else if (PCStaticMachOHasSingleCompleteCensus(macho)) {
        slice=[slices objectAtIndex:0U];
        sliceSelectionState=@"SINGLE_SLICE_UNAMBIGUOUS";
    } else if ([[macho objectForKey:@"recognized"] boolValue]) {
        sliceSelectionState=@"AMBIGUOUS_ARCHITECTURE_REQUIRES_EXPLICIT_ARCHITECTURE";
    } else sliceSelectionState=@"NO_MACH_O_SLICE";

    if ([mode isEqualToString:@"TOPOLOGY"]) {
        NSString *bundleIdentifier=(bundleInfo != nil ? [bundleInfo objectForKey:@"CFBundleIdentifier"] : nil);
        NSString *bundleVersion=(bundleInfo != nil ? [bundleInfo objectForKey:@"CFBundleVersion"] : nil);
        NSString *bundleShortVersion=(bundleInfo != nil ? [bundleInfo objectForKey:@"CFBundleShortVersionString"] : nil);
        NSArray *dependencyRecords=(slice != nil && [[slice objectForKey:@"dependencyRecords"] isKindOfClass:[NSArray class]] ? [slice objectForKey:@"dependencyRecords"] : [NSArray array]);
        NSEnumerator *de=[dependencyRecords objectEnumerator];
        NSDictionary *dependency;
        /* The topology is a measurement of the selected slice's load commands:
           no selected, well-formed slice means no measurement. */
        BOOL topologyComplete=(slice!=nil && [[macho objectForKey:@"complete"] boolValue] && [[slice objectForKey:@"valid"] boolValue] && ![[slice objectForKey:@"malformedLoadCommands"] boolValue]);
        [nodes addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"ROOT",@"nodeType",path,@"path",nil]];
        if (![binaryPath isEqualToString:path] || !isDir)
            [nodes addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"MACH_O_IMAGE",@"nodeType",binaryPath,@"path",nil]];
        if (isDir && ![binaryPath isEqualToString:path])
            [edges addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"from",binaryPath,@"to",@"BUNDLE_CONTAINS_BINARY",@"edgeType",nil]];
        while ((dependency=[de nextObject])!=nil) {
            if (!PCStaticDependencyRecordConsumesOrdinal(dependency)) continue;
            NSString *depPath=[dependency objectForKey:@"path"];
            if (![depPath isKindOfClass:[NSString class]]) continue;
            [nodes addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"DYLIB_DEPENDENCY",@"nodeType",depPath,@"path",dependency,@"loadEvidence",nil]];
            [edges addObject:[NSDictionary dictionaryWithObjectsAndKeys:binaryPath,@"from",depPath,@"to",([dependency objectForKey:@"loadCommand"]!=nil?[dependency objectForKey:@"loadCommand"]:@"DYLIB_DEPENDENCY"),@"edgeType",nil]];
            if ([[dependency objectForKey:@"weakLoad"] boolValue]) [weakLoads addObject:depPath];
        }
        if (smbRegistration) {
            NSString *registrationNode=[NSString stringWithFormat:@"%@#smb-registration",path];
            [nodes addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"PLUGIN_DISCOVERY_CANDIDATE",@"nodeType",registrationNode,@"identity",@"smb",@"schemeEvidence",nil]];
            [edges addObject:[NSDictionary dictionaryWithObjectsAndKeys:path,@"from",registrationNode,@"to",@"BUNDLE_METADATA_CONTAINS_SMB_REGISTRATION_EVIDENCE",@"edgeType",nil]];
        }
        return PCStaticOK(@"binary_lab_analyze_dyld_load_topology",
            [NSDictionary dictionaryWithObjectsAndKeys:
             path,@"rootPath",(imagePath!=nil?imagePath:@""),@"imagePath",@"INSTALL_PATH_ANNOTATION_ONLY",@"imagePathSemantics",
             (binaryPath!=nil?binaryPath:@""),@"resolvedBinaryPath",(slice!=nil?slice:[NSDictionary dictionary]),@"machOSlice",sliceSelectionState,@"machOSliceSelectionState",
             [NSNumber numberWithBool:[[macho objectForKey:@"complete"] boolValue]],@"machOContainerComplete",
             (bundleIdentifier!=nil?bundleIdentifier:@""),@"CFBundleIdentifier",(bundleVersion!=nil?bundleVersion:@""),@"CFBundleVersion",(bundleShortVersion!=nil?bundleShortVersion:@""),@"CFBundleShortVersionString",
             nodes,@"topologyNodes",edges,@"topologyEdges",weakLoads,@"weakLoadCandidates",
             (slice==nil?@"NOT_EVALUATED_NO_MACH_O_SLICE_SELECTED":([weakLoads count]>0U?@"WEAK_IMPORT_NULL_UNRESOLVED":@"NO_WEAK_DYLIB_LOAD_OBSERVED")),@"weakImportResolutionState",
             [NSNumber numberWithBool:smbRegistration],@"smbSchemeRegistrationEvidence",
             (smbRegistration?@"PLUGIN_DISCOVERY_CANDIDATE_SELECTION_UNRESOLVED":@"NO_STATIC_SCHEME_REGISTRATION_OBSERVED"),@"netFSSelectionState",
             @"Concrete plugin selection requires registration/loader/runtime evidence; bundle location/name alone never proves selection.",@"pluginSelectionRule",
             @"DYLD_RUNTIME_ENVIRONMENT_REQUIRED_FOR_ACTUAL_RESOLUTION",@"runtimeEnvironmentRule",
             @"NEAREST_ROOT_STRUCTURAL_DIVERGENCE_REQUIRES_COMPARISON",@"causalBoundary",
             @"BUNDLE_VERSION_DIFFERENCE requires explicit comparison",@"versionPolicy",
             [NSNumber numberWithBool:topologyComplete],@"complete",nil]);
    }

    normalizedArchitecture=PCStaticLoadClosureArchitecture(macho, architecture);   /* R2: the host supplies the only slice's architecture */
    if (normalizedArchitecture == nil)
        return PCStaticModelRefusal(@"LOAD_CLOSURE_REQUIRES_ARCHITECTURE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"The architecture census is incomplete or does not establish a unique slice: supply ppc, ppc64, i386 or x86_64 for an exact selection.");
    if (maxDepth == 0U) maxDepth=8U;
    if (maxDepth > 32U) maxDepth=32U;
    if (maxImages == 0U) maxImages=64U;
    if (maxImages > 256U) maxImages=256U;
    if (maxSymbols == 0U) maxSymbols=20000U;
    if (maxSymbols > 200000U) maxSymbols=200000U;

    {
        NSArray *roots=PCStaticNormalizedDependencyRoots(dependencyRoots);
        BOOL explicitRoots=(dependencyRoots!=nil), hasOutsideProvider=NO;
        if (roots==nil) return PCStaticModelRefusal(@"STATIC_EVIDENCE_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"Every explicitly supplied dependency root must be an accessible absolute directory; supply usable roots or omit dependency_roots for the host domain.");
        NSMutableDictionary *imagesByPath=[NSMutableDictionary dictionary];
        NSMutableArray *imageRecords=[NSMutableArray array];
        NSMutableArray *queue=[NSMutableArray array];
        NSMutableSet *queued=[NSMutableSet set];
        NSMutableArray *unresolvedDependencies=[NSMutableArray array];
        NSMutableArray *unresolvedSymbols=[NSMutableArray array];
        NSMutableArray *symbolProviderRecords=[NSMutableArray array];
        NSMutableArray *coverageLimits=[NSMutableArray array];
        unsigned int symbolBudgetRemaining=maxSymbols;
        unsigned int queueIndex=0U;
        BOOL hardDependencyMissing=NO;
        BOOL symbolNotEvaluable=NO;
        BOOL malformedImage=NO;
        BOOL containerComplete=(![[macho objectForKey:@"recognized"] boolValue] || [[macho objectForKey:@"complete"] boolValue]);
        BOOL symbolScanLimited=NO;
        BOOL hasPrebinding=NO;
        BOOL hasDyldInfo=NO;

        [queue addObject:[NSDictionary dictionaryWithObjectsAndKeys:binaryPath,@"path",[NSNumber numberWithUnsignedInt:0U],@"depth",nil]];
        [queued addObject:binaryPath];
        while (queueIndex < [queue count]) {
            NSDictionary *queueItem=[queue objectAtIndex:queueIndex++];
            NSString *currentPath=[queueItem objectForKey:@"path"];
            unsigned int depth=[[queueItem objectForKey:@"depth"] unsignedIntValue];
            NSString *imageError=nil;
            NSDictionary *image;
            NSDictionary *currentSlice;
            NSArray *dependencyRecords;
            NSEnumerator *dependencyEnumerator;
            NSDictionary *dependency;
            unsigned int ordinal=0U;
            unsigned int perImageSymbolLimit=symbolBudgetRemaining;

            if ([imagesByPath count] >= maxImages) {
                if (![coverageLimits containsObject:@"MAX_IMAGES"]) [coverageLimits addObject:@"MAX_IMAGES"];
                break;
            }
            if (depth > maxDepth) {
                if (![coverageLimits containsObject:@"MAX_DEPTH"]) [coverageLimits addObject:@"MAX_DEPTH"];
                continue;
            }
            /* A zero remaining budget means this image's symbol table cannot be
               evaluated. */
            if (symbolBudgetRemaining == 0U) {
                symbolScanLimited=YES;
                if (![coverageLimits containsObject:@"MAX_SYMBOLS"]) [coverageLimits addObject:@"MAX_SYMBOLS"];
            }
            image=PCStaticClosureImageRecord(currentPath,normalizedArchitecture,perImageSymbolLimit,depth,&imageError);
            if (image == nil) {
                hardDependencyMissing=YES;
                [unresolvedDependencies addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    currentPath,@"requestedPath",(imageError!=nil?imageError:@"IMAGE_ANALYSIS_FAILED"),@"reason",
                    @"UNRESOLVED",@"imageIdentitySource",@"CACHE_SPECIMEN_REQUIRED",@"sharedCacheBoundary",nil]];
                continue;
            }
            if (![[image objectForKey:@"machOContainerComplete"] boolValue]) containerComplete=NO;
            if ([queueItem objectForKey:@"resolutionDomain"]!=nil) {
                NSMutableDictionary *labelled=[NSMutableDictionary dictionaryWithDictionary:image];
                [labelled setObject:[queueItem objectForKey:@"resolutionDomain"] forKey:@"resolutionDomain"]; image=labelled;
            }
            [imagesByPath setObject:image forKey:currentPath];
            [imageRecords addObject:image];
            currentSlice=[image objectForKey:@"machOSlice"];
            if ([[currentSlice objectForKey:@"malformedLoadCommands"] boolValue]) malformedImage=YES;
            if ([[currentSlice objectForKey:@"hasPrebindingMetadata"] boolValue]) hasPrebinding=YES;
            if ([[currentSlice objectForKey:@"hasLC_DYLD_INFO"] boolValue]) hasDyldInfo=YES;
            {
                unsigned int consumed=(unsigned int)[[image objectForKey:@"symbolRecordCount"] unsignedIntValue];
                if (consumed >= symbolBudgetRemaining) symbolBudgetRemaining=0U; else symbolBudgetRemaining-=consumed;
                if (![[image objectForKey:@"symbolRecordScanComplete"] boolValue]) {
                    NSDictionary *scanSlice=[image objectForKey:@"machOSlice"];
                    symbolScanLimited=YES;
                    if ([[scanSlice objectForKey:@"symbolTableBoundsInvalid"] boolValue] || [[scanSlice objectForKey:@"symbolNamesInvalid"] boolValue]) {
                        malformedImage=YES;
                        if (![coverageLimits containsObject:@"SYMBOL_TABLE_MALFORMED"]) [coverageLimits addObject:@"SYMBOL_TABLE_MALFORMED"];
                    } else if (![coverageLimits containsObject:@"MAX_SYMBOLS"]) [coverageLimits addObject:@"MAX_SYMBOLS"];
                }
            }
            dependencyRecords=[currentSlice objectForKey:@"dependencyRecords"];
            dependencyEnumerator=[dependencyRecords objectEnumerator];
            while ((dependency=[dependencyEnumerator nextObject])!=nil) {
                NSString *dependencyName=[dependency objectForKey:@"path"];
                NSString *loadCommand=[dependency objectForKey:@"loadCommand"];
                BOOL consumesOrdinal=PCStaticDependencyRecordConsumesOrdinal(dependency);
                BOOL weak=[[dependency objectForKey:@"weakLoad"] boolValue];
                NSMutableArray *attempted=[NSMutableArray array];
                NSString *resolvedPath;
                NSMutableDictionary *resolution;
                if (consumesOrdinal) ordinal++;
                if (!consumesOrdinal || ![dependencyName isKindOfClass:[NSString class]]) continue;
                resolvedPath=PCStaticResolveDependencyPath(dependencyName,currentPath,binaryPath,[currentSlice objectForKey:@"rpaths"],roots,attempted);
                resolution=[NSMutableDictionary dictionaryWithDictionary:dependency];
                [resolution setObject:[NSNumber numberWithUnsignedInt:ordinal] forKey:@"libraryOrdinal"];
                [resolution setObject:attempted forKey:@"attemptedPaths"];
                if ([resolvedPath length] > 0U) {
                    BOOL inRoot=PCStaticPathInDependencyRoots(resolvedPath,roots);
                    NSString *providerDomain=(inRoot ? @"EXPLICIT_DEPENDENCY_ROOTS" : @"HOST_FILESYSTEM");
                    if (explicitRoots && !inRoot) hasOutsideProvider=YES;
                    [resolution setObject:providerDomain forKey:@"resolutionDomain"];
                    [resolution setObject:resolvedPath forKey:@"resolvedPath"];
                    [resolution setObject:@"FILESYSTEM_HASHED" forKey:@"imageIdentitySource"];
                    [edges addObject:[NSDictionary dictionaryWithObjectsAndKeys:currentPath,@"from",resolvedPath,@"to",(loadCommand!=nil?loadCommand:@"DYLIB_DEPENDENCY"),@"edgeType",nil]];
                    if (![queued containsObject:resolvedPath]) {
                        if (depth >= maxDepth) {
                            if (![coverageLimits containsObject:@"MAX_DEPTH"]) [coverageLimits addObject:@"MAX_DEPTH"];
                        } else if ([queued count] >= maxImages) {
                            if (![coverageLimits containsObject:@"MAX_IMAGES"]) [coverageLimits addObject:@"MAX_IMAGES"];
                        } else {
                            [queue addObject:[NSDictionary dictionaryWithObjectsAndKeys:resolvedPath,@"path",[NSNumber numberWithUnsignedInt:(depth+1U)],@"depth",providerDomain,@"resolutionDomain",nil]];
                            [queued addObject:resolvedPath];
                        }
                    }
                } else {
                    NSString *identitySource=@"UNRESOLVED";
                    NSString *reason=([dependencyName hasPrefix:@"/usr/lib/"] || [dependencyName hasPrefix:@"/System/Library/"] ? @"FILESYSTEM_IMAGE_MISSING_CACHE_SPECIMEN_MAY_BE_REQUIRED" : @"DEPENDENCY_NOT_FOUND_IN_EXPLICIT_ROOTS");
                    [resolution setObject:identitySource forKey:@"imageIdentitySource"];
                    [resolution setObject:reason forKey:@"resolutionState"];
                    [unresolvedDependencies addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                        currentPath,@"from",dependencyName,@"dependency",(loadCommand!=nil?loadCommand:@""),@"loadCommand",
                        [NSNumber numberWithBool:weak],@"weakLoad",identitySource,@"imageIdentitySource",reason,@"reason",
                        @"A cache-only identity may be reported SHARED_CACHE_STRUCTURAL_ONLY only after separate cache tooling establishes that provenance; this tool does not infer it from a name.",@"sharedCachePolicy",
                        @"CACHE_SPECIMEN_REQUIRED",@"sharedCacheBoundary",attempted,@"attemptedPaths",nil]];
                    if (!weak) hardDependencyMissing=YES;
                }
                [(NSMutableArray *)[image objectForKey:@"resolvedDependencies"] addObject:resolution];
                if (weak) [weakLoads addObject:dependencyName];
            }
        }

        /* Target-era binding model: classic two-level symbol ordinals are the primary
           static provider authority on Leopard/Snow Leopard PPC. Flat/dynamic lookup remains runtime-dependent. */
        {
            NSEnumerator *imageEnumerator=[imageRecords objectEnumerator];
            NSDictionary *image;
            unsigned int evaluatedSymbols=0U;
            while ((image=[imageEnumerator nextObject])!=nil) {
                NSDictionary *imageSlice=[image objectForKey:@"machOSlice"];
                NSArray *undefined=[image objectForKey:@"undefinedSymbols"];
                NSArray *resolvedDeps=[image objectForKey:@"resolvedDependencies"];
                BOOL twoLevel=[[imageSlice objectForKey:@"twoLevelNamespace"] boolValue] && ![[imageSlice objectForKey:@"forceFlatNamespace"] boolValue];
                NSEnumerator *symbolEnumerator=[undefined objectEnumerator];
                NSDictionary *symbol;
                if (![[imageSlice objectForKey:@"hasSymbolTable"] boolValue]) symbolNotEvaluable=YES;
                if (!twoLevel && [undefined count] > 0U) symbolNotEvaluable=YES;
                while ((symbol=[symbolEnumerator nextObject])!=nil) {
                    NSString *symbolName=[symbol objectForKey:@"name"];
                    unsigned int libraryOrdinal=[[symbol objectForKey:@"libraryOrdinal"] unsignedIntValue];
                    BOOL weak=[[symbol objectForKey:@"weakReference"] boolValue];
                    NSString *providerPath=nil;
                    NSString *providerEvidencePath=nil;
                    NSString *state=nil;
                    if (evaluatedSymbols >= maxSymbols) {
                        symbolScanLimited=YES;
                        if (![coverageLimits containsObject:@"MAX_SYMBOLS"]) [coverageLimits addObject:@"MAX_SYMBOLS"];
                        break;
                    }
                    evaluatedSymbols++;
                    if (!twoLevel) {
                        state=@"RUNTIME_OBSERVATION_REQUIRED";
                        symbolNotEvaluable=YES;
                    } else if (libraryOrdinal == PC_DYNAMIC_LOOKUP_ORDINAL) {
                        state=@"RUNTIME_OBSERVATION_REQUIRED";
                        symbolNotEvaluable=YES;
                    } else if (libraryOrdinal == PC_EXECUTABLE_ORDINAL) {
                        providerPath=binaryPath;
                    } else if (libraryOrdinal == 0U) {
                        providerPath=[image objectForKey:@"path"];
                    } else if (libraryOrdinal <= [resolvedDeps count]) {
                        NSDictionary *providerDependency=[resolvedDeps objectAtIndex:(libraryOrdinal-1U)];
                        providerPath=[providerDependency objectForKey:@"resolvedPath"];
                    }
                    if (state == nil && [providerPath length] > 0U) {
                        NSMutableSet *visited=[NSMutableSet set];
                        if (PCStaticProviderDefinesSymbol(imagesByPath,providerPath,symbolName,visited,0U,maxDepth,&providerEvidencePath))
                            state=@"STATIC_PROVIDER_ESTABLISHED";
                        else if (weak) state=@"WEAK_ABSENCE_LEGALLY_ALLOWED";
                        else state=@"UNRESOLVED_SYMBOL";
                    } else if (state == nil) {
                        if (weak) state=@"WEAK_ABSENCE_LEGALLY_ALLOWED";
                        else state=@"UNRESOLVED_SYMBOL";
                    }
                    [symbolProviderRecords addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                        ([image objectForKey:@"path"]!=nil?[image objectForKey:@"path"]:@""),@"imagePath",
                        (symbolName!=nil?symbolName:@""),@"symbol",[NSNumber numberWithUnsignedInt:libraryOrdinal],@"libraryOrdinal",
                        (providerPath!=nil?providerPath:@""),@"providerPath",(providerEvidencePath!=nil?providerEvidencePath:@""),@"providerEvidencePath",
                        state,@"state",[NSNumber numberWithBool:weak],@"weakReference",nil]];
                    if ([state isEqualToString:@"UNRESOLVED_SYMBOL"])
                        [unresolvedSymbols addObject:[NSDictionary dictionaryWithObjectsAndKeys:(symbolName!=nil?symbolName:@""),@"symbol",([image objectForKey:@"path"]!=nil?[image objectForKey:@"path"]:@""),@"imagePath",[NSNumber numberWithUnsignedInt:libraryOrdinal],@"libraryOrdinal",nil]];
                }
            }
        }

        {
            BOOL limitsHit=([coverageLimits count] > 0U || symbolScanLimited);
            /* component audit C07-03 (S2, owner-approved 15 Dec): a closure whose root could not be analysed (read failure, not
             * Mach-O, over the 64 MiB bound) has no symbols evaluated; it is never RESOLVED or complete */
            BOOL noImageAnalysed=([imageRecords count] == 0U);
            BOOL closureFullyEvaluated=(!limitsHit && !malformedImage && !hardDependencyMissing && !symbolNotEvaluable && !noImageAnalysed);
            NSString *imageClosureState;
            NSString *symbolClosureState;
            if (limitsHit || malformedImage) imageClosureState=@"INCOMPLETE";
            else if (hardDependencyMissing) imageClosureState=@"UNRESOLVED_DEPENDENCY";
            else imageClosureState=@"RESOLVED";
            if (limitsHit || malformedImage) symbolClosureState=@"INCOMPLETE";
            else if (symbolNotEvaluable || noImageAnalysed) symbolClosureState=@"NOT_EVALUABLE";
            else if ([unresolvedSymbols count] > 0U) symbolClosureState=@"UNRESOLVED_SYMBOLS";
            else symbolClosureState=@"RESOLVED";

            return PCStaticOK(@"binary_lab_analyze_dyld_load_topology",
                [NSDictionary dictionaryWithObjectsAndKeys:
                    @"LOAD_CLOSURE",@"analysisMode",path,@"rootPath",binaryPath,@"resolvedBinaryPath",
                    (imagePath!=nil?imagePath:@""),@"imagePath",@"INSTALL_PATH_ANNOTATION_ONLY",@"imagePathSemantics",
                    normalizedArchitecture,@"architecture",roots,@"dependencyRoots",
                    (explicitRoots ? (hasOutsideProvider ? @"MIXED_DEPENDENCY_DOMAINS" : ((hardDependencyMissing || limitsHit || malformedImage) ? @"EXPLICIT_DEPENDENCY_ROOTS_PARTIAL" : @"EXPLICIT_DEPENDENCY_ROOTS")) : @"HOST_FILESYSTEM_IMPLICIT"),@"dependencyResolutionDomain",
                    imageRecords,@"closureImages",edges,@"topologyEdges",weakLoads,@"weakLoadCandidates",
                    unresolvedDependencies,@"unresolvedDependencies",unresolvedSymbols,@"unresolvedSymbols",symbolProviderRecords,@"symbolProviderRecords",
                    coverageLimits,@"coverage_limits_hit",imageClosureState,@"imageClosureState",symbolClosureState,@"symbolClosureState",
                    [NSNumber numberWithBool:closureFullyEvaluated],@"closureFullyEvaluated",
                    @"TARGET_ERA_CLASSIC_TWO_LEVEL_PRIMARY",@"bindingAuthority",
                    (hasDyldInfo?@"DYLD_INFO_SECONDARY_PRESENT":@"DYLD_INFO_SECONDARY_ABSENT"),@"dyldInfoPolicy",
                    (hasPrebinding?@"PREBINDING_METADATA_PRESENT_CLASSIC_SYMBOL_PROVIDER_MODEL_RETAINED":@"NO_PREBINDING_METADATA_OBSERVED"),@"prebindingPolicy",
                    @"RUNTIME_OBSERVATION_REQUIRED",@"runtimeSelectionState",
                    @"Actual dlopen/CFBundle/NSBundle/plugin selection and flat/dynamic-lookup binding are runtime questions. Static closure never promotes them to observed selection.",@"runtimeSelectionBoundary",
                    @"STRUCTURAL_ONLY_NOT_STANDALONE",@"sharedCacheStandalonePolicy",
                    @"A shared-cache-only dependency remains UNRESOLVED here. Use the separately qualified cache reconstruction/analyser tools before assigning SHARED_CACHE_STRUCTURAL_ONLY provenance.",@"sharedCacheBoundary",
                    [NSNumber numberWithUnsignedInt:maxDepth],@"maxDepth",[NSNumber numberWithUnsignedInt:maxImages],@"maxImages",[NSNumber numberWithUnsignedInt:maxSymbols],@"maxSymbols",
                    [NSNumber numberWithBool:([[macho objectForKey:@"recognized"] boolValue] && containerComplete && !noImageAnalysed)],@"machOContainerComplete",
                    [NSNumber numberWithBool:(containerComplete && !noImageAnalysed)],@"complete",nil]);
        }
    }
}

- (NSDictionary *)compareCrossArchitectureRoleLeftPath:(NSString *)leftPath rightPath:(NSString *)rightPath
{
    NSDictionary *left = [self inspectDebugMaterialAtAbsolutePath:leftPath maxBytes:64UL*1024UL*1024UL];
    NSDictionary *right = [self inspectDebugMaterialAtAbsolutePath:rightPath maxBytes:64UL*1024UL*1024UL];
    NSArray *ls, *rs;
    NSDictionary *l, *r;
    unsigned long lsCount, rsCount;
    /* SLICE_SELECTION_EXPLICIT: an unreadable or non-Mach-O specimen
       is a failed measurement, not a negative correspondence result; and a fat
       specimen never silently contributes its slice 0. */
    /* G5C16 rule ST: an inner inspection failure is propagated with its own class (R-PROP); a readable specimen that is
     * not a recognised Mach-O is the model's choice. */
    if (![[left objectForKey:@"ok"] boolValue]) return left;
    if (![[[[left objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"recognized"] boolValue])
        return PCStaticModelRefusal(@"CROSS_ARCHITECTURE_LEFT_SPECIMEN_UNREADABLE", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"left_path is not a readable, complete Mach-O specimen.");
    if (![[right objectForKey:@"ok"] boolValue]) return right;
    if (![[[[right objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"recognized"] boolValue])
        return PCStaticModelRefusal(@"CROSS_ARCHITECTURE_RIGHT_SPECIMEN_UNREADABLE", PC_PROV_MODEL_INPUT, PC_DISP_SCIENTIFIC, @"right_path is not a readable, complete Mach-O specimen.");
    ls = [[[left objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"slices"];
    rs = [[[right objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"slices"];
    /* W1-15-022: the slice count is the DECLARED architecture count, so a fat file whose second slice was dropped
     * as out of bounds is not mistaken for a single-architecture specimen. */
    id leftDeclared=[[[left objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"declaredArchitectureCount"];
    id rightDeclared=[[[right objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"declaredArchitectureCount"];
    if (leftDeclared==nil || rightDeclared==nil) {
        NSMutableDictionary *unavailable=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"ARCHITECTURE_SLICE_SELECTION_REQUIRED",@"classification",
            @"A specimen has an incomplete Mach-O header; its declared architecture count is unavailable.",@"sliceSelectionRule",
            @"PPC_I386_REQUIRED_PAIR",@"pairPolicy",[NSNumber numberWithBool:NO],@"complete",nil];
        if (leftDeclared!=nil) [unavailable setObject:leftDeclared forKey:@"leftSliceCount"];
        if (rightDeclared!=nil) [unavailable setObject:rightDeclared forKey:@"rightSliceCount"];
        return PCStaticOK(@"binary_lab_compare_cross_architecture_role",unavailable);
    }
    lsCount = [[[[left objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"declaredArchitectureCount"] unsignedLongValue];
    rsCount = [[[[right objectForKey:@"result"] objectForKey:@"machO"] objectForKey:@"declaredArchitectureCount"] unsignedLongValue];
    if (lsCount < (unsigned long)[ls count]) lsCount = (unsigned long)[ls count];
    if (rsCount < (unsigned long)[rs count]) rsCount = (unsigned long)[rs count];
    if (lsCount != 1UL || rsCount != 1UL || [ls count] != 1U || [rs count] != 1U) {
        return PCStaticOK(@"binary_lab_compare_cross_architecture_role",
            [NSDictionary dictionaryWithObjectsAndKeys:@"ARCHITECTURE_SLICE_SELECTION_REQUIRED",@"classification",
             [NSNumber numberWithUnsignedLong:lsCount],@"leftSliceCount",[NSNumber numberWithUnsignedLong:rsCount],@"rightSliceCount",
             @"Each side must be a single-architecture specimen; extract/thin the intended PPC and i386 slices first. No slice is chosen implicitly.",@"sliceSelectionRule",
             @"PPC_I386_REQUIRED_PAIR",@"pairPolicy",[NSNumber numberWithBool:NO],@"complete",nil]);
    }
    l = [ls objectAtIndex:0];
    r = [rs objectAtIndex:0];
    if (![[l objectForKey:@"valid"] boolValue] || ![[r objectForKey:@"valid"] boolValue] ||
        [[l objectForKey:@"malformedLoadCommands"] boolValue] || [[r objectForKey:@"malformedLoadCommands"] boolValue])
        return PCStaticModelRefusal(@"CROSS_ARCHITECTURE_SPECIMEN_MALFORMED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"a specimen's Mach-O header or load commands are not well formed.");
    {
    NSSet *ld = [NSSet setWithArray:[l objectForKey:@"dependencies"]];
    NSSet *rd = [NSSet setWithArray:[r objectForKey:@"dependencies"]];
    NSString *leftArchitecture = [l objectForKey:@"architecture"];
    NSString *rightArchitecture = [r objectForKey:@"architecture"];
    BOOL ppcI386Pair = (([leftArchitecture isEqualToString:@"ppc"] && [rightArchitecture isEqualToString:@"i386"]) ||
                        ([leftArchitecture isEqualToString:@"i386"] && [rightArchitecture isEqualToString:@"ppc"]));
    BOOL informativeAPI = (ppcI386Pair && [ld count] > 0U && [rd count] > 0U);
    BOOL equalAPI = (informativeAPI && [ld isEqualToSet:rd]);
    NSString *classification;
    if (!ppcI386Pair) classification = @"NO_CROSS_ARCHITECTURE_CORRESPONDENCE";
    else if (equalAPI) classification = @"API_SURFACE_CORRESPONDENCE";
    else classification = @"AMBIGUOUS_CROSS_ARCHITECTURE_ROLE";
    return PCStaticOK(@"binary_lab_compare_cross_architecture_role",
        [NSDictionary dictionaryWithObjectsAndKeys:classification,@"classification",[NSNumber numberWithBool:equalAPI],@"dependencyAPIMatch",
         [NSNumber numberWithUnsignedInteger:[ld count]],@"leftDependencyCount",[NSNumber numberWithUnsignedInteger:[rd count]],@"rightDependencyCount",
         leftArchitecture,@"leftArchitecture",rightArchitecture,@"rightArchitecture",@"PPC_I386_REQUIRED_PAIR",@"pairPolicy",
         @"DEPENDENCY_INSTALL_NAME_SET_ONLY",@"apiSurfaceBasis",
         @"CORROBORATING",@"componentAuthority",@"CROSS_ARCHITECTURE_NOT_IMPLEMENTATION_IDENTITY",@"authorityBoundary",
         @"No symbol/fixup/metadata transfer may be authorised by this result.",@"transferBoundary",
         [NSNumber numberWithBool:([[l objectForKey:@"complete"] boolValue] && [[r objectForKey:@"complete"] boolValue])],@"complete",nil]);
    }
}

@end
