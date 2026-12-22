#import "PCCommandPolicy.h"
#import "PCRefusalDeclaration.h"
#include <sys/stat.h>
#include <errno.h>

@interface PCCommandPolicy (Private)
- (BOOL)isApprovedExecutablePath:(NSString *)executable name:(NSString *)name;
- (NSDictionary *)modelDenial:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message;
- (NSDictionary *)pathDenialForValue:(NSString *)value currentDirectory:(NSString *)cwd root:(NSString *)root;
- (NSDictionary *)directoryEntryDenialForValue:(NSString *)value currentDirectory:(NSString *)cwd root:(NSString *)root;
- (NSDictionary *)pathDenialForArgument:(NSString *)argument command:(NSString *)name currentDirectory:(NSString *)cwd root:(NSString *)root;
@end

/* Rev5 closure (Haiku F2-002, F2-014, W1-27-001, W1-27-003): the option-syntax rules as pure functions over one argument word, so
 * every syntactic position is covered by one rule and the rules are executed by the host test
 * (QUALIFICATION/objc_host/rev5/test_rev5c_command_policy_syntax.m).
 *
 * GNU getopt_long (grep, file) accepts any unambiguous prefix of a long option, with or without "=value": --rec is --recursive.
 * `minimumLength` excludes an option name that is itself a strict prefix of the full one (getopt prefers the exact match, so
 * "--exclude" is not "--exclude-from"); an ambiguous abbreviation makes the tool refuse to run, so denying it costs nothing. */
static BOOL PCCommandLongOptionMatches(NSString *argument, NSString *option, NSUInteger minimumLength)
{
    NSRange equals;
    NSString *name;
    if (![argument hasPrefix:@"--"]) return NO;
    equals = [argument rangeOfString:@"="];
    name = (equals.location == NSNotFound ? argument : [argument substringWithRange:NSMakeRange(0U, equals.location)]);
    return ([name length] >= minimumLength && [option hasPrefix:name]);
}

static NSString *PCCommandLongOptionValue(NSString *argument)
{
    NSRange equals = [argument rangeOfString:@"="];
    if (![argument hasPrefix:@"--"] || equals.location == NSNotFound) return nil;
    return [argument substringFromIndex:equals.location + 1U];
}

/* The index-th value in `argument` that may name a path, or nil when there are no more.  A plain word is itself the value; a long
 * option carries its value after "="; a short-option word may carry an attached value after ANY of its option letters
 * (file -m/etc/magic, file -nm/etc/magic, grep -f../x), and the policy cannot know which letter takes one, so every suffix after
 * the first option letter is a candidate.  A value given as the next word is a plain word and is checked as such. */
static NSString *PCCommandArgumentPathValue(NSString *argument, NSUInteger index)
{
    NSUInteger length = [argument length];
    if (length == 0U) return nil;
    if ([argument hasPrefix:@"--"]) {
        NSString *value = PCCommandLongOptionValue(argument);
        return ((index == 0U && [value length] > 0U) ? value : nil);
    }
    if ([argument hasPrefix:@"-"])
        return ((length > 2U && 2U + index < length) ? [argument substringFromIndex:2U + index] : nil);
    return (index == 0U ? argument : nil);
}

/* grep -d ACTION: GNU argmatch accepts any unambiguous abbreviation of "recurse" (read, recurse, skip: "rec", "recu", ... are all it). */
static BOOL PCCommandGrepDirectoriesActionRecurses(NSString *action)
{
    return ([action length] >= 3U && [@"recurse" hasPrefix:action]);
}

/* grep: a short-option word whose scan ends at -d, so the action is the NEXT word (-d, -nd, -ird ...). */
static BOOL PCCommandGrepArgumentAwaitsDirectoriesAction(NSString *argument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'd') return (k + 1U == [argument length]);
            if (c == 'f' || c == 'e' || c == 'A' || c == 'B' || c == 'C' || c == 'm' ||
                c == 'D' || (c >= '0' && c <= '9'))
                return NO;
        }
    }
    return NO;
}

/* grep: every recursive form is outside the boundary (Leopard's GNU grep 2.5.1 follows every symlink under -r). */
static BOOL PCCommandGrepArgumentRecurses(NSString *argument, NSString *priorArgument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'f') return NO;                       /* -f takes the rest of the word as its value */
            if (c == 'r' || c == 'R') return YES;          /* Rev5 F2-001: -nR, -lR, -rn ... */
            if (c == 'd')                                  /* -drecurse: the value follows in the same word (or is the next word) */
                return PCCommandGrepDirectoriesActionRecurses([argument substringFromIndex:k + 1U]);
            if (c == 'e' || c == 'A' || c == 'B' || c == 'C' || c == 'm' ||
                c == 'D' || (c >= '0' && c <= '9'))
                return NO;
        }
        return NO;
    }
    if (PCCommandLongOptionMatches(argument, @"--recursive", 3U) ||
        PCCommandLongOptionMatches(argument, @"--dereference-recursive", 3U))
        return YES;
    if (PCCommandLongOptionMatches(argument, @"--directories", 3U) &&
        PCCommandGrepDirectoriesActionRecurses(PCCommandLongOptionValue(argument)))
        return YES;
    /* Rev5 (W2P1-01): the action as its own word, after -d, after any short cluster ending in d, or after --directories. */
    return (PCCommandGrepDirectoriesActionRecurses(argument) &&
            (PCCommandGrepArgumentAwaitsDirectoriesAction(priorArgument) ||
             (PCCommandLongOptionMatches(priorArgument, @"--directories", 3U) && PCCommandLongOptionValue(priorArgument) == nil)));
}

/* find (BSD, Leopard): -H and -L follow symbolic links.  They are single-letter options that may be clustered with the other
 * single-letter options (-EL, -XL, -dL, -sH); scan the cluster up to the first letter that is not one of them (-name, -xdev, -f). */
static BOOL PCCommandFindArgumentFollowsLinks(NSString *argument)
{
    NSUInteger k;
    if ([argument length] < 2U || ![argument hasPrefix:@"-"] || [argument hasPrefix:@"--"]) return NO;
    for (k = 1U; k < [argument length]; k++) {
        unichar c = [argument characterAtIndex:k];
        if (c == 'H' || c == 'L') return YES;
        if (!(c == 'P' || c == 'E' || c == 'X' || c == 'd' || c == 's' || c == 'x')) return NO;
    }
    return NO;
}

/* grep: pattern-file indirection, in every form (-f, -fFILE, a cluster ending in f, --file[=FILE] and its abbreviations, --exclude-from). */
static BOOL PCCommandGrepArgumentNamesPatternFile(NSString *argument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'f') return YES;
            if (c == 'd' || c == 'e' || c == 'A' || c == 'B' || c == 'C' || c == 'm' ||
                c == 'D' || (c >= '0' && c <= '9'))
                return NO;
        }
        return NO;
    }
    return (PCCommandLongOptionMatches(argument, @"--file", 3U) ||
            PCCommandLongOptionMatches(argument, @"--exclude-from", 10U));
}

/* diff (GNU diffutils 2.8.1 on Leopard): -r/--recursive descends both trees and stat()s every entry, so a symbolic link anywhere
 * inside them is followed out of the workspace (--no-dereference arrived only in diffutils 3.3).  Same rule as recursive grep.
 * A cluster is scanned up to the first option that takes the rest of the word as its value (-C -D -F -I -L -S -U -W -x -X). */
static BOOL PCCommandDiffArgumentRecurses(NSString *argument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'r') return YES;
            if (c == 'C' || c == 'D' || c == 'F' || c == 'I' || c == 'L' || c == 'S' || c == 'U' || c == 'W' ||
                c == 'x' || c == 'X')
                return NO;
        }
        return NO;
    }
    return PCCommandLongOptionMatches(argument, @"--recursive", 3U);
}

/* file: -f NAMEFILE (--files-from) reads the names of the files to examine from NAMEFILE, so the paths file opens are never seen
 * by the path rule -- the same indirection as grep -f, but naming files.  Cluster scan as for -C. */
static BOOL PCCommandFileArgumentNamesFileList(NSString *argument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'f') return YES;
            if (c == 'F' || c == 'm' || c == 'e' || c == 'P') return NO;
        }
        return NO;
    }
    return PCCommandLongOptionMatches(argument, @"--files-from", 3U);
}

/* file: -C (--compile) writes a compiled magic database into the working directory -- a workspace mutation outside apply_patch
 * and the change ledger.  A cluster is scanned up to the first option that takes the rest of the word as its value. */
static BOOL PCCommandFileArgumentCompiles(NSString *argument)
{
    if ([argument length] > 1U && [argument hasPrefix:@"-"] && ![argument hasPrefix:@"--"]) {
        NSUInteger k;
        for (k = 1U; k < [argument length]; k++) {
            unichar c = [argument characterAtIndex:k];
            if (c == 'C') return YES;
            if (c == 'f' || c == 'F' || c == 'm' || c == 'e' || c == 'P') return NO;
        }
        return NO;
    }
    return PCCommandLongOptionMatches(argument, @"--compile", 3U);
}

@implementation PCCommandPolicy

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self)
        _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
    return self;
}

- (NSString *)basenameForExecutable:(NSString *)executable
{
    return [[executable lastPathComponent] lowercaseString];
}

- (BOOL)isAllowedCommandName:(NSString *)name
{
    static NSArray *allowed = nil;

    if (allowed == nil) {
        allowed = [[NSArray alloc] initWithObjects:
            @"nm", @"otool", @"lipo",
            @"file", @"strings", @"grep", @"find",
            @"diff", @"cmp", @"arch", @"uname", @"sw_vers",
            @"which",
            @"c++filt",   /* IR1 T-14: pure symbol demangler (reads its arguments or stdin, writes stdout only) */
            @"ps",        /* 20 Dec (owner): read-only local process inspection at every authority level; reads the process table only */
            nil];
    }

    return [allowed containsObject:name];
}

/* G5C16 R3 (provenance A.2 row "PCPolicyEngine and PCCommandPolicy decisions"): a denial carries the declared refusal
 * fields (provenance, disposition, mutation NONE, mutation_records [], invariant NONE, host_facts {}, emitter
 * COMMAND_POLICY) built by the declaration constructor, plus the decision keys allowed = NO, code and message.  Every
 * command-policy denial is the model's argument choice (MODEL_INPUT). */
- (NSDictionary *)modelDenial:(NSString *)code provenance:(int)provenance disposition:(int)disposition message:(NSString *)message
{
    NSString *text = (message != nil ? message : @"Command denied.");
    return PCRefusalWithExtras(PCRefusalModel(@"COMMAND_POLICY", code, provenance, disposition, text),
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO], @"allowed", text, @"message", nil]);
}

- (BOOL)isApprovedExecutablePath:(NSString *)executable name:(NSString *)name
{
    if (![executable isKindOfClass:[NSString class]] ||
        ![executable hasPrefix:@"/"] || ![self isAllowedCommandName:name])
        return NO;

    NSString *canonical = [[[executable stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([canonical length] == 0 ||
        ![[NSFileManager defaultManager] isExecutableFileAtPath:canonical])
        return NO;

    NSString *canonicalName = [[canonical lastPathComponent] lowercaseString];
    if (![canonicalName isEqualToString:name])
        return NO;

    NSArray *approvedRoots = [NSArray arrayWithObjects:
        @"/usr/bin", @"/bin", @"/usr/sbin", @"/sbin", @"/Developer/usr/bin", nil];
    NSString *parent = [canonical stringByDeletingLastPathComponent];
    return [approvedRoots containsObject:parent];
}

- (NSDictionary *)decisionForExecutable:(NSString *)executable
                              arguments:(NSArray *)arguments
                       currentDirectory:(NSString *)currentDirectory
{
    if ([executable length] == 0) {
        return [self modelDenial:@"COMMAND_MISSING" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"No executable was supplied."];
    }

    NSString *name = [self basenameForExecutable:executable];

    if ([name isEqualToString:@"sudo"] ||
        [name isEqualToString:@"su"] ||
        [name isEqualToString:@"rm"] ||
        [name isEqualToString:@"mv"] ||
        [name isEqualToString:@"cp"] ||
        [name isEqualToString:@"chmod"] ||
        [name isEqualToString:@"chown"] ||
        [name isEqualToString:@"kill"] ||
        [name isEqualToString:@"killall"] ||
        [name isEqualToString:@"launchctl"] ||
        [name isEqualToString:@"reboot"] ||
        [name isEqualToString:@"shutdown"] ||
        [name isEqualToString:@"diskutil"]) {
        return [self modelDenial:@"COMMAND_HARD_DENY" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"That command is outside Pantheon Code's Agent command boundary."];
    }

    if (![self isAllowedCommandName:name]) {
        return [self modelDenial:@"COMMAND_NOT_ALLOWLISTED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:[NSString stringWithFormat:
                @"'%@' is not in the Agent toolchain allowlist. Use the human Terminal for arbitrary shell work.", name]];
    }

    if (![self isApprovedExecutablePath:executable name:name]) {
        return [self modelDenial:@"COMMAND_EXECUTABLE_ORIGIN_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"The Agent command must resolve to the approved system/developer tool, not merely share an allowed basename."];
    }

    /* COMMAND_BOUNDARY_ARCH_OPERAND.
     * On Mac OS X, arch(1) with any operand is a program launcher
     * ("arch [-arch_name | -arch name]... prog [args...]"), so every operand
     * form escapes the read-only allowlist into arbitrary execution.  Only the
     * bare, read-only "print the machine architecture" form is admitted. */
    if ([name isEqualToString:@"arch"] && [arguments count] > 0U) {
        return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"arch with operands executes another program; only bare arch (print architecture) is inside the read-only Agent command boundary."];
    }

    NSString *cwd = [[[currentDirectory stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *root = [[[_workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];

    if ([cwd length] == 0 || [root length] == 0 ||
        !([cwd isEqualToString:root] ||
          [cwd hasPrefix:[root stringByAppendingString:@"/"]])) {
        return [self modelDenial:@"COMMAND_CWD_OUTSIDE_WORKSPACE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                          message:@"Agent commands must run inside the opened workspace."];
    }

    NSEnumerator *enumerator = [arguments objectEnumerator];
    id value = nil;
    NSString *previousArgument = nil;   /* Rev5 F2-001: two-token option forms (grep -d recurse) */

    while ((value = [enumerator nextObject]) != nil) {
        NSString *argument = (NSString *)value;
        NSString *priorArgument = previousArgument;
        previousArgument = argument;

        if ([name isEqualToString:@"find"]) {
            NSString *lower = [argument lowercaseString];
            if ([lower hasPrefix:@"-exec"] ||
                [lower hasPrefix:@"-ok"] ||
                [lower hasPrefix:@"-fprint"] ||
                [lower hasPrefix:@"-fprintf"] ||
                [lower hasPrefix:@"-fls"] ||
                [lower isEqualToString:@"-delete"] ||
                PCCommandFindArgumentFollowsLinks(argument) ||   /* D18-11, W2P1-02: no symlink-following traversal, in any cluster */
                [lower isEqualToString:@"-follow"]) {
                return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                  message:@"A find argument resembles an execution, output-writing or link-following form that this boundary does not support. Use search_text or nonmutating find without link following."];
            }
        }

        if ([name isEqualToString:@"lipo"]) {
            NSString *lower = [argument lowercaseString];
            if ([lower isEqualToString:@"-create"] ||
                [lower isEqualToString:@"-replace"] ||
                [lower isEqualToString:@"-remove"] ||
                [lower isEqualToString:@"-output"] ||
                [lower isEqualToString:@"-extract"] ||
                [lower isEqualToString:@"-extract_family"] ||
                [lower isEqualToString:@"-thin"]) {
                return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                  message:@"Mutating or output-producing lipo forms are outside the Agent command boundary."];
            }
        }

        if ([name isEqualToString:@"grep"]) {
            /* Rev5 (Haiku F2-001, widened; closure W1-27-001): Leopard's /usr/bin/grep is GNU grep 2.5.1, where -r follows EVERY
             * symlink (only grep 2.12+ stopped that), and it has no option to stay off them.  A symlink inside the workspace that points
             * outside it would therefore be read by any recursive grep.  Every recursive form -- short clusters, long options and their
             * getopt abbreviations, -d/--directories recurse -- is outside the boundary; search_text searches the workspace without
             * following links out of it. */
            if (PCCommandGrepArgumentRecurses(argument, priorArgument)) {
                return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                  message:@"A grep argument resembles a recursive option that this boundary does not support because recursion can follow links outside the workspace. Use search_text or grep named files."];
            }
            if (PCCommandGrepArgumentNamesPatternFile(argument)) {
                return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                  message:@"A grep argument resembles a pattern-file option that this boundary does not support. Use search_text or a pattern that does not resemble a pattern-file option."];
            }
        }

        /* Rev6 V1 (W2P1-03): recursive diff follows symbolic links out of the workspace, as recursive grep does. */
        if ([name isEqualToString:@"diff"] && PCCommandDiffArgumentRecurses(argument)) {
            return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"A diff argument resembles a recursive option that this boundary does not support because recursion can follow links outside the workspace. Compare named files or directories without recursion."];
        }

        /* Rev6 V1: file -f reads the names of the files to examine from another file, outside the path rule. */
        if ([name isEqualToString:@"file"] && PCCommandFileArgumentNamesFileList(argument)) {
            return [self modelDenial:@"COMMAND_CAPABILITY_LANGUAGE_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"A file argument resembles name-file indirection that this boundary does not support. Name the files to examine directly."];
        }

        /* Rev5 closure (Haiku F2-014, W1-27-003): file -C writes a compiled magic database into the working directory. */
        if ([name isEqualToString:@"file"] && PCCommandFileArgumentCompiles(argument)) {
            return [self modelDenial:@"COMMAND_MUTATING_FLAG_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                              message:@"A file argument resembles -C, which this read-only boundary does not support because it can write a compiled magic database. Use file without -C."];
        }

        {   /* the path rule for every position a path can take in this word (Rev6 V1: one method, also used by the DYLD observation) */
            NSDictionary *denial = [self pathDenialForArgument:argument command:name currentDirectory:cwd root:root];
            if (denial != nil) return denial;
        }


    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"allowed",
        @"COMMAND_ALLOWED", @"code",
        @"Command is within the Agent toolchain boundary.", @"message", nil];
}

/* The path rule for one argument word, in every position a path value can take (see PCCommandArgumentPathValue).  `name` is the
 * command (diff adds its directory-entry rule), or nil.  Rev6 V1 (EX-01): exposed as -pathDenialForArgument:currentDirectory: so a
 * launch of a model-chosen executable (binary_lab_capture_runtime_observation DYLD_DIAGNOSTIC) holds its arguments to the same rule. */
- (NSDictionary *)pathDenialForArgument:(NSString *)argument command:(NSString *)name currentDirectory:(NSString *)cwd root:(NSString *)root
{
    if ([[argument pathComponents] containsObject:@".."]) {
        return [self modelDenial:@"COMMAND_PATH_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                         message:@"A candidate argument value resembles a parent-directory path, which this boundary does not support. Use a workspace-relative path or search_text for a literal pattern."];
    }

    /* D18-11 / Rev5 closure (Haiku F2-002): one path rule for every position a path value can take -- a plain word, a long
     * option's "=value" and a short option's attached value (file -m/etc/magic).  Before, the absolute-path and symlink checks
     * ran only for words not starting with '-', and the long-option form had no symlink check. */
    {
        NSUInteger valueIndex = 0U;
        NSString *pathValue = nil;
        while ((pathValue = PCCommandArgumentPathValue(argument, valueIndex++)) != nil) {
            NSDictionary *denial = [self pathDenialForValue:pathValue currentDirectory:cwd root:root];
            if (denial == nil && [name isEqualToString:@"diff"])
                denial = [self directoryEntryDenialForValue:pathValue currentDirectory:cwd root:root];
            if (denial != nil) return denial;
        }
        /* Rev6 V1: two more positions a path can take.  A word that starts with '-' is a file operand after "--" (grep x -- -f,
         * where -f is a link out of the workspace); "@FILE" is a response file that libiberty tools (c++filt) read as arguments. */
        {
            NSDictionary *denial = nil;
            if ([argument hasPrefix:@"-"])
                denial = [self pathDenialForValue:argument currentDirectory:cwd root:root];
            else if ([argument length] > 1U && [argument hasPrefix:@"@"])
                denial = [self pathDenialForValue:[argument substringFromIndex:1U] currentDirectory:cwd root:root];
            if (denial != nil) return denial;
        }
    }
    return nil;
}

- (NSDictionary *)pathDenialForArgument:(NSString *)argument currentDirectory:(NSString *)currentDirectory
{
    NSString *cwd = [[[currentDirectory stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *root = [[[_workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([cwd length] == 0 || [root length] == 0)
        return [self modelDenial:@"COMMAND_CWD_OUTSIDE_WORKSPACE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                         message:@"Agent commands must run inside the opened workspace."];
    return [self pathDenialForArgument:argument command:nil currentDirectory:cwd root:root];
}

/* The path rule for one value (see PCCommandArgumentPathValue): no parent-directory component; an absolute value must resolve inside
 * the workspace; a relative value that names an existing path must not resolve (through symlinks) outside it.  Non-path literals
 * such as grep patterns do not exist as files and pass. */
- (NSDictionary *)pathDenialForValue:(NSString *)value currentDirectory:(NSString *)cwd root:(NSString *)root
{
    NSString *inside = [root stringByAppendingString:@"/"];
    if ([value length] == 0U) return nil;
    if ([[value pathComponents] containsObject:@".."])
        return [self modelDenial:@"COMMAND_PATH_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                         message:@"A candidate argument value resembles a parent-directory path, which this boundary does not support. Use a workspace-relative path or search_text for a literal pattern."];
    if ([value hasPrefix:@"/"]) {
        NSString *canonical = [[[value stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (!([canonical isEqualToString:root] || [canonical hasPrefix:inside]))
            return [self modelDenial:@"COMMAND_ABSOLUTE_PATH_DENIED" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                             message:@"A candidate argument value resembles an absolute path outside the workspace. Use a workspace-relative path or search_text for a literal pattern."];
        return nil;
    }
    {   /* Rev6 V1: a relative value is checked whatever its first character (an option word that is not a path does not exist). */
        NSString *candidate = [cwd stringByAppendingPathComponent:value];
        if ([[NSFileManager defaultManager] fileExistsAtPath:candidate]) {
            NSString *canonical = [[[candidate stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
            if (!([canonical isEqualToString:root] || [canonical hasPrefix:inside]))
                return [self modelDenial:@"COMMAND_SYMLINK_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                                 message:@"A candidate argument value resolves outside the workspace. Use a contained path or search_text for a literal pattern."];
        }
    }
    return nil;
}

/* Rev6 V1 (W2P1-03): diff given a directory operand (diff DIR1 DIR2, diff FILE DIR) opens DIR/<entry> for the entries it compares and
 * follows symbolic links (stat), even without -r.  Each entry of a directory operand is held to the same rule as an argument. */
- (NSDictionary *)directoryEntryDenialForValue:(NSString *)value currentDirectory:(NSString *)cwd root:(NSString *)root
{
    NSString *inside = [root stringByAppendingString:@"/"];
    NSString *directory = ([value hasPrefix:@"/"] ? value : [cwd stringByAppendingPathComponent:value]);
    if ([value length] == 0U) return nil;
    const char *directoryBytes=[directory fileSystemRepresentation];
    if (directoryBytes==NULL) {
        NSDictionary *facts=[NSDictionary dictionaryWithObject:@"path_encoding" forKey:@"operation"];
        return PCRefusalHost(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",@"COMMAND_DIRECTORY_INVENTORY_AVAILABLE",facts,@"The diff directory path cannot be represented; directory inventory is unavailable.");
    }
    struct stat status;
    if (stat(directoryBytes,&status)!=0) {
        int savedErrno=errno;
        if (savedErrno==ENOENT || savedErrno==ENOTDIR) return nil;
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"stat",@"operation",[NSNumber numberWithInt:savedErrno],@"errno",nil];
        if ([directory length]<=512U) [facts setObject:directory forKey:@"directory"];
        return PCRefusalHost(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",@"COMMAND_DIRECTORY_INVENTORY_AVAILABLE",facts,@"The diff directory could not be examined; directory inventory is unavailable.");
    }
    if (!S_ISDIR(status.st_mode)) return nil;
    NSError *inventoryError=nil;
    NSArray *entries = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:&inventoryError];
    if (entries==nil) {
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObject:@"enumerate" forKey:@"operation"];
        if ([directory length]<=512U) [facts setObject:directory forKey:@"directory"];
        NSString *domain=[inventoryError domain];
        if ([domain isKindOfClass:[NSString class]] && [domain length]<=128U) [facts setObject:domain forKey:@"error_domain"];
        if (inventoryError!=nil) [facts setObject:[NSNumber numberWithInteger:[inventoryError code]] forKey:@"error_code"];
        return PCRefusalHost(@"COMMAND_POLICY",@"COMMAND_HOST_OPERATION_FAILED",@"COMMAND_DIRECTORY_INVENTORY_AVAILABLE",facts,@"The diff directory could not be listed; directory inventory is unavailable.");
    }
    NSEnumerator *entryEnumerator = [entries objectEnumerator];
    NSString *entry = nil;
    while ((entry = [entryEnumerator nextObject]) != nil) {
        NSString *canonical = [[[[directory stringByAppendingPathComponent:entry] stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if (!([canonical isEqualToString:root] || [canonical hasPrefix:inside]))
            return [self modelDenial:@"COMMAND_SYMLINK_ESCAPE" provenance:PC_PROV_MODEL_INPUT disposition:PC_DISP_MODEL_OBLIGATION
                             message:@"A candidate diff argument names a directory containing an entry that resolves outside the workspace. Compare contained named files, or omit an option-like label."];
    }
    return nil;
}

- (void)dealloc
{
    [_workspaceRoot release];
    [super dealloc];
}

@end
