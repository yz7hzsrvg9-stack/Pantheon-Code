/* RC585 Rev5 (Haiku W1-12-001 family): a bundle's CFBundleExecutable comes from a file Pantheon did not write (a kext, an app, a
 * downloaded corpus).  It names ONE file in Contents/MacOS; joined into a path, a value carrying a separator or a parent reference
 * would escape the bundle (read, hash or WRITE outside it).  Every site that joins it into a path asks this one predicate first;
 * a value that is not a plain file name is treated exactly as a missing one.  Header-only so each translation unit stays standalone. */
#ifndef PC_BUNDLE_EXECUTABLE_NAME_H
#define PC_BUNDLE_EXECUTABLE_NAME_H
#import <Foundation/Foundation.h>

static inline BOOL PCBundleExecutableNameIsPlain(id name)
{
    NSUInteger i, n;
    if (![name isKindOfClass:[NSString class]]) return NO;
    n = [(NSString *)name length];
    if (n == 0U || n > 255U) return NO;
    if ([(NSString *)name isEqualToString:@"."] || [(NSString *)name isEqualToString:@".."]) return NO;
    for (i = 0U; i < n; i++) {
        unichar c = [(NSString *)name characterAtIndex:i];
        if (c == '/' || c < 0x20U || c == 0x7fU) return NO;   /* separator, NUL and control characters */
    }
    return YES;
}
#endif
