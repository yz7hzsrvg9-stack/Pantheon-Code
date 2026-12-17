#import <Cocoa/Cocoa.h>

/*
 * Parser for the GDB/MI record forms qualified against Apple gdb-967 on
 * Leopard.  It is intentionally tolerant: records that cannot be classified
 * are returned as UNCLASSIFIED_DEBUGGER_OUTPUT and are never discarded.
 */
@interface PCDebuggerMIParser : NSObject
{
}

+ (NSDictionary *)recordFromLine:(NSString *)line;

@end
