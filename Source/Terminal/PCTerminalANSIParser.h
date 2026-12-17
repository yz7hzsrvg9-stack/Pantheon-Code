#import <Cocoa/Cocoa.h>

@interface PCTerminalANSIParser : NSObject
{
    int _state;
    NSMutableString *_sequence;
    unsigned char _utf8Carry[3];
    NSUInteger _utf8CarryLength;
    BOOL _pendingCR;
}

- (NSString *)consumeData:(NSData *)data;
- (void)reset;
- (NSString *)finish;

@end
