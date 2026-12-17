#import "PCTerminalANSIParser.h"

@implementation PCTerminalANSIParser

- (id)init
{
    self = [super init];
    if (self) {
        _state = 0;
        _sequence = [[NSMutableString alloc] init];
    }
    return self;
}

- (void)reset
{
    _state = 0;
    [_sequence setString:@""];
    _utf8CarryLength=0;
    _pendingCR=NO;
}

- (NSString *)consumeText:(NSString *)text
{
    NSMutableString *out = [NSMutableString string];
    NSUInteger i;

    for (i = 0; i < [text length]; i++) {
        unichar c = [text characterAtIndex:i];
        if (_pendingCR) {
            [out appendString:@"\n"]; _pendingCR=NO;
            if (c=='\n') continue;
        }

        if (_state == 0) {
            if (c == 0x1b) {
                _state = 1;
                [_sequence setString:@""];
            }
            else if (c == '\r') {
                _pendingCR=YES;
            }
            else if (c == '\b') {
                [out appendString:@"\b"];
            }
            else if (c == 0x07) {
                /* Bell is acknowledged but not rendered as text. */
            }
            else {
                [out appendFormat:@"%C", c];
            }
        }
        else if (_state == 1) {
            if (c == '[') {
                _state = 2;
                [_sequence setString:@""];
            }
            else {
                /* Single-character escape sequence: consume it. */
                _state = 0;
            }
        }
        else {
            [_sequence appendFormat:@"%C", c];

            /* CSI sequences terminate with a byte in 0x40...0x7e. */
            if (c >= 0x40 && c <= 0x7e) {
                /* SGR colour/style, cursor movement and erase commands are
                 * deliberately consumed. The NSTextView terminal presents
                 * readable command evidence without reproducing every VT100
                 * screen-addressing feature. */
                _state = 0;
                [_sequence setString:@""];
            }
            else if ([_sequence length] > 64) {
                _state = 0;
                [_sequence setString:@""];
            }
        }
    }

    return out;
}

- (NSString *)consumeData:(NSData *)data
{
    if ([data length]==0) return @"";
    NSMutableData *input=[NSMutableData dataWithBytes:_utf8Carry length:_utf8CarryLength];
    [input appendData:data]; _utf8CarryLength=0;
    const unsigned char *bytes=[input bytes]; NSUInteger length=[input length], i=0, used=0;
    unichar run[1024];
    NSMutableString *text=[NSMutableString string];
    while (i<length) {
        unsigned char c=bytes[i]; NSUInteger need=0, j;
        if (c<0x80U) need=1;
        else if (c>=0xc2U && c<=0xdfU) need=2;
        else if (c>=0xe0U && c<=0xefU) need=3;
        else if (c>=0xf0U && c<=0xf4U) need=4;
        BOOL valid=(need>0);
        for (j=1; valid && j<need && i+j<length; j++) if ((bytes[i+j]&0xc0U)!=0x80U) valid=NO;
        if (valid && need>1 && i+1<length && ((c==0xe0U && bytes[i+1]<0xa0U) || (c==0xedU && bytes[i+1]>=0xa0U) || (c==0xf0U && bytes[i+1]<0x90U) || (c==0xf4U && bytes[i+1]>=0x90U))) valid=NO;
        if (valid && i+need>length) { _utf8CarryLength=length-i; memcpy(_utf8Carry,bytes+i,_utf8CarryLength); break; }
        if (!valid) {
            if (used>0) { [text appendString:[[[NSString alloc] initWithCharacters:run length:used] autorelease]]; used=0; }
            NSString *legacy=[[NSString alloc] initWithBytes:bytes+i length:1 encoding:NSMacOSRomanStringEncoding];
            if (legacy!=nil) [text appendString:legacy];
            [legacy release];
            i++; continue;
        }
        unsigned long scalar=(need==1 ? c : (c & (0x7fU >> need)));
        for (j=1;j<need;j++) scalar=(scalar<<6)|(bytes[i+j]&0x3fU);
        if (used+2U>sizeof(run)/sizeof(run[0])) { [text appendString:[[[NSString alloc] initWithCharacters:run length:used] autorelease]]; used=0; }
        if (scalar<=0xffffUL) run[used++]=(unichar)scalar;
        else { scalar-=0x10000UL; run[used++]=(unichar)(0xd800U+(scalar>>10)); run[used++]=(unichar)(0xdc00U+(scalar&0x3ffU)); }
        i+=need;
    }
    if (used>0) [text appendString:[[[NSString alloc] initWithCharacters:run length:used] autorelease]];
    return [self consumeText:text];
}

- (NSString *)finish
{
    NSMutableString *out=[NSMutableString string];
    if (_utf8CarryLength>0) {
        NSString *legacy=[[[NSString alloc] initWithBytes:_utf8Carry length:_utf8CarryLength encoding:NSMacOSRomanStringEncoding] autorelease];
        _utf8CarryLength=0;
        if (legacy!=nil) [out appendString:[self consumeText:legacy]];
    }
    if (_pendingCR) { [out appendString:@"\n"]; _pendingCR=NO; }
    return out;
}

- (void)dealloc
{
    [_sequence release];
    [super dealloc];
}

@end
