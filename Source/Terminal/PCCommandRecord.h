#import <Cocoa/Cocoa.h>

@interface PCCommandRecord : NSObject
{
    NSMutableDictionary *_dictionary;
}

- (id)initWithDictionary:(NSDictionary *)dictionary;
- (id)objectForKey:(NSString *)key;
- (void)setObject:(id)object forKey:(NSString *)key;

+ (NSString *)redactedString:(NSString *)string;

@end
