#import <Cocoa/Cocoa.h>

@interface PCKeychain : NSObject

/* D18-03: returns the secret, or nil.  nil with *error == nil means no item is
 * stored (errSecItemNotFound).  nil with *error set means the Keychain could not
 * be read (locked, access denied, user cancelled ...): a host failure that the
 * caller must never treat as "no key configured". */
+ (NSString *)secretForService:(NSString *)service error:(NSError **)error;
+ (BOOL)setSecret:(NSString *)secret forService:(NSString *)service error:(NSError **)error;
+ (BOOL)deleteSecretForService:(NSString *)service error:(NSError **)error;

@end
