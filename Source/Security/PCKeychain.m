#import "PCKeychain.h"
#import <Security/Security.h>
#include <string.h>

static const char *PCKeychainAccount = "PantheonCodeUser";

@interface PCKeychain (Private)
+ (NSError *)errorForStatus:(OSStatus)status description:(NSString *)description;
@end

@implementation PCKeychain

+ (NSError *)errorForStatus:(OSStatus)status description:(NSString *)description
{
    NSDictionary *info = [NSDictionary dictionaryWithObject:description
                                                      forKey:NSLocalizedDescriptionKey];
    return [NSError errorWithDomain:@"PantheonCodeKeychainErrorDomain"
                               code:(NSInteger)status
                           userInfo:info];
}

+ (NSString *)secretForService:(NSString *)service error:(NSError **)error
{
    if (error != NULL) *error = nil;
    if (service == nil || [service length] == 0) return nil;

    const char *serviceUTF8 = [service UTF8String];
    UInt32 passwordLength = 0;
    void *passwordData = NULL;

    OSStatus status = SecKeychainFindGenericPassword(NULL,
                                                      (UInt32)strlen(serviceUTF8), serviceUTF8,
                                                      (UInt32)strlen(PCKeychainAccount), PCKeychainAccount,
                                                      &passwordLength, &passwordData,
                                                      NULL);
    if (status == errSecItemNotFound) {
        if (passwordData != NULL) SecKeychainItemFreeContent(NULL, passwordData);
        return nil;
    }
    if (status != noErr || passwordData == NULL) {
        if (passwordData != NULL) SecKeychainItemFreeContent(NULL, passwordData);
        if (error != NULL)
            *error = [self errorForStatus:(status != noErr ? status : errSecItemNotFound)
                              description:@"Pantheon Code could not read this secret from Keychain."];
        return nil;
    }

    NSString *secret = [[[NSString alloc] initWithBytes:passwordData
                                                 length:passwordLength
                                               encoding:NSUTF8StringEncoding] autorelease];
    SecKeychainItemFreeContent(NULL, passwordData);
    if (secret == nil && error != NULL)
        *error = [self errorForStatus:(OSStatus)-1
                          description:@"The Keychain item is not valid UTF-8 text."];
    return secret;
}

+ (BOOL)setSecret:(NSString *)secret forService:(NSString *)service error:(NSError **)error
{
    if (service == nil || [service length] == 0) {
        if (error != NULL)
            *error = [self errorForStatus:(OSStatus)-1 description:@"No Keychain service was supplied."];
        return NO;
    }

    NSString *trimmed = [secret stringByTrimmingCharactersInSet:
                         [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed == nil || [trimmed length] == 0) {
        return [self deleteSecretForService:service error:error];
    }

    const char *serviceUTF8 = [service UTF8String];
    const char *secretUTF8 = [trimmed UTF8String];
    UInt32 dataLength = (UInt32)strlen(secretUTF8);
    SecKeychainItemRef item = NULL;

    OSStatus status = SecKeychainFindGenericPassword(NULL,
                                                      (UInt32)strlen(serviceUTF8), serviceUTF8,
                                                      (UInt32)strlen(PCKeychainAccount), PCKeychainAccount,
                                                      NULL, NULL, &item);

    if (status == noErr && item != NULL) {
        status = SecKeychainItemModifyAttributesAndData(item, NULL, dataLength, secretUTF8);
        CFRelease(item);
    } else if (status == errSecItemNotFound) {
        status = SecKeychainAddGenericPassword(NULL,
                                                (UInt32)strlen(serviceUTF8), serviceUTF8,
                                                (UInt32)strlen(PCKeychainAccount), PCKeychainAccount,
                                                dataLength, secretUTF8,
                                                NULL);
    } else if (item != NULL) {
        CFRelease(item);
    }

    if (status != noErr) {
        if (error != NULL) {
            *error = [self errorForStatus:status
                              description:@"Pantheon Code could not save this provider API key in Keychain."];
        }
        return NO;
    }
    return YES;
}

+ (BOOL)deleteSecretForService:(NSString *)service error:(NSError **)error
{
    if (service == nil || [service length] == 0) return YES;

    const char *serviceUTF8 = [service UTF8String];
    SecKeychainItemRef item = NULL;

    OSStatus status = SecKeychainFindGenericPassword(NULL,
                                                      (UInt32)strlen(serviceUTF8), serviceUTF8,
                                                      (UInt32)strlen(PCKeychainAccount), PCKeychainAccount,
                                                      NULL, NULL, &item);

    if (status == errSecItemNotFound) return YES;

    if (status == noErr && item != NULL) {
        status = SecKeychainItemDelete(item);
        CFRelease(item);
    } else if (item != NULL) {
        CFRelease(item);
    }

    if (status != noErr) {
        if (error != NULL) {
            *error = [self errorForStatus:status
                              description:@"Pantheon Code could not remove this provider API key from Keychain."];
        }
        return NO;
    }
    return YES;
}

@end
