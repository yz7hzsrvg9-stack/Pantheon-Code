/* Pure validation shared by target-profile consumers. Legacy profiles may
 * omit hardwareModel; a malformed present value is not an empty model. */
#ifndef PC_BINARY_LAB_TARGET_PROFILE_AUTHORITY_H
#define PC_BINARY_LAB_TARGET_PROFILE_AUTHORITY_H
#import <Foundation/Foundation.h>

static inline BOOL PCBLTargetProfileHasText(id value)
{
    return [value isKindOfClass:[NSString class]] &&
        [[(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]>0U;
}

static inline BOOL PCBLRetainedTargetProfileTupleReadable(id value)
{
    if (![value isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *profile=(NSDictionary *)value;
    id hardware=[profile objectForKey:@"hardwareModel"];
    return PCBLTargetProfileHasText([profile objectForKey:@"osFamily"]) &&
        PCBLTargetProfileHasText([profile objectForKey:@"architecture"]) &&
        (hardware==nil || [hardware isKindOfClass:[NSString class]]);
}

static inline BOOL PCBLRetainedTargetProfileMatchesIdentity(NSDictionary *profile, NSDictionary *target)
{
    if (!PCBLRetainedTargetProfileTupleReadable(profile) || ![target isKindOfClass:[NSDictionary class]]) return NO;
    NSString *family=[target objectForKey:@"productVersionFamily"], *architecture=[target objectForKey:@"architecture"];
    id hardware=[target objectForKey:@"hardwareModel"], profileHardware=[profile objectForKey:@"hardwareModel"];
    if (!PCBLTargetProfileHasText(family) || !PCBLTargetProfileHasText(architecture) ||
        (hardware!=nil && ![hardware isKindOfClass:[NSString class]])) return NO;
    if ([family caseInsensitiveCompare:[profile objectForKey:@"osFamily"]]!=NSOrderedSame ||
        [architecture caseInsensitiveCompare:[profile objectForKey:@"architecture"]]!=NSOrderedSame) return NO;
    if (PCBLTargetProfileHasText(hardware) || PCBLTargetProfileHasText(profileHardware))
        return PCBLTargetProfileHasText(hardware) && PCBLTargetProfileHasText(profileHardware) && [hardware isEqual:profileHardware];
    return YES;
}
#endif
