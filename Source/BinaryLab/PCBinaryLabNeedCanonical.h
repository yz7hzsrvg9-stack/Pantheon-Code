/* Shared canonical values for stated-need request creation and retry matching.
 * These are representation defaults, not a scientific or authorization gate. */
#import <Foundation/Foundation.h>
static NSString *PCBLNeedOrigin(id value)
{
    NSString *s=([value isKindOfClass:[NSString class]] ? [(NSString *)value uppercaseString] : @"");
    return [s length]>0U ? s : @"UNSPECIFIED";
}
static NSString *PCBLNeedDerivation(id value)
{
    NSString *s=([value isKindOfClass:[NSString class]] ? [(NSString *)value uppercaseString] : @"");
    return [s length]>0U ? s : @"UNSPECIFIED";
}
static NSString *PCBLNeedOptionalText(id value)
{
    if (![value isKindOfClass:[NSString class]] || [[value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) return @"";
    return value;
}
static NSString *PCBLNeedAction(id value)
{
    NSString *s=PCBLNeedOptionalText(value);
    return [s length]>0U ? s : @"Run the Pantheon acquisition packet on the target and return its Results folder unchanged.";
}
