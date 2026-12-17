#ifndef PC_REGIONAL_DATE_H
#define PC_REGIONAL_DATE_H
#import <Foundation/Foundation.h>

/* Display-only formatting: region supplies date order; time remains 24-hour. */
static inline NSString *PCRegionalDateForLocale(NSDate *date, NSLocale *locale)
{
    NSDateFormatter *formatter;
    NSString *result;
    if (date == nil) return @"";
    formatter = [[[NSDateFormatter alloc] init] autorelease];
    if (locale != nil) [formatter setLocale:locale];
    [formatter setDateStyle:NSDateFormatterShortStyle];
    [formatter setTimeStyle:NSDateFormatterNoStyle];
    result = [formatter stringFromDate:date];
    if ([result length] == 0U) {
        [formatter setDateFormat:@"dd/MM/yyyy"];
        result = [formatter stringFromDate:date];
    }
    return (result != nil ? result : @"");
}
static inline NSString *PCRegionalDate(NSDate *date)
{
    return PCRegionalDateForLocale(date, [NSLocale currentLocale]);
}
static inline NSString *PCRegionalTime(NSDate *date)
{
    NSDateFormatter *formatter;
    if (date == nil) return @"";
    formatter = [[[NSDateFormatter alloc] init] autorelease];
    [formatter setDateFormat:@"HH:mm"];
    return [formatter stringFromDate:date];
}
static inline NSString *PCRegionalDateTime(NSDate *date)
{
    if (date == nil) return @"";
    return [NSString stringWithFormat:@"%@ %@", PCRegionalDate(date), PCRegionalTime(date)];
}
#endif
