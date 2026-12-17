#define PCJSON_MAX_NESTING 96U
//
//  PCJSON.h
//  Pantheon Code
//
//  Hand-rolled JSON encoder/decoder. NSJSONSerialization does not
//  exist until Mac OS X 10.7 -- nowhere close to available on Tiger
//  -- so this class fills that gap using only Foundation classes
//  that have existed since 10.0/10.3: NSString, NSDictionary,
//  NSArray, NSNumber, NSNull.
//
//  Written in Objective-C 1.0 style throughout (no @property, no
//  fast enumeration) since those are Objective-C 2.0 features tied
//  to Leopard's compiler/runtime, unavailable in gcc-4.0 on Tiger.
//
//  Type mapping:
//    JSON object  <-> NSDictionary (keys are always NSString)
//    JSON array   <-> NSArray
//    JSON string  <-> NSString
//    JSON number  <-> NSNumber (integer -> numberWithLongLong:,
//                               fractional/exponent -> numberWithDouble:)
//    JSON true/false <-> NSNumber numberWithBool:
//    JSON null    <-> NSNull
//
//  IMPORTANT convention: since there is no reliable way to ask an
//  arbitrary NSNumber "were you created as a BOOL or an int", this
//  class treats an NSNumber as a JSON boolean when encoding if it is
//  one of the shared +numberWithBool: singletons (identity, which holds
//  on every Foundation), or has the signed-char BOOL encoding "c"
//  (Apple). The GNUstep BOOL encoding is "C", so the singleton test is
//  the portable rule. This is reliable as long as the codebase
//  consistently uses +numberWithBool: for actual booleans and
//  +numberWithInt:/+numberWithLongLong:/+numberWithDouble: for
//  everything else -- which Pantheon does throughout.
//

#import <Foundation/Foundation.h>

@interface PCJSON : NSObject
{
}

// Serializes a Foundation object graph (NSDictionary/NSArray at the
// root, containing NSString/NSNumber/NSNull/NSDate/nested
// NSDictionary/NSArray) into a JSON-formatted NSString.  An NSDate is
// written as a UTC ISO-8601 string.  Rev5 closure S5 (W1-21-013): it
// never returns nil; an object of any other class is logged and
// written as null (the old comment promised nil, which no caller
// handled).
+ (NSString *)stringify:(id)object;

// Parses UTF-8 encoded JSON bytes into a Foundation object graph.
// Returns nil on malformed JSON; if errorMessage is non-NULL, a
// human-readable description of what went wrong is placed there
// (autoreleased NSString, do not release it yourself).
+ (id)parseJSONData:(NSData *)jsonData error:(NSString **)errorMessage;

// Strict bounded UTF-8 input for Pharos documents. Rejects duplicate keys
// without changing the behaviour of existing JSON callers.
+ (id)parseStrictJSONData:(NSData *)jsonData error:(NSString **)errorMessage;
// As above, also returning the exact JSON number token at each numeric path.
+ (id)parseStrictJSONData:(NSData *)jsonData numericTokens:(NSDictionary **)tokens error:(NSString **)errorMessage;

// Convenience wrapper -- encodes `jsonString` as UTF-8 and parses it.
+ (id)parseJSONString:(NSString *)jsonString error:(NSString **)errorMessage;

/* Optional transient lexical facts for numeric leaves. Keys are arrays of
 * decoded object keys and zero-based array indexes; values are exact JSON
 * number tokens. The map is not part of the parsed object or its persistence. */
/* With nonfinitePaths supplied, those paths contain zero placeholders; the
 * caller must reject each path unless its exact token is independently refused.
 * A NULL nonfinitePaths retains the ordinary out-of-range parse failure. */
+ (id)parseJSONString:(NSString *)jsonString numericTokens:(NSDictionary **)tokens
       nonfinitePaths:(NSArray **)nonfinitePaths error:(NSString **)errorMessage;

@end
