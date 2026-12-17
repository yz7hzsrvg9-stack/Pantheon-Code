/* PCCapabilityDefinitions.h -- see PCCapabilityDefinitions.m.  Class methods only. */
#import <Foundation/Foundation.h>

@interface PCCapabilityDefinitions : NSObject
+ (NSArray *)allCanonicalRecords;                         /* every capability's record, built once (all groups) */
+ (NSDictionary *)recordNamed:(NSString *)name;            /* nil for an unknown name */
+ (NSArray *)readOnlyToolDefinitions;
+ (NSArray *)writeToolDefinitions;
+ (NSArray *)buildToolDefinitions;
+ (NSArray *)commandToolDefinitions;
+ (NSArray *)testToolDefinitions;
+ (NSArray *)runtimeToolDefinitions;
+ (NSArray *)debugToolDefinitions;
+ (NSArray *)binaryLabToolDefinitions;
+ (NSArray *)webResearchToolDefinitions;
+ (NSArray *)conductorNotebookToolDefinitions;
+ (NSArray *)modelToolDefinitionsFromRecords:(NSArray *)records chatShape:(BOOL)chatShape;
+ (NSArray *)codingNotebookToolDescriptions:(NSArray *)tools chatShape:(BOOL)chatShape;
+ (NSDictionary *)stringPropertyDescription:(NSString *)description;
+ (NSDictionary *)stringEnumPropertyDescription:(NSString *)description values:(NSArray *)values;
+ (NSDictionary *)integerPropertyDescription:(NSString *)description minimum:(int)minimum maximum:(int)maximum;
+ (BOOL)toolSchemaSupportsStrictMode:(NSDictionary *)schema;
+ (NSDictionary *)toolDefinitionNamed:(NSString *)name description:(NSString *)description properties:(NSDictionary *)properties required:(NSArray *)required;
@end
