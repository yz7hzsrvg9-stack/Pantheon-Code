#import <Cocoa/Cocoa.h>

@interface PCBinaryLabConcurrencyManager : NSObject
{
    NSString *_workspaceRoot;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (NSDictionary *)analyzeConcurrencyTopologyAtAbsolutePath:(NSString *)absolutePath
                                                   maxBytes:(unsigned long)maxBytes;
- (NSDictionary *)analyzeLockOrderEvents:(NSArray *)events;
- (NSDictionary *)captureConcurrencyTraceAtAbsolutePath:(NSString *)absolutePath
                                                maxBytes:(unsigned long)maxBytes;
- (NSDictionary *)analyzeMMIODMAOrderingWorking:(NSArray *)working
                                         failing:(NSArray *)failing;
- (NSDictionary *)modelCheckInterleavingsThreadOne:(NSArray *)threadOne
                                          threadTwo:(NSArray *)threadTwo
                                   maxInterleavings:(unsigned int)maxInterleavings;
@end
