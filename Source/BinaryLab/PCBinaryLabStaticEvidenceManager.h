#import <Cocoa/Cocoa.h>

@interface PCBinaryLabStaticEvidenceManager : NSObject
{
    NSString *_workspaceRoot;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (NSDictionary *)comparePPCCodeSemanticsLeftPath:(NSString *)leftPath
                                  leftOffset:(unsigned long long)leftOffset
                                  leftLength:(unsigned int)leftLength
                                   rightPath:(NSString *)rightPath
                                 rightOffset:(unsigned long long)rightOffset
                                 rightLength:(unsigned int)rightLength
                                     cpuClass:(NSString *)cpuClass;
- (NSDictionary *)reconstructPPCCallGraphAtPath:(NSString *)absolutePath
                                          offset:(unsigned long long)offset
                                          length:(unsigned int)length
                                     baseAddress:(unsigned int)baseAddress
                                        cpuClass:(NSString *)cpuClass
                                        maxEdges:(unsigned int)maxEdges;
- (NSDictionary *)inspectDebugMaterialAtAbsolutePath:(NSString *)absolutePath
                                             maxBytes:(unsigned long)maxBytes;
- (NSDictionary *)inspectArchivePackageAtAbsolutePath:(NSString *)absolutePath
                                          exactMember:(NSString *)exactMember
                               destinationRelativePath:(NSString *)destinationRelativePath
                                    maximumTotalBytes:(unsigned long)maximumTotalBytes
                                   maximumMemberBytes:(unsigned long)maximumMemberBytes
                                           maxEntries:(unsigned int)maxEntries;
- (NSDictionary *)analyzeDyldLoadTopologyAtAbsolutePath:(NSString *)absolutePath
                                               imagePath:(NSString *)imagePath;
- (NSDictionary *)analyzeDyldLoadTopologyAtAbsolutePath:(NSString *)absolutePath
                                               imagePath:(NSString *)imagePath
                                            analysisMode:(NSString *)analysisMode
                                            architecture:(NSString *)architecture
                                         dependencyRoots:(NSArray *)dependencyRoots
                                                maxDepth:(unsigned int)maxDepth
                                               maxImages:(unsigned int)maxImages
                                              maxSymbols:(unsigned int)maxSymbols;
- (NSDictionary *)compareCrossArchitectureRoleLeftPath:(NSString *)leftPath
                                              rightPath:(NSString *)rightPath;

@end
