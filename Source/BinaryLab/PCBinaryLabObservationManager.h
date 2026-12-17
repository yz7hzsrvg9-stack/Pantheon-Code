#import <Cocoa/Cocoa.h>

@interface PCBinaryLabObservationManager : NSObject
{
    NSString *_workspaceRoot;
    unsigned long long _callTimeoutSeconds;    /* G5C14b R-G1 */
    unsigned long long _callMaxOutputBytes;    /* G5C14b R-G1 */
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
/* G5C14b R-G1: the current call's resource override (0 = defaults). */
- (void)setCallTimeoutSeconds:(unsigned long long)timeoutSeconds maxOutputBytes:(unsigned long long)maxOutputBytes;
- (NSDictionary *)analyzeExecutionScopeWithTraces:(NSArray *)traces;
/* IR1 T-11 (contract correction): backend is exactly one of DYLD_DIAGNOSTIC, DTRACE_CAPABILITY, IMPORT_TRACE, ASL_IMPORT.
 * executable_path is used ONLY by DYLD_DIAGNOSTIC (the launched executable); source_path is used ONLY by IMPORT_TRACE and
 * ASL_IMPORT (the existing retained trace/log file to import, read up to 8 MB).  ASL_IMPORT imports a log file; it does
 * not query ASL.  max_seconds is the wall-clock limit (1..300 s, default 20) of a DYLD_DIAGNOSTIC launch. */
- (NSDictionary *)captureRuntimeObservationWithBackend:(NSString *)backend
                                         executablePath:(NSString *)executablePath
                                             sourcePath:(NSString *)sourcePath
                                              arguments:(NSArray *)arguments
                                    diagnosticVariables:(NSArray *)diagnosticVariables
                                             maxSeconds:(unsigned int)maxSeconds
                                          admittedRoots:(NSArray *)admittedRoots;
- (NSDictionary *)compareEnvironmentStateRoots:(NSArray *)roots
                                referenceIndex:(unsigned int)referenceIndex
                                    maxEntries:(unsigned int)maxEntries;
- (NSDictionary *)captureWebEvidenceURL:(NSString *)urlString
                                  maxBytes:(unsigned int)maxBytes
                               sourceClass:(NSString *)sourceClass
                    relevantClaimOrExtract:(NSString *)relevantClaimOrExtract
                       scientificRelevance:(NSString *)scientificRelevance
                       corroborationState:(NSString *)corroborationState;
- (NSDictionary *)captureHardwareProfile;
- (NSDictionary *)classifyPPCFailureObservation:(NSDictionary *)observation;
- (NSDictionary *)captureNetworkEvidenceWithMode:(NSString *)mode
                                pcapAbsolutePath:(NSString *)pcapAbsolutePath
                                       interface:(NSString *)interfaceName
                                      targetHost:(NSString *)targetHost
                                      maxPackets:(unsigned int)maxPackets
                                  userAuthorized:(BOOL)userAuthorized;
@end
