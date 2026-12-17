/* Disposable derived observations. Canonical results and lineage cursor remain authoritative. */
#import <Foundation/Foundation.h>
#include "PCConductorNotebook.h"
@class PCLineageOwner;
@interface PCConductorObservations : NSObject {
    PCLineageOwner *_owner;
    NSString *_identifier, *_cachedRecall, *_cachedCitationSignature;
    size_t _cachedLimit;
    NSMutableDictionary *_entries, *_staged;
    NSMutableArray *_calls, *_lastCalls, *_summaries, *_indexes, *_latestKeys, *_rootIndex;
    NSMutableDictionary *_handleKeys, *_handleEntries, *_branchCounts, *_rootMarkers;
    NSMutableDictionary *_callsByTurn;   /* 15 Dec: committed call facts of every applied turn, as logged */
    unsigned int _turn, _applied;
    NSUInteger _flagCounts[3];
    BOOL _partial, _currentGap, _stagedPartial;
}
- (id)initWithOwner:(PCLineageOwner *)owner investigationIdentifier:(NSString *)identifier;
- (void)openAtCommittedCursor:(unsigned int)cursor;
- (unsigned int)appliedTurn;
- (void)noteUnavailableCall;
- (void)markPartial;
- (void)beginTurn:(unsigned int)turn;
- (NSDictionary *)stageTool:(NSString *)tool arguments:(NSDictionary *)arguments result:(NSDictionary *)envelope outcome:(NSDictionary *)outcome handle:(NSString *)handle;
- (void)didCommitTurn:(unsigned int)turn callCount:(unsigned int)count;
- (NSDictionary *)committedCallFactsAtIndex:(unsigned int)index;
- (NSDictionary *)committedCallFactsForTurn:(unsigned int)turn index:(unsigned int)index;
- (NSString *)recallTextWithNotebook:(const pc_notebook *)notebook byteLimit:(size_t)limit;
- (NSString *)batchTextWithByteLimit:(size_t)limit;
- (NSString *)rollingTextWithByteLimit:(size_t)limit;
@end
