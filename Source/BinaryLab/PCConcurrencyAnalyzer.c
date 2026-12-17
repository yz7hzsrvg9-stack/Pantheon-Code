#include "PCConcurrencyAnalyzer.h"
#include <string.h>

#define PC_MAX_LOCKS 64U
#define PC_MAX_CONTEXTS 64U
#define PC_MAX_HELD 32U

typedef struct PCContextHeldLocks {
    unsigned int used;
    unsigned int contextIdentifier;
    unsigned int held[PC_MAX_HELD];
    unsigned int depth[PC_MAX_HELD];   /* W1-15-001: hold count per entry, so a recursive lock released once stays held */
    unsigned int heldCount;
} PCContextHeldLocks;

static int PCLockIndexForID(unsigned int lockID,
                            unsigned int *ids,
                            unsigned int *count)
{
    unsigned int i;
    for (i = 0U; i < *count; i++) if (ids[i] == lockID) return (int)i;
    if (*count >= PC_MAX_LOCKS) return -1;
    ids[*count] = lockID;
    (*count)++;
    return (int)(*count - 1U);
}

static PCContextHeldLocks *PCContextForID(PCContextHeldLocks *contexts,
                                          unsigned int contextID)
{
    unsigned int i;
    for (i = 0U; i < PC_MAX_CONTEXTS; i++) {
        if (contexts[i].used && contexts[i].contextIdentifier == contextID) return &contexts[i];
    }
    for (i = 0U; i < PC_MAX_CONTEXTS; i++) {
        if (!contexts[i].used) {
            contexts[i].used = 1U;
            contexts[i].contextIdentifier = contextID;
            contexts[i].heldCount = 0U;
            return &contexts[i];
        }
    }
    return 0;
}

static int PCHeldContains(const PCContextHeldLocks *context, unsigned int lockID)
{
    unsigned int i;
    for (i = 0U; i < context->heldCount; i++) if (context->held[i] == lockID) return 1;
    return 0;
}

static int PCHeldRemove(PCContextHeldLocks *context, unsigned int lockID)
{
    unsigned int i;
    for (i = 0U; i < context->heldCount; i++) {
        if (context->held[i] == lockID) {
            unsigned int j;
            if (context->depth[i] > 1U) { context->depth[i]--; return 1; }
            for (j = i + 1U; j < context->heldCount; j++) { context->held[j - 1U] = context->held[j]; context->depth[j - 1U] = context->depth[j]; }
            context->heldCount--;
            return 1;
        }
    }
    return 0;
}

PCConcurrencyLockAnalysis PCConcurrencyAnalyzeLockOrder(const PCConcurrencyLockEvent *events,
                                                         unsigned int eventCount)
{
    PCConcurrencyLockAnalysis result;
    unsigned int lockIDs[PC_MAX_LOCKS];
    unsigned char adjacency[PC_MAX_LOCKS][PC_MAX_LOCKS];
    PCContextHeldLocks contexts[PC_MAX_CONTEXTS];
    PCLockKind lockKinds[PC_MAX_LOCKS];   /* W1-15-003: a lock's kind is fixed by its first known-kind event */
    unsigned int knownReacquisitions[PC_MAX_LOCKS], unknownReacquisitions[PC_MAX_LOCKS];
    unsigned char kindConflict[PC_MAX_LOCKS], knownNonrecursiveReacquire[PC_MAX_LOCKS];
    unsigned int lockCount = 0U;
    unsigned int i, j, k;
    memset(&result, 0, sizeof(result));
    memset(lockIDs, 0, sizeof(lockIDs));
    memset(adjacency, 0, sizeof(adjacency));
    memset(contexts, 0, sizeof(contexts));
    memset(knownReacquisitions,0,sizeof(knownReacquisitions)); memset(unknownReacquisitions,0,sizeof(unknownReacquisitions));
    memset(kindConflict,0,sizeof(kindConflict)); memset(knownNonrecursiveReacquire,0,sizeof(knownNonrecursiveReacquire));
    for (i = 0U; i < PC_MAX_LOCKS; i++) lockKinds[i] = PC_LOCK_UNKNOWN;
    result.complete = 1U;
    if (events == 0 && eventCount != 0U) { result.complete = 0U; result.unsupportedCount = eventCount; return result; }

    for (i = 0U; i < eventCount; i++) {
        const PCConcurrencyLockEvent *event = &events[i];
        PCContextHeldLocks *context = PCContextForID(contexts, event->contextIdentifier);
        int toIndex = PCLockIndexForID(event->lockIdentifier, lockIDs, &lockCount);
        PCLockKind kind;
        if (context == 0 || toIndex < 0) { result.complete = 0U; result.unsupportedCount++; continue; }
        if (event->lockKind != PC_LOCK_UNKNOWN) {
            if (lockKinds[toIndex] == PC_LOCK_UNKNOWN) lockKinds[toIndex] = event->lockKind;
            else if (lockKinds[toIndex] != event->lockKind) { result.lockKindConflictCount++; kindConflict[toIndex]=1U; }
        }
        kind = lockKinds[toIndex];
        if (event->action == PC_LOCK_ACQUIRE) {
            /* W1-15-004: every IOKit lock kind except a spin lock (IOSimpleLock) can block; recursive locks and the
             * command gate block like a mutex, so acquiring them in primary interrupt context is a hazard too. */
            if (event->executionContext == PC_CONTEXT_PRIMARY_INTERRUPT &&
                (kind == PC_LOCK_SLEEPABLE || kind == PC_LOCK_RW || kind == PC_LOCK_RECURSIVE || kind == PC_LOCK_COMMAND_GATE))
                result.interruptBlockingHazard = 1U;
            if (PCHeldContains(context, event->lockIdentifier)) {
                if (kindConflict[toIndex] || (kind!=PC_LOCK_RECURSIVE && kind!=PC_LOCK_SLEEPABLE && kind!=PC_LOCK_SPIN && kind!=PC_LOCK_RW && kind!=PC_LOCK_COMMAND_GATE))
                    unknownReacquisitions[toIndex]++;
                else {
                    knownReacquisitions[toIndex]++;
                    if(kind!=PC_LOCK_RECURSIVE) knownNonrecursiveReacquire[toIndex]=1U;
                }
            }
            for (j = 0U; j < context->heldCount; j++) {
                int fromIndex = PCLockIndexForID(context->held[j], lockIDs, &lockCount);
                if (fromIndex >= 0 && fromIndex != toIndex && adjacency[fromIndex][toIndex] == 0U) {
                    adjacency[fromIndex][toIndex] = 1U;
                    result.acquisitionEdgeCount++;
                }
            }
            if (PCHeldContains(context, event->lockIdentifier)) {
                for (j = 0U; j < context->heldCount; j++)
                    if (context->held[j] == event->lockIdentifier) { context->depth[j]++; break; }
            } else if (context->heldCount < PC_MAX_HELD) {
                context->depth[context->heldCount] = 1U;
                context->held[context->heldCount++] = event->lockIdentifier;
            }
            else { result.complete = 0U; result.unsupportedCount++; }
        } else if (event->action == PC_LOCK_RELEASE) {
            if (!PCHeldRemove(context, event->lockIdentifier)) result.unmatchedReleaseCount++;
        } else if (event->action == PC_LOCK_CALLBACK) {
            if (context->heldCount > 0U) result.callbackWhileHoldingLock = 1U;
        } else if (event->action == PC_LOCK_WAIT) {
            if (event->executionContext == PC_CONTEXT_PRIMARY_INTERRUPT) result.interruptBlockingHazard = 1U;
        }
    }
    result.lockCount = lockCount;
    for (i=0U;i<lockCount;i++) {
        unsigned int unresolved=unknownReacquisitions[i]+(kindConflict[i]?knownReacquisitions[i]:0U);
        if(kindConflict[i] && unresolved==0U) unresolved=1U;
        if(unresolved>0U) { result.complete=0U; result.unsupportedCount+=unresolved; }
        if(!kindConflict[i] && knownNonrecursiveReacquire[i]) result.nonRecursiveReacquireHazard=1U;
    }

    /* Transitive closure: a diagonal reachability entry means an order cycle. */
    for (k = 0U; k < lockCount; k++)
        for (i = 0U; i < lockCount; i++)
            if (adjacency[i][k])
                for (j = 0U; j < lockCount; j++)
                    if (adjacency[k][j]) adjacency[i][j] = 1U;
    for (i = 0U; i < lockCount; i++) if (adjacency[i][i]) { result.deadlockCycleDetected = 1U; break; }
    return result;
}

PCOrderingComparison PCConcurrencyCompareOrdering(const PCOrderingStage *working,
                                                   unsigned int workingCount,
                                                   const PCOrderingStage *failing,
                                                   unsigned int failingCount)
{
    PCOrderingComparison result;
    unsigned int i, n;
    memset(&result, 0, sizeof(result));
    result.workingCount = workingCount;
    result.failingCount = failingCount;
    result.complete = 1U;
    result.firstDivergence = (workingCount < failingCount ? workingCount : failingCount);
    if ((working == 0 && workingCount != 0U) || (failing == 0 && failingCount != 0U)) {
        result.complete = 0U; result.criticalDifference = 1U; return result;
    }
    n = (workingCount < failingCount ? workingCount : failingCount);
    for (i = 0U; i < n; i++) {
        if (working[i] != failing[i]) {
            result.firstDivergence = i;
            result.criticalDifference = 1U;
            return result;
        }
    }
    if (workingCount != failingCount) result.criticalDifference = 1U;
    return result;
}

typedef struct PCModelState {
    unsigned int published;
    unsigned int released;
    unsigned int completions;
} PCModelState;

static void PCModelApply(PCModelAction action, PCModelState *state, PCModelCheckResult *result)
{
    if (action == PC_MODEL_PUBLISH) state->published = 1U;
    else if (action == PC_MODEL_NOTIFY_MMIO) {
        if (!state->published) { result->violationFound = 1U; result->notifyBeforePublishViolation = 1U; }
    } else if (action == PC_MODEL_COMPLETE) {
        state->completions++;
        if (state->completions > 1U) { result->violationFound = 1U; result->doubleCompletionViolation = 1U; }
    } else if (action == PC_MODEL_RELEASE_RESOURCE) state->released = 1U;
    else if (action == PC_MODEL_USE_RESOURCE) {
        if (state->released) { result->violationFound = 1U; result->useAfterReleaseViolation = 1U; }
    }
}

static void PCModelExplore(const PCModelAction *one, unsigned int oneCount, unsigned int i,
                           const PCModelAction *two, unsigned int twoCount, unsigned int j,
                           PCModelState state, PCModelCheckResult *result)
{
    if (result->exploredInterleavings >= result->explorationBound) { result->truncated = 1U; return; }
    if (i == oneCount && j == twoCount) {
        result->exploredInterleavings++;
        if (state.completions == 0U) { result->violationFound = 1U; result->incompleteRequestViolation = 1U; }
        return;
    }
    if (i < oneCount) {
        PCModelState next = state;
        PCModelApply(one[i], &next, result);
        PCModelExplore(one, oneCount, i + 1U, two, twoCount, j, next, result);
    }
    if (j < twoCount) {
        /* A branch skipped because the bound is exhausted is unexplored work:
         * it must be reported as truncation, never as a silent PASS. */
        if (result->exploredInterleavings >= result->explorationBound) { result->truncated = 1U; return; }
        {
            PCModelState next = state;
            PCModelApply(two[j], &next, result);
            PCModelExplore(one, oneCount, i, two, twoCount, j + 1U, next, result);
        }
    }
}

PCModelCheckResult PCConcurrencyModelCheckInterleavings(const PCModelAction *threadOne,
                                                        unsigned int threadOneCount,
                                                        const PCModelAction *threadTwo,
                                                        unsigned int threadTwoCount,
                                                        unsigned int maxInterleavings)
{
    PCModelCheckResult result;
    PCModelState state;
    memset(&result, 0, sizeof(result));
    memset(&state, 0, sizeof(state));
    result.explorationBound = (maxInterleavings == 0U ? 1024U : maxInterleavings);
    result.passDoesNotProveRealDriver = 1U;
    if ((threadOne == 0 && threadOneCount != 0U) || (threadTwo == 0 && threadTwoCount != 0U)) {
        result.truncated = 1U; return result;
    }
    PCModelExplore(threadOne, threadOneCount, 0U, threadTwo, threadTwoCount, 0U, state, &result);
    return result;
}
