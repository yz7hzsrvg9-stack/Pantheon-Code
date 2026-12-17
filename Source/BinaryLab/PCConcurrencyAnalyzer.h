#ifndef PC_CONCURRENCY_ANALYZER_H
#define PC_CONCURRENCY_ANALYZER_H

typedef enum PCLockAction {
    PC_LOCK_ACQUIRE = 1,
    PC_LOCK_RELEASE = 2,
    PC_LOCK_CALLBACK = 3,
    PC_LOCK_WAIT = 4,
    PC_LOCK_WAKE = 5
} PCLockAction;

typedef enum PCLockKind {
    PC_LOCK_UNKNOWN = 0,
    PC_LOCK_SLEEPABLE = 1,
    PC_LOCK_SPIN = 2,
    PC_LOCK_RECURSIVE = 3,
    PC_LOCK_RW = 4,
    PC_LOCK_COMMAND_GATE = 5
} PCLockKind;

typedef enum PCExecutionContext {
    PC_CONTEXT_UNKNOWN = 0,
    PC_CONTEXT_PRIMARY_INTERRUPT = 1,
    PC_CONTEXT_WORK_LOOP = 2,
    PC_CONTEXT_COMMAND_GATE = 3,
    PC_CONTEXT_CLIENT = 4,
    PC_CONTEXT_POWER = 5,
    PC_CONTEXT_TERMINATION = 6
} PCExecutionContext;

typedef struct PCConcurrencyLockEvent {
    unsigned int contextIdentifier;
    unsigned int lockIdentifier;
    PCLockAction action;
    PCLockKind lockKind;
    PCExecutionContext executionContext;
} PCConcurrencyLockEvent;

typedef struct PCConcurrencyLockAnalysis {
    unsigned int lockCount;
    unsigned int acquisitionEdgeCount;
    unsigned int deadlockCycleDetected;
    unsigned int callbackWhileHoldingLock;
    unsigned int interruptBlockingHazard;
    unsigned int nonRecursiveReacquireHazard;
    unsigned int unmatchedReleaseCount;
    unsigned int complete;
    unsigned int unsupportedCount;
    unsigned int lockKindConflictCount;   /* W1-15-003: events whose kind contradicts the lock's first known kind */
} PCConcurrencyLockAnalysis;

typedef enum PCOrderingStage {
    PC_ORDER_UNKNOWN = 0,
    PC_ORDER_PREPARE = 1,
    PC_ORDER_PUBLISH = 2,
    PC_ORDER_CACHE_FLUSH = 3,
    PC_ORDER_FULL_BARRIER = 4,
    PC_ORDER_LIGHT_BARRIER = 5,
    PC_ORDER_IO_BARRIER = 6,
    PC_ORDER_MMIO_NOTIFY = 7,
    PC_ORDER_TRANSFER_OWNERSHIP = 8,
    PC_ORDER_INTERRUPT = 9,
    PC_ORDER_ACKNOWLEDGE = 10,
    PC_ORDER_COMPLETE = 11,
    PC_ORDER_DMA_SYNC = 12,
    PC_ORDER_REUSE = 13
} PCOrderingStage;

typedef struct PCOrderingComparison {
    unsigned int firstDivergence;
    unsigned int criticalDifference;
    unsigned int workingCount;
    unsigned int failingCount;
    unsigned int complete;
} PCOrderingComparison;

typedef enum PCModelAction {
    PC_MODEL_NOP = 0,
    PC_MODEL_PUBLISH = 1,
    PC_MODEL_NOTIFY_MMIO = 2,
    PC_MODEL_COMPLETE = 3,
    PC_MODEL_RELEASE_RESOURCE = 4,
    PC_MODEL_USE_RESOURCE = 5
} PCModelAction;

typedef struct PCModelCheckResult {
    unsigned int exploredInterleavings;
    unsigned int explorationBound;
    unsigned int truncated;
    unsigned int violationFound;
    unsigned int notifyBeforePublishViolation;
    unsigned int doubleCompletionViolation;
    unsigned int useAfterReleaseViolation;
    unsigned int incompleteRequestViolation;
    unsigned int passDoesNotProveRealDriver;
} PCModelCheckResult;

PCConcurrencyLockAnalysis PCConcurrencyAnalyzeLockOrder(const PCConcurrencyLockEvent *events,
                                                         unsigned int eventCount);
PCOrderingComparison PCConcurrencyCompareOrdering(const PCOrderingStage *working,
                                                   unsigned int workingCount,
                                                   const PCOrderingStage *failing,
                                                   unsigned int failingCount);
PCModelCheckResult PCConcurrencyModelCheckInterleavings(const PCModelAction *threadOne,
                                                        unsigned int threadOneCount,
                                                        const PCModelAction *threadTwo,
                                                        unsigned int threadTwoCount,
                                                        unsigned int maxInterleavings);

#endif
