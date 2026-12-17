#ifndef PC_RUNTIME_TRACE_ANALYZER_H
#define PC_RUNTIME_TRACE_ANALYZER_H

typedef enum PCRuntimeTraceClassification {
    PC_TRACE_EQUIVALENT = 1,
    PC_TRACE_ONE_EXTRA_EVENT = 2,
    PC_TRACE_ORDER_DIFFERENCE = 3,
    PC_TRACE_DISJOINT = 4,
    PC_TRACE_DIVERGENT = 5,
    PC_TRACE_TRUNCATED = 6
} PCRuntimeTraceClassification;

typedef struct PCRuntimeTraceAlignment {
    PCRuntimeTraceClassification classification;
    unsigned int commonPrefixLength;
    unsigned int firstLeftDivergence;
    unsigned int firstRightDivergence;
    unsigned int commonEventCount;
    unsigned int leftCount;
    unsigned int rightCount;
    unsigned int leftTruncated;
    unsigned int rightTruncated;
    unsigned int complete;
    unsigned int nonObservationIsNotExclusion;
} PCRuntimeTraceAlignment;

PCRuntimeTraceAlignment PCRuntimeTraceAlign(const char * const *left,
                                             unsigned int leftCount,
                                             const char * const *right,
                                             unsigned int rightCount,
                                             int leftTruncated,
                                             int rightTruncated);
const char *PCRuntimeTraceClassificationName(PCRuntimeTraceClassification classification);

#endif
