#include "PCRuntimeTraceAnalyzer.h"
#include <string.h>

static int PCTraceEventEqual(const char *a, const char *b)
{
    if (a == 0 || b == 0) return (a == b);
    return strcmp(a, b) == 0;
}

static unsigned int PCTraceCommonPrefix(const char * const *left,
                                        unsigned int leftCount,
                                        const char * const *right,
                                        unsigned int rightCount)
{
    unsigned int i = 0U;
    unsigned int n = (leftCount < rightCount ? leftCount : rightCount);
    while (i < n && PCTraceEventEqual(left[i], right[i])) i++;
    return i;
}

static unsigned int PCTraceCommonEvents(const char * const *left,
                                        unsigned int leftCount,
                                        const char * const *right,
                                        unsigned int rightCount)
{
    unsigned int i, j, count = 0U;
    for (i = 0U; i < leftCount; i++) {
        for (j = 0U; j < rightCount; j++) {
            if (PCTraceEventEqual(left[i], right[j])) { count++; break; }
        }
    }
    return count;
}

static int PCTraceIsSubsequence(const char * const *small,
                                unsigned int smallCount,
                                const char * const *large,
                                unsigned int largeCount,
                                unsigned int *firstExtra)
{
    unsigned int i = 0U, j = 0U;
    unsigned int extra = largeCount;
    while (i < smallCount && j < largeCount) {
        if (PCTraceEventEqual(small[i], large[j])) { i++; j++; }
        else { if (extra == largeCount) extra = j; j++; }
    }
    if (i != smallCount) return 0;
    if (extra == largeCount && j < largeCount) extra = j;
    if (firstExtra != 0) *firstExtra = extra;
    return 1;
}

/* ORDER_DIFFERENCE requires identical event MULTISETS (same events with the
 * same multiplicities).  Set membership alone would report [A,A,B] vs [A,B,B]
 * as a pure reordering although one event occurred a different number of
 * times.  Bounded O(n^2) counting keeps this C89/Leopard friendly. */
static unsigned int PCTraceOccurrences(const char * const *events, unsigned int count, const char *event)
{
    unsigned int i, n = 0U;
    for (i = 0U; i < count; i++) if (PCTraceEventEqual(events[i], event)) n++;
    return n;
}

static int PCTraceSameEventMembership(const char * const *left,
                                      unsigned int leftCount,
                                      const char * const *right,
                                      unsigned int rightCount)
{
    unsigned int i;
    if (leftCount != rightCount) return 0;
    for (i = 0U; i < leftCount; i++) {
        if (PCTraceOccurrences(left, leftCount, left[i]) != PCTraceOccurrences(right, rightCount, left[i]))
            return 0;
    }
    return 1;
}

PCRuntimeTraceAlignment PCRuntimeTraceAlign(const char * const *left,
                                             unsigned int leftCount,
                                             const char * const *right,
                                             unsigned int rightCount,
                                             int leftTruncated,
                                             int rightTruncated)
{
    PCRuntimeTraceAlignment result;
    unsigned int extraIndex = 0U;
    memset(&result, 0, sizeof(result));
    result.leftCount = leftCount;
    result.rightCount = rightCount;
    result.leftTruncated = (leftTruncated ? 1U : 0U);
    result.rightTruncated = (rightTruncated ? 1U : 0U);
    result.nonObservationIsNotExclusion = 1U;
    result.complete = (!leftTruncated && !rightTruncated ? 1U : 0U);
    result.commonPrefixLength = PCTraceCommonPrefix(left, leftCount, right, rightCount);
    result.firstLeftDivergence = result.commonPrefixLength;
    result.firstRightDivergence = result.commonPrefixLength;
    result.commonEventCount = PCTraceCommonEvents(left, leftCount, right, rightCount);

    if (leftTruncated || rightTruncated) {
        result.classification = PC_TRACE_TRUNCATED;
        return result;
    }
    if (leftCount == rightCount && result.commonPrefixLength == leftCount) {
        result.classification = PC_TRACE_EQUIVALENT;
        return result;
    }
    if (rightCount == leftCount + 1U && PCTraceIsSubsequence(left, leftCount, right, rightCount, &extraIndex)) {
        result.classification = PC_TRACE_ONE_EXTRA_EVENT;
        result.firstRightDivergence = extraIndex;
        result.firstLeftDivergence = (extraIndex < leftCount ? extraIndex : leftCount);
        return result;
    }
    if (leftCount == rightCount + 1U && PCTraceIsSubsequence(right, rightCount, left, leftCount, &extraIndex)) {
        result.classification = PC_TRACE_ONE_EXTRA_EVENT;
        result.firstLeftDivergence = extraIndex;
        result.firstRightDivergence = (extraIndex < rightCount ? extraIndex : rightCount);
        return result;
    }
    if (result.commonEventCount == 0U) {
        result.classification = PC_TRACE_DISJOINT;
        return result;
    }
    if (PCTraceSameEventMembership(left, leftCount, right, rightCount)) {
        result.classification = PC_TRACE_ORDER_DIFFERENCE;
        return result;
    }
    result.classification = PC_TRACE_DIVERGENT;
    return result;
}

const char *PCRuntimeTraceClassificationName(PCRuntimeTraceClassification classification)
{
    switch (classification) {
        case PC_TRACE_EQUIVALENT: return "TRACE_EQUIVALENT_WITHIN_OBSERVED_SCOPE";
        case PC_TRACE_ONE_EXTRA_EVENT: return "ONE_EXTRA_EVENT";
        case PC_TRACE_ORDER_DIFFERENCE: return "ORDERING_DIVERGENCE";
        case PC_TRACE_DISJOINT: return "DISJOINT_OBSERVATION";
        case PC_TRACE_TRUNCATED: return "TRUNCATED_BEFORE_COMPARISON_BOUNDARY";
        default: return "DIVERGENT_OBSERVATION";
    }
}
