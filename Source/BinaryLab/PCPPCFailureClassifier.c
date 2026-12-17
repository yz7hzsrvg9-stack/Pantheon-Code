#include "PCPPCFailureClassifier.h"

#define PC_PPC_DARWIN_SIGBUS 10
#define PC_PPC_DARWIN_SIGSEGV 11

static PCTargetUInt32 PCPPCReverse16(PCTargetUInt32 value)
{
    value &= 0xffffU;
    return ((value & 0x00ffU) << 8) |
           ((value & 0xff00U) >> 8);
}

static PCTargetUInt32 PCPPCReverse32(PCTargetUInt32 value)
{
    return ((value & 0x000000ffU) << 24) |
           ((value & 0x0000ff00U) << 8) |
           ((value & 0x00ff0000U) >> 8) |
           ((value & 0xff000000U) >> 24);
}

int PCPPCValueFitsWidth(PCTargetUInt32 value, unsigned int valueWidthBytes)
{
    if (valueWidthBytes == 1U) return value <= 0xffU;
    if (valueWidthBytes == 2U) return value <= 0xffffU;
    if (valueWidthBytes == 4U || valueWidthBytes == 0U) return 1;
    return 0;
}

int PCPPCValueIsByteReverse(PCTargetUInt32 expectedValue,
                            PCTargetUInt32 observedValue,
                            unsigned int valueWidthBytes)
{
    /* A byte-order mismatch requires an observable difference: equal values
     * (zero, palindromes such as 0x11222211) are byte-order invariant and can
     * never discriminate an endian defect.  Values must fit the declared width;
     * silently discarding high bits would manufacture a match. */
    if (expectedValue == observedValue) return 0;
    if (!PCPPCValueFitsWidth(expectedValue, valueWidthBytes) ||
        !PCPPCValueFitsWidth(observedValue, valueWidthBytes)) return 0;
    if (valueWidthBytes == 2U)
        return PCPPCReverse16(expectedValue) == (observedValue & 0xffffU);
    if (valueWidthBytes == 4U)
        return PCPPCReverse32(expectedValue) == observedValue;
    return 0;
}

PCPPCFailureClassification PCPPCClassifyFailure(const PCPPCFailureObservation *observation)
{
    if (observation == 0) return PC_PPC_FAILURE_UNKNOWN;

    if (observation->signalNumber == PC_PPC_DARWIN_SIGBUS &&
        observation->instructionRequiresAlignment && observation->hasEffectiveAddress &&
        observation->requiredAlignment > 1U &&
        (observation->effectiveAddress % observation->requiredAlignment) != 0U)
        return PC_PPC_FAILURE_ALIGNMENT_CONSISTENT;
    /* A live signal stop can itself establish memory-fault evidence. */
    if (observation->signalNumber == PC_PPC_DARWIN_SIGBUS ||
        observation->signalNumber == PC_PPC_DARWIN_SIGSEGV)
        return PC_PPC_FAILURE_MEMORY_FAULT_UNCLASSIFIED;
    if (observation->processExited && observation->terminatedBySignal)
        return (observation->signalNumber > 0 ? PC_PPC_FAILURE_NON_MEMORY_SIGNAL : PC_PPC_FAILURE_UNKNOWN);

    if (observation->processExited &&
        observation->hasExpectedValue &&
        observation->hasObservedValue) {
        if (PCPPCValueIsByteReverse(observation->expectedValue,
                                    observation->observedValue,
                                    observation->valueWidthBytes))
            return PC_PPC_FAILURE_ENDIAN_SEMANTIC;
        if (observation->expectedValue != observation->observedValue)
            return PC_PPC_FAILURE_LOGIC;
    }

    if (observation->processExited && observation->exitStatus != 0)
        return PC_PPC_FAILURE_LOGIC;

    return PC_PPC_FAILURE_UNKNOWN;
}

const char *PCPPCFailureClassificationName(PCPPCFailureClassification classification)
{
    if (classification == PC_PPC_FAILURE_LOGIC) return "LOGIC_FAILURE";
    if (classification == PC_PPC_FAILURE_ENDIAN_SEMANTIC) return "ENDIAN_SEMANTIC_MISMATCH";
    if (classification == PC_PPC_FAILURE_MEMORY_FAULT_UNCLASSIFIED) return "MEMORY_FAULT_UNCLASSIFIED";
    if (classification == PC_PPC_FAILURE_ALIGNMENT_CONSISTENT) return "ALIGNMENT_CONSISTENT_MEMORY_FAULT";
    if (classification == PC_PPC_FAILURE_NON_MEMORY_SIGNAL) return "NON_MEMORY_FAULT_SIGNAL_TERMINATION";
    return "UNKNOWN_FAILURE_CLASS";
}
