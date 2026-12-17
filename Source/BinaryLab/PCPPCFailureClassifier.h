#ifndef PC_PPC_FAILURE_CLASSIFIER_H
#define PC_PPC_FAILURE_CLASSIFIER_H

#include "PCTargetABI.h"

typedef enum PCPPCFailureClassification {
    PC_PPC_FAILURE_UNKNOWN = 0,
    PC_PPC_FAILURE_LOGIC = 1,
    PC_PPC_FAILURE_ENDIAN_SEMANTIC = 2,
    PC_PPC_FAILURE_MEMORY_FAULT_UNCLASSIFIED = 3,
    PC_PPC_FAILURE_ALIGNMENT_CONSISTENT = 4,
    /* FAILURE_DISCRIMINATION: signal termination that is not
     * memory-fault evidence (SIGILL, SIGABRT, SIGKILL/SIGTERM, SIGXCPU, ...). */
    PC_PPC_FAILURE_NON_MEMORY_SIGNAL = 5
} PCPPCFailureClassification;

typedef struct PCPPCFailureObservation {
    int processExited;
    int exitStatus;
    int terminatedBySignal;
    int signalNumber;
    int hasExpectedValue;
    PCTargetUInt32 expectedValue;
    int hasObservedValue;
    PCTargetUInt32 observedValue;
    unsigned int valueWidthBytes;
    int instructionRequiresAlignment;
    int hasEffectiveAddress;
    PCTargetUInt32 effectiveAddress;
    unsigned int requiredAlignment;
} PCPPCFailureObservation;

PCPPCFailureClassification PCPPCClassifyFailure(const PCPPCFailureObservation *observation);
const char *PCPPCFailureClassificationName(PCPPCFailureClassification classification);
int PCPPCValueFitsWidth(PCTargetUInt32 value, unsigned int valueWidthBytes);
int PCPPCValueIsByteReverse(PCTargetUInt32 expectedValue,
                            PCTargetUInt32 observedValue,
                            unsigned int valueWidthBytes);

#endif
