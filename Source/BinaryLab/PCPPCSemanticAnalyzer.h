#ifndef PC_PPC_SEMANTIC_ANALYZER_H
#define PC_PPC_SEMANTIC_ANALYZER_H

#include "PCTargetABI.h"

typedef PCTargetUInt32 PCPPCInstruction;

typedef enum PCPPCProcessorClass {
    PC_PPC_CPU_GENERIC = 0,
    PC_PPC_CPU_G4 = 1,
    PC_PPC_CPU_970 = 2
} PCPPCProcessorClass;

typedef enum PCPPCSemanticClass {
    PC_PPC_SEM_UNKNOWN = 0,
    PC_PPC_SEM_OTHER,
    PC_PPC_SEM_DIRECT_CALL,
    PC_PPC_SEM_TAIL_BRANCH,
    PC_PPC_SEM_RETURN,
    PC_PPC_SEM_PIC_PC_MATERIALIZE,
    PC_PPC_SEM_BARRIER_FULL,
    PC_PPC_SEM_BARRIER_LIGHTWEIGHT,
    PC_PPC_SEM_BARRIER_IO,
    PC_PPC_SEM_BARRIER_INSTRUCTION,
    PC_PPC_SEM_ATOMIC_RESERVE,
    PC_PPC_SEM_ATOMIC_CONDITIONAL_STORE,
    PC_PPC_SEM_CACHE_CONTROL,
    PC_PPC_SEM_LOAD,
    PC_PPC_SEM_STORE,
    PC_PPC_SEM_COMPARE_CONDITION,
    PC_PPC_SEM_CONDITIONAL_BRANCH,
    PC_PPC_SEM_INDIRECT_CALL,
    PC_PPC_SEM_INDIRECT_BRANCH
} PCPPCSemanticClass;

typedef struct PCPPCInstructionInfo {
    PCPPCSemanticClass semanticClass;
    unsigned int primaryOpcode;
    unsigned int isOrderingSensitive;
    unsigned int isCallLike;
    unsigned int isCompilerScaffoldingCandidate;
    unsigned int supportedForCPU;
    unsigned int memoryWidthBits;
    unsigned int memorySigned;
    unsigned int isMemoryAccess;
    unsigned int isByteReversed;
    unsigned int conditionRegisterRelevant;
    unsigned int branchBO;
    unsigned int branchBI;
    unsigned int stackFrameRelevant;
    unsigned int isIndirectBranch;
    /* DECODER_COVERAGE (appended): register file of a memory
     * access (0 none, 1 GPR, 2 FPR, 3 AltiVec VR) and multiple/string forms. */
    unsigned int registerFile;
    unsigned int isMultipleOrString;
} PCPPCInstructionInfo;

typedef struct PCPPCSemanticComparison {
    unsigned int leftInstructionCount;
    unsigned int rightInstructionCount;
    unsigned int comparableInstructionCount;
    unsigned int exactSemanticClassMatches;
    unsigned int orderingInstructionCountLeft;
    unsigned int orderingInstructionCountRight;
    unsigned int criticalOrderingDifference;
    unsigned int atomicProtocolDifference;
    unsigned int memorySemanticDifference;
    unsigned int conditionSemanticDifference;
    unsigned int byteOrderSemanticDifference;
    unsigned int lowInformationRegion;
    unsigned int discriminatingSignalCount;
    unsigned int semanticCorrespondenceDoesNotEstablishConcurrency;
    unsigned int complete;
    unsigned int unsupportedCount;
    /* Appended: exact class matches excluding unclassified OTHER/OTHER pairs. */
    unsigned int discriminatingSemanticClassMatches;
} PCPPCSemanticComparison;

typedef enum PCPPCGraphEdgeKind {
    PC_PPC_EDGE_DIRECT_CALL = 1,
    PC_PPC_EDGE_TAIL_CALL = 2,
    PC_PPC_EDGE_UNRESOLVED_INDIRECT = 3,
    PC_PPC_EDGE_BRANCH_ISLAND_RESOLVED = 4
} PCPPCGraphEdgeKind;

typedef struct PCPPCGraphEdge {
    PCTargetUInt32 sourceAddress;
    PCTargetUInt32 targetAddress;
    PCPPCGraphEdgeKind kind;
} PCPPCGraphEdge;

PCPPCInstructionInfo PCPPCClassifyInstruction(PCPPCInstruction word,
                                               PCPPCProcessorClass cpuClass);
PCPPCSemanticComparison PCPPCCompareInstructionSequences(const PCPPCInstruction *left,
                                                           unsigned int leftCount,
                                                           const PCPPCInstruction *right,
                                                           unsigned int rightCount,
                                                           PCPPCProcessorClass cpuClass);
/* As PCPPCBuildCallGraph, and sets *allocationFailed (when non-NULL) to 1 and returns 0 edges if the island table cannot be allocated. */
unsigned int PCPPCBuildCallGraphChecked(const PCPPCInstruction *words,
                                        unsigned int count,
                                        PCTargetUInt32 baseAddress,
                                        PCPPCGraphEdge *edges,
                                        unsigned int maxEdges,
                                        PCPPCProcessorClass cpuClass,
                                        int *allocationFailed);

#endif
