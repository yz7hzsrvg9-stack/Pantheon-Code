#include "PCPPCSemanticAnalyzer.h"
#include <string.h>
#include <stdlib.h>

static int PCPPCIsOrderingClass(PCPPCSemanticClass c)
{
    return c == PC_PPC_SEM_BARRIER_FULL ||
           c == PC_PPC_SEM_BARRIER_LIGHTWEIGHT ||
           c == PC_PPC_SEM_BARRIER_IO ||
           c == PC_PPC_SEM_BARRIER_INSTRUCTION ||
           c == PC_PPC_SEM_CACHE_CONTROL;
}

static int PCPPCIsAtomicClass(PCPPCSemanticClass c)
{
    return c == PC_PPC_SEM_ATOMIC_RESERVE ||
           c == PC_PPC_SEM_ATOMIC_CONDITIONAL_STORE;
}

PCPPCInstructionInfo PCPPCClassifyInstruction(PCPPCInstruction word,
                                               PCPPCProcessorClass cpuClass)
{
    PCPPCInstructionInfo info;
    PCTargetUInt32 primary;
    PCTargetUInt32 xo = 0U;
    memset(&info, 0, sizeof(info));
    primary = (word >> 26) & 0x3fU;
    info.primaryOpcode = (unsigned int)primary;
    info.semanticClass = PC_PPC_SEM_OTHER;
    info.supportedForCPU = 1U;

    if (primary == 31U || primary == 19U) xo = (word >> 1) & 0x3ffU;

    if (primary == 31U && xo == 598U) {
        unsigned int level = (unsigned int)((word >> 21) & 0x3U);
        info.semanticClass = (level == 1U ? PC_PPC_SEM_BARRIER_LIGHTWEIGHT : PC_PPC_SEM_BARRIER_FULL);
        info.isOrderingSensitive = 1U;
        if (level == 1U && cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 31U && xo == 854U) {
        info.semanticClass = PC_PPC_SEM_BARRIER_IO;
        info.isOrderingSensitive = 1U;
    } else if (primary == 19U && xo == 150U) {
        info.semanticClass = PC_PPC_SEM_BARRIER_INSTRUCTION;
        info.isOrderingSensitive = 1U;
    } else if (primary == 31U && xo == 20U) {
        info.semanticClass = PC_PPC_SEM_ATOMIC_RESERVE;
        info.isOrderingSensitive = 1U;
        info.isMemoryAccess = 1U;
        info.memoryWidthBits = 32U;
        info.registerFile = 1U;
    } else if (primary == 31U && xo == 150U && (word & 1U) != 0U) {
        info.semanticClass = PC_PPC_SEM_ATOMIC_CONDITIONAL_STORE;
        info.isOrderingSensitive = 1U;
        info.isMemoryAccess = 1U;
        info.memoryWidthBits = 32U;
        info.registerFile = 1U;
    } else if (primary == 31U && (xo == 54U || xo == 86U || xo == 470U)) {
        info.semanticClass = PC_PPC_SEM_CACHE_CONTROL;
        info.isOrderingSensitive = 1U;
    } else if (primary == 31U && xo == 982U) {
        /* icbi: instruction-cache invalidate (self-modifying/JIT protocol). */
        info.semanticClass = PC_PPC_SEM_CACHE_CONTROL;
        info.isOrderingSensitive = 1U;
    } else if (primary == 31U && (xo == 1014U || xo == 758U)) {
        /* dcbz / dcba: establish (zero) a whole cache block in memory. */
        info.semanticClass = PC_PPC_SEM_CACHE_CONTROL;
        info.isOrderingSensitive = 1U;
        info.isMemoryAccess = 1U;
        info.registerFile = 0U;
    } else if (primary == 31U && xo == 84U) {
        info.semanticClass = PC_PPC_SEM_ATOMIC_RESERVE;          /* ldarx */
        info.isOrderingSensitive = 1U; info.isMemoryAccess = 1U; info.memoryWidthBits = 64U; info.registerFile = 1U;
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 31U && xo == 214U && (word & 1U) != 0U) {
        info.semanticClass = PC_PPC_SEM_ATOMIC_CONDITIONAL_STORE; /* stdcx. */
        info.isOrderingSensitive = 1U; info.isMemoryAccess = 1U; info.memoryWidthBits = 64U; info.registerFile = 1U;
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 46U || primary == 47U) {
        /* lmw / stmw */
        info.semanticClass = (primary == 46U ? PC_PPC_SEM_LOAD : PC_PPC_SEM_STORE);
        info.isMemoryAccess = 1U; info.memoryWidthBits = 32U; info.registerFile = 1U; info.isMultipleOrString = 1U;
    } else if (primary >= 48U && primary <= 55U) {
        /* lfs(u) lfd(u) stfs(u) stfd(u) */
        info.semanticClass = (primary <= 51U ? PC_PPC_SEM_LOAD : PC_PPC_SEM_STORE);
        info.isMemoryAccess = 1U; info.registerFile = 2U;
        info.memoryWidthBits = ((primary == 48U || primary == 49U || primary == 52U || primary == 53U) ? 32U : 64U);
    } else if (primary == 58U && (word & 3U) != 3U) {
        /* ld / ldu / lwa (DS-form) */
        info.semanticClass = PC_PPC_SEM_LOAD; info.isMemoryAccess = 1U; info.registerFile = 1U;
        info.memoryWidthBits = ((word & 3U) == 2U ? 32U : 64U);
        info.memorySigned = ((word & 3U) == 2U ? 1U : 0U);
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 62U && (word & 3U) <= 1U) {
        /* std / stdu (DS-form) */
        info.semanticClass = PC_PPC_SEM_STORE; info.isMemoryAccess = 1U; info.registerFile = 1U; info.memoryWidthBits = 64U;
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 31U && (xo == 535U || xo == 567U || xo == 599U || xo == 631U)) {
        info.semanticClass = PC_PPC_SEM_LOAD; info.isMemoryAccess = 1U; info.registerFile = 2U;
        info.memoryWidthBits = ((xo == 535U || xo == 567U) ? 32U : 64U);
    } else if (primary == 31U && (xo == 663U || xo == 695U || xo == 727U || xo == 759U || xo == 983U)) {
        info.semanticClass = PC_PPC_SEM_STORE; info.isMemoryAccess = 1U; info.registerFile = 2U;
        info.memoryWidthBits = ((xo == 727U || xo == 759U) ? 64U : 32U);
    } else if (primary == 31U && (xo == 597U || xo == 533U || xo == 725U || xo == 661U)) {
        /* lswi / lswx / stswi / stswx */
        info.semanticClass = ((xo == 597U || xo == 533U) ? PC_PPC_SEM_LOAD : PC_PPC_SEM_STORE);
        info.isMemoryAccess = 1U; info.registerFile = 1U; info.isMultipleOrString = 1U; info.memoryWidthBits = 8U;
    } else if (primary == 31U && (xo == 7U || xo == 39U || xo == 71U || xo == 103U || xo == 359U ||
                                  xo == 135U || xo == 167U || xo == 199U || xo == 231U || xo == 487U)) {
        /* AltiVec element/vector loads and stores */
        info.semanticClass = ((xo == 7U || xo == 39U || xo == 71U || xo == 103U || xo == 359U) ? PC_PPC_SEM_LOAD : PC_PPC_SEM_STORE);
        info.isMemoryAccess = 1U; info.registerFile = 3U;
        if (xo == 7U || xo == 135U) info.memoryWidthBits = 8U;
        else if (xo == 39U || xo == 167U) info.memoryWidthBits = 16U;
        else if (xo == 71U || xo == 199U) info.memoryWidthBits = 32U;
        else info.memoryWidthBits = 128U;
    } else if (primary == 31U && (xo == 21U || xo == 53U || xo == 341U || xo == 373U)) {
        /* ldx / ldux / lwax / lwaux */
        info.semanticClass = PC_PPC_SEM_LOAD; info.isMemoryAccess = 1U; info.registerFile = 1U;
        info.memoryWidthBits = ((xo == 21U || xo == 53U) ? 64U : 32U);
        info.memorySigned = ((xo == 341U || xo == 373U) ? 1U : 0U);
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary == 31U && (xo == 149U || xo == 181U)) {
        /* stdx / stdux */
        info.semanticClass = PC_PPC_SEM_STORE; info.isMemoryAccess = 1U; info.registerFile = 1U; info.memoryWidthBits = 64U;
        if (cpuClass == PC_PPC_CPU_G4) info.supportedForCPU = 0U;
    } else if (primary >= 32U && primary <= 45U) {
        info.isMemoryAccess = 1U;
        info.registerFile = 1U;
        if (primary <= 35U || (primary >= 40U && primary <= 43U)) info.semanticClass = PC_PPC_SEM_LOAD;
        else info.semanticClass = PC_PPC_SEM_STORE;
        if (primary == 34U || primary == 35U || primary == 38U || primary == 39U) info.memoryWidthBits = 8U;
        else if (primary >= 40U && primary <= 45U) info.memoryWidthBits = 16U;
        else info.memoryWidthBits = 32U;
        if (primary == 42U || primary == 43U) info.memorySigned = 1U;
        if (primary == 37U && ((word >> 21) & 0x1fU) == 1U && ((word >> 16) & 0x1fU) == 1U)
            info.stackFrameRelevant = 1U; /* stwu r1,d(r1) */
    } else if (primary == 31U && (xo == 23U || xo == 55U || xo == 87U || xo == 119U ||
                                  xo == 279U || xo == 311U || xo == 343U || xo == 375U ||
                                  xo == 534U || xo == 790U)) {
        info.semanticClass = PC_PPC_SEM_LOAD;
        info.isMemoryAccess = 1U;
        info.registerFile = 1U;
        if (xo == 87U || xo == 119U) info.memoryWidthBits = 8U;
        else if (xo == 279U || xo == 311U || xo == 343U || xo == 375U || xo == 790U) info.memoryWidthBits = 16U;
        else info.memoryWidthBits = 32U;
        if (xo == 343U || xo == 375U) info.memorySigned = 1U;
        if (xo == 534U || xo == 790U) info.isByteReversed = 1U;
    } else if (primary == 31U && (xo == 151U || xo == 183U || xo == 215U || xo == 247U ||
                                  xo == 407U || xo == 439U || xo == 662U || xo == 918U)) {
        info.semanticClass = PC_PPC_SEM_STORE;
        info.isMemoryAccess = 1U;
        info.registerFile = 1U;
        if (xo == 215U || xo == 247U) info.memoryWidthBits = 8U;
        else if (xo == 407U || xo == 439U || xo == 918U) info.memoryWidthBits = 16U;
        else info.memoryWidthBits = 32U;
        if (xo == 662U || xo == 918U) info.isByteReversed = 1U;
    } else if (primary == 10U || primary == 11U || (primary == 31U && (xo == 0U || xo == 32U))) {
        info.semanticClass = PC_PPC_SEM_COMPARE_CONDITION;
        info.conditionRegisterRelevant = 1U;
    } else if (primary == 16U && (word & 1U) != 0U) {
        info.conditionRegisterRelevant = 1U;
        info.branchBO = (unsigned int)((word >> 21) & 0x1fU);
        info.branchBI = (unsigned int)((word >> 16) & 0x1fU);
        info.semanticClass = PC_PPC_SEM_DIRECT_CALL;
        info.isCallLike = 1U;
    } else if (primary == 16U) {
        info.semanticClass = PC_PPC_SEM_CONDITIONAL_BRANCH;
        info.conditionRegisterRelevant = 1U;
        info.branchBO = (unsigned int)((word >> 21) & 0x1fU);
        info.branchBI = (unsigned int)((word >> 16) & 0x1fU);
    } else if (primary == 18U) {
        if ((word & 1U) != 0U) {
            info.semanticClass = PC_PPC_SEM_DIRECT_CALL;
            info.isCallLike = 1U;
        } else {
            info.semanticClass = PC_PPC_SEM_TAIL_BRANCH;
            info.isCallLike = 1U;
        }
    } else if (primary == 19U && xo == 16U) {
        if ((word & 1U) != 0U) {
            info.semanticClass = PC_PPC_SEM_INDIRECT_CALL;
            info.isCallLike = 1U;
            info.isIndirectBranch = 1U;
        } else {
            info.semanticClass = PC_PPC_SEM_RETURN;
        }
    } else if (primary == 19U && xo == 528U) {
        info.isIndirectBranch = 1U;
        if ((word & 1U) != 0U) {
            info.semanticClass = PC_PPC_SEM_INDIRECT_CALL;
            info.isCallLike = 1U;
        } else {
            info.semanticClass = PC_PPC_SEM_INDIRECT_BRANCH;
            info.isCallLike = 1U;
        }
    }
    return info;
}

PCPPCSemanticComparison PCPPCCompareInstructionSequences(const PCPPCInstruction *left,
                                                           unsigned int leftCount,
                                                           const PCPPCInstruction *right,
                                                           unsigned int rightCount,
                                                           PCPPCProcessorClass cpuClass)
{
    PCPPCSemanticComparison result;
    unsigned int i;
    unsigned int n;
    memset(&result, 0, sizeof(result));
    result.leftInstructionCount = leftCount;
    result.rightInstructionCount = rightCount;
    result.semanticCorrespondenceDoesNotEstablishConcurrency = 1U;
    result.complete = 1U;
    if (left == 0 || right == 0) {
        result.complete = 0U;
        result.unsupportedCount = leftCount + rightCount;
        return result;
    }
    n = (leftCount < rightCount ? leftCount : rightCount);
    result.comparableInstructionCount = n;
    for (i = 0U; i < n; i++) {
        PCPPCInstructionInfo a = PCPPCClassifyInstruction(left[i], cpuClass);
        PCPPCInstructionInfo b = PCPPCClassifyInstruction(right[i], cpuClass);
        int aOrder = PCPPCIsOrderingClass(a.semanticClass);
        int bOrder = PCPPCIsOrderingClass(b.semanticClass);
        int aAtomic = PCPPCIsAtomicClass(a.semanticClass);
        int bAtomic = PCPPCIsAtomicClass(b.semanticClass);
        if (!a.supportedForCPU || !b.supportedForCPU) result.unsupportedCount++;
        if (a.semanticClass == b.semanticClass) {
            result.exactSemanticClassMatches++;
            if (a.semanticClass != PC_PPC_SEM_OTHER) result.discriminatingSemanticClassMatches++;
        }
        if (aOrder) result.orderingInstructionCountLeft++;
        if (bOrder) result.orderingInstructionCountRight++;
        if ((aOrder || bOrder) && a.semanticClass != b.semanticClass)
            result.criticalOrderingDifference = 1U;
        if ((aAtomic || bAtomic) && a.semanticClass != b.semanticClass)
            result.atomicProtocolDifference = 1U;
        if (a.isMemoryAccess || b.isMemoryAccess) {
            if (a.semanticClass != b.semanticClass ||
                a.memoryWidthBits != b.memoryWidthBits ||
                a.memorySigned != b.memorySigned ||
                a.isByteReversed != b.isByteReversed ||
                a.registerFile != b.registerFile ||
                a.isMultipleOrString != b.isMultipleOrString)
                result.memorySemanticDifference = 1U;
            if (a.isByteReversed != b.isByteReversed)
                result.byteOrderSemanticDifference = 1U;
        }
        if (a.conditionRegisterRelevant || b.conditionRegisterRelevant) {
            if (a.semanticClass != b.semanticClass || a.branchBO != b.branchBO || a.branchBI != b.branchBI)
                result.conditionSemanticDifference = 1U;
        }
        if (a.semanticClass != PC_PPC_SEM_OTHER && a.semanticClass != PC_PPC_SEM_PIC_PC_MATERIALIZE)
            result.discriminatingSignalCount++;
    }
    if (leftCount != rightCount) {
        result.complete = 0U;
        result.unsupportedCount += (leftCount > rightCount ? leftCount - rightCount : rightCount - leftCount);
    }
    /* W3G5-06 / L-4: instructions the selected CPU class does not support are not compared; a comparison that skipped any is not complete. */
    if (result.unsupportedCount != 0U) result.complete = 0U;
    result.lowInformationRegion = (result.discriminatingSignalCount == 0U ? 1U : 0U);
    return result;
}

static PCTargetSInt32 PCPPCBranchDisplacement(PCPPCInstruction word)
{
    PCTargetUInt32 li = word & 0x03fffffcU;
    if ((li & 0x02000000U) != 0U) li |= 0xfc000000U;
    return (PCTargetSInt32)li;
}

static PCTargetSInt32 PCPPCConditionalBranchDisplacement(PCPPCInstruction word)
{
    PCTargetUInt32 bd = word & 0x0000fffcU;
    if ((bd & 0x00008000U) != 0U) bd |= 0xffff0000U;
    return (PCTargetSInt32)bd;
}

static PCTargetUInt32 PCPPCBranchTarget(PCPPCInstruction word, PCTargetUInt32 source)
{
    PCTargetUInt32 primary = (word >> 26) & 0x3fU;
    PCTargetSInt32 displacement;
    if (primary == 18U) displacement = PCPPCBranchDisplacement(word);
    else displacement = PCPPCConditionalBranchDisplacement(word);
    if ((word & 2U) != 0U) return (PCTargetUInt32)displacement;
    return source + (PCTargetUInt32)displacement;
}

unsigned int PCPPCBuildCallGraphChecked(const PCPPCInstruction *words,
                                        unsigned int count,
                                        PCTargetUInt32 baseAddress,
                                        PCPPCGraphEdge *edges,
                                        unsigned int maxEdges,
                                        PCPPCProcessorClass cpuClass,
                                        int *allocationFailed)
{
    unsigned int i;
    unsigned int outCount = 0U;
    if (allocationFailed != 0) *allocationFailed = 0;
    if (words == 0 || edges == 0 || maxEdges == 0U) return 0U;
    for (i = 0U; i < count && outCount < maxEdges; i++) {
        PCPPCInstructionInfo info = PCPPCClassifyInstruction(words[i], cpuClass);
        PCTargetUInt32 source = baseAddress + (PCTargetUInt32)(i * 4U);
        PCTargetUInt32 primary = (words[i] >> 26) & 0x3fU;
        if (info.semanticClass == PC_PPC_SEM_DIRECT_CALL && (primary == 18U || primary == 16U)) {
            PCTargetUInt32 target = PCPPCBranchTarget(words[i], source);
            /* Only the measured link-to-next plus mflr sequence proves PC materialisation. */
            if (target == source + 4U && i + 1U < count &&
                (words[i + 1U] & 0xfc1fffffU) == 0x7c0802a6U) continue;
            edges[outCount].sourceAddress = source;
            edges[outCount].targetAddress = target;
            edges[outCount].kind = PC_PPC_EDGE_DIRECT_CALL;
            outCount++;
        } else if (info.semanticClass == PC_PPC_SEM_TAIL_BRANCH) {
            edges[outCount].sourceAddress = source;
            edges[outCount].targetAddress = PCPPCBranchTarget(words[i], source);
            edges[outCount].kind = PC_PPC_EDGE_TAIL_CALL;
            outCount++;
        } else if (info.semanticClass == PC_PPC_SEM_INDIRECT_CALL || info.semanticClass == PC_PPC_SEM_INDIRECT_BRANCH) {
            edges[outCount].sourceAddress = source;
            edges[outCount].targetAddress = 0U;
            edges[outCount].kind = PC_PPC_EDGE_UNRESOLVED_INDIRECT;
            outCount++;
        }
    }
    return outCount;
}
