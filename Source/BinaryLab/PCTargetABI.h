#ifndef PC_TARGET_ABI_H
#define PC_TARGET_ABI_H

/*
 * Target ABI Isolation
 *
 * These types represent values from a retained target specimen.  They are not
 * host pointers and must never be cast to or from host pointer types.
 */
typedef unsigned int PCTargetUInt32;
typedef signed int PCTargetSInt32;

typedef struct PCTargetUInt64 {
    PCTargetUInt32 high;
    PCTargetUInt32 low;
} PCTargetUInt64;

typedef enum PCTargetAddressDomain {
    PC_TARGET_ADDRESS_VM = 1,
    PC_TARGET_ADDRESS_POINTER = 2,
    PC_TARGET_ADDRESS_FILE_OFFSET = 3
} PCTargetAddressDomain;

typedef struct PCTargetAddress32 {
    PCTargetUInt32 value;
    PCTargetAddressDomain domain;
} PCTargetAddress32;

#define PC_TARGET_U64(hi, lo) PCTargetUInt64Make((hi), (lo))

PCTargetUInt64 PCTargetUInt64Make(PCTargetUInt32 high, PCTargetUInt32 low);
PCTargetUInt32 PCTargetReadBE32(const unsigned char *bytes);

#endif
