#include "PCTargetABI.h"

PCTargetUInt64 PCTargetUInt64Make(PCTargetUInt32 high, PCTargetUInt32 low)
{
    PCTargetUInt64 value;
    value.high = high;
    value.low = low;
    return value;
}


PCTargetUInt32 PCTargetReadBE32(const unsigned char *bytes)
{
    if (bytes == 0) return 0U;
    return (((PCTargetUInt32)bytes[0]) << 24) |
           (((PCTargetUInt32)bytes[1]) << 16) |
           (((PCTargetUInt32)bytes[2]) << 8) |
           ((PCTargetUInt32)bytes[3]);
}
