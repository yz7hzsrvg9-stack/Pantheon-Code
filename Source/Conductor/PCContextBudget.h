#ifndef PC_CONTEXT_BUDGET_H
#define PC_CONTEXT_BUDGET_H
#include <stddef.h>
#include <math.h>
/* CC-8: deterministic estimates use only the previous delivered measurement. */
typedef struct { size_t estimated_tokens, fixed_tokens, soft_history_bytes, hard_history_bytes; double ratio; int over_hard, use_default; } pc_context_measurement;
static size_t pc_context_size(double value) {
    double maximum=(double)((size_t)-1);
    if (!(value>0.0)) return 0U;
    if (value>=maximum) return (size_t)-1;
    return (size_t)value;
}
static pc_context_measurement pc_context_measure(size_t request_bytes, size_t limit_tokens, size_t previous_bytes, size_t previous_tokens, size_t previous_history_bytes) {
    pc_context_measurement m = {0U,0U,0U,0U,3.5,0,0};
    double fixed, soft, hard;
    if (previous_bytes>0U && previous_tokens>0U) {
        double ratio=(double)previous_bytes/(double)previous_tokens;
        if (ratio<3.5) m.ratio=ratio;
        fixed=((double)previous_bytes-(double)(previous_history_bytes>previous_bytes ? previous_bytes : previous_history_bytes))/m.ratio;
    } else fixed=(double)request_bytes/m.ratio;
    m.estimated_tokens=pc_context_size(ceil((double)request_bytes/m.ratio));
    m.fixed_tokens=pc_context_size(ceil(fixed));
    if (limit_tokens==0U) return m;
    m.over_hard=((double)request_bytes/m.ratio>(double)limit_tokens*0.92);
    m.use_default=(fixed >= (double)limit_tokens*0.80);
    if (m.use_default) return m;
    soft=((double)limit_tokens*0.80-fixed)*m.ratio;
    hard=((double)limit_tokens*0.92-fixed)*m.ratio;
    m.soft_history_bytes=pc_context_size(soft<65536.0 ? 65536.0 : floor(soft));
    m.hard_history_bytes=pc_context_size(hard<65536.0 ? 65536.0 : floor(hard));
    return m;
}
#endif
