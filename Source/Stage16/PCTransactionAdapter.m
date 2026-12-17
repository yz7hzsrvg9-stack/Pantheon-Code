/*
 * PCTransactionAdapter.m — Objective-C boundary for the canonical Contract 02 engine. See PCTransactionAdapter.h.
 */
#import "PCTransactionAdapter.h"
#import "PCLineageOwner.h"
#import "../JSON/PCJSON.h"
#import "../BinaryLab/PCPharosContract.h"
#import "../Tools/PCCapabilityRegistry.h"
#import "../Tools/PCCapabilityDefinitions.h"
#import "../Tools/PCToolExecutor.h"
#import "../Tools/PCRefusalDeclaration.h"
#import "../Terminal/PCCommandHistoryStore.h"
#import "../Build/PCBuildHistoryStore.h"

@interface PCBuildHistoryStore (PCTXExactBuild)
- (NSDictionary *)localRetainedRecordForIdentifier:(NSString *)buildIdentifier;
@end
#import "PCActionIdentity.h"                  /* G5C16 R2: PCUnknownCapabilityIdentity (amend-contract 1.6); re-homed from the retired liveness controller */
#include "PCTransactionCore.h"
#include "PCAcquisitionCore.h"
#include "PCIdentity.h"
#include "PCRefusalRouter.h"
#include "PCRefusalProvenance.h"
#include "PCMutationJournal.h"
#include "PCSourceTreeFingerprint.h"            /* G5C16 D2: PC_SOURCE_TREE_FINGERPRINT (the gate writes it; SESSION owns the file) */
#include "../Tools/PCCapabilityAuthority.h"
#include <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

static void PCTXCancelAdapterInitialisation(void *opaque)
{
    PCTransactionAdapter **adapter=(PCTransactionAdapter **)opaque;
    if (adapter!=NULL && *adapter!=nil) { PCTransactionAdapter *owned=*adapter; *adapter=nil; [owned release]; }
}

/* A test failure is an observed negative result only when the command
 * owner returned a complete, durably retained nonzero execution.  Missing
 * or contradictory owner facts remain on the ordinary refusal/host path. */
static BOOL PCTXBoolIs(id value, BOOL expected)
{
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() && [value boolValue]==expected);
}
static BOOL PCTXStrictNonnegativeInt(id value, int maximum, int *out)
{
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    const char *type=[value objCType];
    if (type==NULL || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL || [value intValue]<0 || [value intValue]>maximum ||
        [value compare:[NSNumber numberWithInt:[value intValue]]]!=NSOrderedSame) return NO;
    if (out!=NULL) *out=[value intValue];
    return YES;
}
static BOOL PCTXCompletedNegativeTest(NSString *capability, NSDictionary *result, NSDictionary *context)
{
    if (![capability isEqual:@"run_tests"] || ![result isKindOfClass:[NSDictionary class]] ||
        !PCTXBoolIs([result objectForKey:@"ok"],NO) || !PCTXBoolIs([result objectForKey:@"launched"],YES) ||
        ![[result objectForKey:@"action"] isEqual:@"run_tests"] ||
        ([result objectForKey:@"cancelled"]!=nil && !PCTXBoolIs([result objectForKey:@"cancelled"],NO)) ||
        [result objectForKey:@"code"]!=nil) return NO;
    id payload=[result objectForKey:@"result"];
    if (![payload isKindOfClass:[NSDictionary class]] ||
        (![[payload objectForKey:@"test_mechanism"] isEqual:@"shell_script"] && ![[payload objectForKey:@"test_mechanism"] isEqual:@"make_target"]) ||
        !PCTXBoolIs([payload objectForKey:@"tests_succeeded"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"tests_authoritative_for_current_source"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"test_process_tree_clean"],YES) ||
        !PCTXBoolIs([payload objectForKey:@"test_evidence_capture_complete"],YES)) return NO;
    id command=[payload objectForKey:@"command_result"];
    if (![command isKindOfClass:[NSDictionary class]] || !PCTXBoolIs([command objectForKey:@"ok"],NO) ||
        !PCTXBoolIs([command objectForKey:@"launched"],YES) || !PCTXBoolIs([command objectForKey:@"cancelled"],NO) ||
        !PCTXBoolIs([command objectForKey:@"command_history_persisted"],YES) ||
        !PCTXBoolIs([command objectForKey:@"complete_raw_logs_retained"],YES)) return NO;
    id effective=[command objectForKey:@"execution_effective_status"];
    BOOL signalled=[effective isEqual:@"LEADER_SIGNALLED"];
    if (!signalled && ![effective isEqual:@"COMPLETED_NONZERO"]) return NO;
    id record=[command objectForKey:@"result"], status=[command objectForKey:@"status"];
    if (![record isKindOfClass:[NSDictionary class]] || ![status isKindOfClass:[NSNumber class]]) return NO;
    const char *type=[status objCType];
    if (CFGetTypeID((CFTypeRef)status)==CFBooleanGetTypeID() || type==NULL || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL || [status intValue]<=0 ||
        [status compare:[NSNumber numberWithInt:[status intValue]]]!=NSOrderedSame ||
        ![[payload objectForKey:@"status"] isEqual:status] || ![[record objectForKey:@"exit_status"] isEqual:status] ||
        ![[record objectForKey:@"origin"] isEqual:@"agent-test"] || !PCTXBoolIs([record objectForKey:@"launched"],YES) ||
        ![[record objectForKey:@"state"] isEqual:@"FAILED"] ||
        ![[record objectForKey:@"execution_effective_status"] isEqual:effective] ||
        !PCTXBoolIs([record objectForKey:@"process_tree_complete"],YES) ||
        !PCTXBoolIs([record objectForKey:@"stdout_log_complete"],YES) || !PCTXBoolIs([record objectForKey:@"stderr_log_complete"],YES) ||
        !PCTXBoolIs([record objectForKey:@"combined_log_complete"],YES) || !PCTXBoolIs([record objectForKey:@"command_history_persisted"],YES) ||
        !PCTXBoolIs([record objectForKey:@"wait_status_lost"],NO) || !PCTXBoolIs([record objectForKey:@"cancelled"],NO) ||
        !PCTXBoolIs([record objectForKey:@"process_group_residual"],NO) || !PCTXBoolIs([record objectForKey:@"pipes_abandoned_after_leader_exit"],NO)) return NO;
    if (signalled) {
        id signal=[record objectForKey:@"signal"];
        const char *signalType=([signal isKindOfClass:[NSNumber class]] ? [signal objCType] : NULL);
        if (![signal isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)signal)==CFBooleanGetTypeID() ||
            signalType==NULL || signalType[1]!='\0' || strchr("cCsSiIlLqQ",signalType[0])==NULL ||
            [signal compare:[NSNumber numberWithInt:[signal intValue]]]!=NSOrderedSame ||
            [signal intValue]<=0 || [signal intValue]>127 || [status intValue]!=128+[signal intValue] ||
            !PCTXBoolIs([record objectForKey:@"timed_out"],NO) || !PCTXBoolIs([record objectForKey:@"output_limit_exceeded"],NO) ||
            !PCTXBoolIs([record objectForKey:@"termination_failed"],NO) || !PCTXBoolIs([record objectForKey:@"resource_limit_setup_failed"],NO) ||
            !PCTXBoolIs([record objectForKey:@"observer_exception"],NO) || !PCTXBoolIs([record objectForKey:@"exec_failed"],NO) ||
            !PCTXBoolIs([record objectForKey:@"pipe_holder_outside_process_group"],NO) || !PCTXBoolIs([record objectForKey:@"process_tree_terminated"],YES)) return NO;
    }
    id identifier=[record objectForKey:@"command_identifier"], workspace=[context objectForKey:@"workspace_root"];
    if (![identifier isKindOfClass:[NSString class]] || ![identifier hasPrefix:@"COMMAND-"] || !pc_id_valid([identifier UTF8String])) return NO;
    NSDictionary *retained=[PCCommandHistoryStore retainedRecordForIdentifier:identifier workspaceRoot:workspace];
    id callID=[context objectForKey:@"call_id"], turn=[context objectForKey:@"turn"], hash=[context objectForKey:@"journal_hash"], lineage=[context objectForKey:@"lineage_id"];
    if (![retained isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] || [callID length]==0U ||
        ![turn isKindOfClass:[NSNumber class]] || ![hash isKindOfClass:[NSString class]] || [hash length]!=64U ||
        ![lineage isKindOfClass:[NSString class]] || [lineage length]==0U || ![[context objectForKey:@"owner_test_command_id"] isEqual:identifier] ||
        ![[retained objectForKey:@"test_origin_lineage_id"] isEqual:lineage] || ![[retained objectForKey:@"test_origin_call_id"] isEqual:callID] || ![[retained objectForKey:@"test_origin_turn"] isEqual:turn] ||
        ![[retained objectForKey:@"test_origin_arguments_sha256"] isEqual:hash]) return NO;
    NSArray *keys=[NSArray arrayWithObjects:@"command_identifier",@"workspace_root",@"origin",@"state",@"launched",@"exit_status",
        @"execution_effective_status",@"process_tree_complete",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",
        @"command_history_persisted",@"wait_status_lost",@"cancelled",@"process_group_residual",@"pipes_abandoned_after_leader_exit",
        @"stdout_log_path",@"stderr_log_path",@"combined_log_path",@"test_origin_call_id",@"test_origin_turn",@"test_origin_arguments_sha256",@"test_origin_lineage_id",nil];
    for (NSString *key in keys) if ([record objectForKey:key]==nil || ![[record objectForKey:key] isEqual:[retained objectForKey:key]]) return NO;
    if (signalled) {
        NSArray *signalKeys=[NSArray arrayWithObjects:@"signal",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",@"observer_exception",@"exec_failed",@"pipe_holder_outside_process_group",@"process_tree_terminated",nil];
        for (NSString *key in signalKeys) if ([record objectForKey:key]==nil || ![[record objectForKey:key] isEqual:[retained objectForKey:key]]) return NO;
    }
    return YES;
}

static BOOL PCTXCompletedNegativeCommand(NSString *capability, NSDictionary *result, NSDictionary *context)
{
    if (![capability isEqual:@"run_command"] || ![result isKindOfClass:[NSDictionary class]] ||
        !PCTXBoolIs([result objectForKey:@"ok"],NO) || ![[result objectForKey:@"action"] isEqual:@"run_command"] ||
        [result objectForKey:@"code"]!=nil) return NO;
    id command=result;
    if (![command isKindOfClass:[NSDictionary class]] || !PCTXBoolIs([command objectForKey:@"ok"],NO) ||
        !PCTXBoolIs([command objectForKey:@"launched"],YES) || !PCTXBoolIs([command objectForKey:@"cancelled"],NO) ||
        !PCTXBoolIs([command objectForKey:@"command_history_persisted"],YES) ||
        !PCTXBoolIs([command objectForKey:@"complete_raw_logs_retained"],YES)) return NO;
    id effective=[command objectForKey:@"execution_effective_status"];
    BOOL signalled=[effective isEqual:@"LEADER_SIGNALLED"];
    if (!signalled && ![effective isEqual:@"COMPLETED_NONZERO"]) return NO;
    id record=[command objectForKey:@"result"], status=[command objectForKey:@"status"];
    if (![record isKindOfClass:[NSDictionary class]] || ![status isKindOfClass:[NSNumber class]]) return NO;
    const char *type=[status objCType];
    id signal=[record objectForKey:@"signal"];
    const char *signalType=([signal isKindOfClass:[NSNumber class]] ? [signal objCType] : NULL);
    if (![signal isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)signal)==CFBooleanGetTypeID() ||
        signalType==NULL || signalType[1]!='\0' || strchr("cCsSiIlLqQ",signalType[0])==NULL ||
        [signal compare:[NSNumber numberWithInt:[signal intValue]]]!=NSOrderedSame ||
        (signalled ? ([signal intValue]<=0 || [signal intValue]>127 || [status intValue]!=128+[signal intValue]) : [signal intValue]!=0) ||
        !PCTXBoolIs([record objectForKey:@"timed_out"],NO) || !PCTXBoolIs([record objectForKey:@"output_limit_exceeded"],NO) ||
        !PCTXBoolIs([record objectForKey:@"termination_failed"],NO) || !PCTXBoolIs([record objectForKey:@"resource_limit_setup_failed"],NO) ||
        !PCTXBoolIs([record objectForKey:@"observer_exception"],NO) || !PCTXBoolIs([record objectForKey:@"exec_failed"],NO) ||
        !PCTXBoolIs([record objectForKey:@"process_tree_terminated"],YES) ||
        !PCTXBoolIs([record objectForKey:@"pipe_holder_outside_process_group"],NO)) return NO;
    if (CFGetTypeID((CFTypeRef)status)==CFBooleanGetTypeID() || type==NULL || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL || [status intValue]<=0 ||
        [status compare:[NSNumber numberWithInt:[status intValue]]]!=NSOrderedSame ||
        ![[record objectForKey:@"exit_status"] isEqual:status] ||
        ![[record objectForKey:@"origin"] isEqual:@"agent"] || !PCTXBoolIs([record objectForKey:@"launched"],YES) ||
        ![[record objectForKey:@"state"] isEqual:@"FAILED"] ||
        ![[record objectForKey:@"execution_effective_status"] isEqual:effective] ||
        !PCTXBoolIs([record objectForKey:@"process_tree_complete"],YES) ||
        !PCTXBoolIs([record objectForKey:@"stdout_log_complete"],YES) || !PCTXBoolIs([record objectForKey:@"stderr_log_complete"],YES) ||
        !PCTXBoolIs([record objectForKey:@"combined_log_complete"],YES) || !PCTXBoolIs([record objectForKey:@"command_history_persisted"],YES) ||
        !PCTXBoolIs([record objectForKey:@"wait_status_lost"],NO) || !PCTXBoolIs([record objectForKey:@"cancelled"],NO) ||
        !PCTXBoolIs([record objectForKey:@"process_group_residual"],NO) || !PCTXBoolIs([record objectForKey:@"pipes_abandoned_after_leader_exit"],NO)) return NO;
    id identifier=[record objectForKey:@"command_identifier"], workspace=[context objectForKey:@"workspace_root"];
    if (![identifier isKindOfClass:[NSString class]] || ![identifier hasPrefix:@"COMMAND-"] || !pc_id_valid([identifier UTF8String])) return NO;
    NSDictionary *retained=[PCCommandHistoryStore retainedRecordForIdentifier:identifier workspaceRoot:workspace];
    id callID=[context objectForKey:@"call_id"], turn=[context objectForKey:@"turn"], hash=[context objectForKey:@"journal_hash"], lineage=[context objectForKey:@"lineage_id"];
    if (![retained isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] || [callID length]==0U ||
        ![turn isKindOfClass:[NSNumber class]] || ![hash isKindOfClass:[NSString class]] || [hash length]!=64U ||
        ![lineage isKindOfClass:[NSString class]] || [lineage length]==0U || ![[context objectForKey:@"owner_test_command_id"] isEqual:identifier] ||
        ![[retained objectForKey:@"test_origin_lineage_id"] isEqual:lineage] || ![[retained objectForKey:@"test_origin_call_id"] isEqual:callID] || ![[retained objectForKey:@"test_origin_turn"] isEqual:turn] ||
        ![[retained objectForKey:@"test_origin_arguments_sha256"] isEqual:hash]) return NO;
    NSArray *keys=[NSArray arrayWithObjects:@"command_identifier",@"workspace_root",@"origin",@"state",@"launched",@"exit_status",
        @"execution_effective_status",@"process_tree_complete",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",
        @"command_history_persisted",@"wait_status_lost",@"cancelled",@"process_group_residual",@"pipes_abandoned_after_leader_exit",
        @"signal",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",@"observer_exception",@"exec_failed",@"process_tree_terminated",@"pipe_holder_outside_process_group",
        @"stdout_log_path",@"stderr_log_path",@"combined_log_path",@"test_origin_call_id",@"test_origin_turn",@"test_origin_arguments_sha256",@"test_origin_lineage_id",nil];
    for (NSString *key in keys) if ([record objectForKey:key]==nil || ![[record objectForKey:key] isEqual:[retained objectForKey:key]]) return NO;
    return YES;
}

/* The Xcode path proves a target build, not that its test suite ran. */
static BOOL PCTXCompletedTestTargetBuild(NSString *capability, NSDictionary *result, NSDictionary *context)
{
    if (![capability isEqual:@"run_tests"] || ![result isKindOfClass:[NSDictionary class]] ||
        !PCTXBoolIs([result objectForKey:@"ok"],NO) || !PCTXBoolIs([result objectForKey:@"launched"],YES) ||
        ![[result objectForKey:@"action"] isEqual:@"run_tests"] || [result objectForKey:@"code"]!=nil ||
        ([result objectForKey:@"cancelled"]!=nil && !PCTXBoolIs([result objectForKey:@"cancelled"],NO))) return NO;
    id payload=[result objectForKey:@"result"];
    if (![payload isKindOfClass:[NSDictionary class]] || ![[payload objectForKey:@"test_mechanism"] isEqual:@"xcode_target"] ||
        ![[payload objectForKey:@"test_execution_status"] isEqual:@"NOT_ESTABLISHED"] ||
        !PCTXBoolIs([payload objectForKey:@"tests_succeeded"],NO) || !PCTXBoolIs([payload objectForKey:@"tests_authoritative_for_current_source"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"launched"],YES) || !PCTXBoolIs([payload objectForKey:@"tool_succeeded"],YES) || !PCTXBoolIs([payload objectForKey:@"cancelled"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"timed_out"],NO) || !PCTXBoolIs([payload objectForKey:@"output_limit_exceeded"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"termination_failed"],NO) || !PCTXBoolIs([payload objectForKey:@"resource_limit_setup_failed"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"wait_status_lost"],NO) || !PCTXBoolIs([payload objectForKey:@"process_group_residual"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"process_tree_terminated"],YES) || !PCTXBoolIs([payload objectForKey:@"pipes_abandoned_after_leader_exit"],NO) ||
        !PCTXBoolIs([payload objectForKey:@"stdout_log_complete"],YES) || !PCTXBoolIs([payload objectForKey:@"stderr_log_complete"],YES) ||
        !PCTXBoolIs([payload objectForKey:@"combined_log_complete"],YES) || !PCTXBoolIs([payload objectForKey:@"build_history_persisted"],YES)) return NO;
    id status=[payload objectForKey:@"status"], success=[payload objectForKey:@"build_succeeded"], targetSuccess=[payload objectForKey:@"test_target_build_succeeded"];
    int statusValue=0, signalValue=0;
    if (!PCTXStrictNonnegativeInt(status,INT_MAX,&statusValue) || !PCTXStrictNonnegativeInt([payload objectForKey:@"signal"],127,&signalValue)) return NO;
    NSString *truth=[payload objectForKey:@"build_truth_state"];
    BOOL clean=(signalValue==0 && statusValue==0 && [truth isEqual:@"SUCCEEDED"] && PCTXBoolIs(success,YES));
    BOOL negative=(signalValue==0 && statusValue>0 && [truth isEqual:@"FAILED"] && PCTXBoolIs(success,NO)) ||
        (signalValue>0 && statusValue==128+signalValue && [truth isEqual:@"FAILED"] && PCTXBoolIs(success,NO));
    BOOL conflict=(signalValue==0 && statusValue==0 && [truth isEqual:@"AMBIGUOUS_DIAGNOSTIC_CONFLICT"] && PCTXBoolIs(success,NO) &&
        PCTXBoolIs([payload objectForKey:@"build_truth_conflict"],YES) && PCTXBoolIs([payload objectForKey:@"diagnostic_capture_complete"],YES));
    if ((!clean && !negative && !conflict) || !PCTXBoolIs(targetSuccess,clean) ||
        ((clean || negative) && !PCTXBoolIs([payload objectForKey:@"build_truth_conflict"],NO)) ||
        !PCTXBoolIs([payload objectForKey:@"diagnostic_capture_complete"],YES) ||
        (conflict && ![[payload objectForKey:@"build_failure_class"] isEqual:@"diagnostic_conflict"]) ||
        (negative && ![[NSArray arrayWithObjects:@"build",@"invocation",nil] containsObject:[payload objectForKey:@"build_failure_class"]])) return NO;
    id identifier=[payload objectForKey:@"build_identifier"], root=[payload objectForKey:@"workspace_root"], workspace=[context objectForKey:@"workspace_root"];
    if (![identifier isKindOfClass:[NSString class]] || ![identifier hasPrefix:@"BUILD-"] || !pc_id_valid([identifier UTF8String]) ||
        ![[context objectForKey:@"owner_test_build_id"] isEqual:identifier] || ![root isKindOfClass:[NSString class]] || ![workspace isKindOfClass:[NSString class]]) return NO;
    NSString *projectRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *workspaceRoot=[[[workspace stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *prefix=([workspaceRoot isEqual:@"/"] ? workspaceRoot : [workspaceRoot stringByAppendingString:@"/"]);
    BOOL historicalNested=(![projectRoot isEqual:workspaceRoot] && [projectRoot hasPrefix:prefix]);
    if (![projectRoot isEqual:workspaceRoot] && !historicalNested) return NO;
    id projectPath=[payload objectForKey:@"test_project_path"], requestedTarget=[payload objectForKey:@"test_requested_target"];
    if (![projectPath isKindOfClass:[NSString class]] || ![requestedTarget isKindOfClass:[NSString class]] || [requestedTarget length]==0U ||
        ![[payload objectForKey:@"test_target"] isEqual:requestedTarget] ||
        ![[projectPath lastPathComponent] isEqual:[payload objectForKey:@"project"]] ||
        ![[projectPath stringByStandardizingPath] isEqual:projectPath] ||
        ![[[projectPath stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:projectPath] || ![projectPath hasPrefix:prefix]) return NO;
    if (historicalNested) {
        if (![[projectPath stringByDeletingLastPathComponent] isEqual:projectRoot] ||
            ([payload objectForKey:@"project_path"]!=nil && ![[payload objectForKey:@"project_path"] isEqual:projectPath])) return NO;
    } else if (![[payload objectForKey:@"project_path"] isEqual:projectPath]) return NO;
    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:projectRoot] autorelease];
    NSDictionary *retained=[store localRetainedRecordForIdentifier:identifier];
    id retainedProject=[retained objectForKey:@"project_path"];
    if ((!historicalNested || retainedProject!=nil) && ![retainedProject isEqual:projectPath]) return NO;
    id version=[retained objectForKey:@"owner_receipt_version"];
    if (![version isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)version)!=CFNumberGetTypeID() || CFNumberIsFloatType((CFNumberRef)version) || [version longLongValue]!=1) return NO;
    id callID=[context objectForKey:@"call_id"], turn=[context objectForKey:@"turn"], hash=[context objectForKey:@"journal_hash"], lineage=[context objectForKey:@"lineage_id"];
    if (![retained isKindOfClass:[NSDictionary class]] || ![callID isKindOfClass:[NSString class]] || [callID length]==0U ||
        ![turn isKindOfClass:[NSNumber class]] || ![hash isKindOfClass:[NSString class]] || [hash length]!=64U || ![lineage isKindOfClass:[NSString class]] || [lineage length]==0U ||
        ![[retained objectForKey:@"test_origin_lineage_id"] isEqual:lineage] || ![[retained objectForKey:@"test_origin_call_id"] isEqual:callID] ||
        ![[retained objectForKey:@"test_origin_turn"] isEqual:turn] || ![[retained objectForKey:@"test_origin_arguments_sha256"] isEqual:hash]) return NO;
    NSArray *keys=[NSArray arrayWithObjects:@"build_identifier",@"workspace_root",@"action",@"project",@"target",@"test_requested_target",@"test_project_path",@"status",@"build_succeeded",@"build_truth_state",@"launched",@"cancelled",
        @"wait_status_lost",@"process_group_residual",@"process_tree_terminated",@"pipes_abandoned_after_leader_exit",@"signal",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",@"stdout_log_complete",@"stderr_log_complete",
        @"combined_log_complete",@"build_history_persisted",@"build_truth_conflict",@"diagnostic_capture_complete",@"log_path",@"stdout_log_path",@"stderr_log_path",@"test_origin_lineage_id",@"test_origin_call_id",
        @"test_origin_turn",@"test_origin_arguments_sha256",nil];
    for (NSString *key in keys) if ([payload objectForKey:key]==nil || ![[payload objectForKey:key] isEqual:[retained objectForKey:key]]) return NO;
    NSArray *booleanKeys=[NSArray arrayWithObjects:@"build_succeeded",@"launched",@"cancelled",@"wait_status_lost",@"process_group_residual",@"process_tree_terminated",@"pipes_abandoned_after_leader_exit",@"timed_out",@"output_limit_exceeded",@"termination_failed",@"resource_limit_setup_failed",@"stdout_log_complete",@"stderr_log_complete",@"combined_log_complete",@"build_history_persisted",@"build_truth_conflict",@"diagnostic_capture_complete",nil];
    for (NSString *key in booleanKeys) {
        id value=[retained objectForKey:key];
        if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFBooleanGetTypeID()) return NO;
    }
    int retainedStatus=0, retainedSignal=0;
    if (!PCTXStrictNonnegativeInt([retained objectForKey:@"status"],INT_MAX,&retainedStatus) ||
        !PCTXStrictNonnegativeInt([retained objectForKey:@"signal"],127,&retainedSignal) || retainedStatus!=statusValue || retainedSignal!=signalValue) return NO;
    if ((negative || conflict) && ![[payload objectForKey:@"build_failure_class"] isEqual:[retained objectForKey:@"build_failure_class"]]) return NO;
    return YES;
}

static NSString *PCTXSHA256Hex(NSString *text);

#ifndef PC_SOURCE_TREE_FINGERPRINT
#error "PCSourceTreeFingerprint.h must define PC_SOURCE_TREE_FINGERPRINT (provenance A.4.4)"
#endif

/* ------------------------------------------------------------------ */
/* canonical serialization (deterministic: sorted keys)                */
/* ------------------------------------------------------------------ */

static void PCTXAppendString(NSMutableString *out, NSString *s)
{
    NSUInteger i, n = [s length];
    [out appendString:@"\""];
    for (i = 0; i < n; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '"') [out appendString:@"\\\""];
        else if (c == '\\') [out appendString:@"\\\\"];
        else if (c == '\n') [out appendString:@"\\n"];
        else if (c == '\r') [out appendString:@"\\r"];
        else if (c == '\t') [out appendString:@"\\t"];
        else if (c < 0x20) [out appendFormat:@"\\u%04x", (unsigned int)c];
        else [out appendFormat:@"%C", c];
    }
    [out appendString:@"\""];
}

static void PCTXAppendCanonical(NSMutableString *out, id value)
{
    if (value == nil || [value isKindOfClass:[NSNull class]]) {
        [out appendString:@"null"];
    } else if ([value isKindOfClass:[NSDictionary class]]) {
        NSArray *keys = [[(NSDictionary *)value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSUInteger i;
        [out appendString:@"{"];
        for (i = 0; i < [keys count]; i++) {
            id key = [keys objectAtIndex:i];
            if (i > 0) [out appendString:@","];
            PCTXAppendString(out, [key description]);
            [out appendString:@":"];
            PCTXAppendCanonical(out, [(NSDictionary *)value objectForKey:key]);
        }
        [out appendString:@"}"];
    } else if ([value isKindOfClass:[NSArray class]]) {
        NSUInteger i;
        [out appendString:@"["];
        for (i = 0; i < [(NSArray *)value count]; i++) {
            if (i > 0) [out appendString:@","];
            PCTXAppendCanonical(out, [(NSArray *)value objectAtIndex:i]);
        }
        [out appendString:@"]"];
    } else if ([value isKindOfClass:[NSNumber class]]) {
        if (CFGetTypeID((CFTypeRef)value) == CFBooleanGetTypeID())
            [out appendString:([value boolValue] ? @"true" : @"false")];
        else
            [out appendString:[(NSNumber *)value stringValue]];
    } else if ([value isKindOfClass:[NSString class]]) {
        PCTXAppendString(out, value);
    } else if ([value isKindOfClass:[NSDate class]]) {
        NSDate *whole=[NSDate dateWithTimeIntervalSince1970:floor([(NSDate *)value timeIntervalSince1970])];
        PCTXAppendString(out, [whole description]);
    } else {
        PCTXAppendString(out, [value description]);
    }
}

static pc_tx_type PCTXTypeOf(id value)
{
    if (value == nil) return PC_TX_T_ABSENT;
    if ([value isKindOfClass:[NSNull class]]) return PC_TX_T_NULL;
    if ([value isKindOfClass:[NSString class]]) return PC_TX_T_STRING;
    if ([value isKindOfClass:[NSDictionary class]]) return PC_TX_T_OBJECT;
    if ([value isKindOfClass:[NSArray class]]) return PC_TX_T_ARRAY;
    if ([value isKindOfClass:[NSNumber class]])
        return (CFGetTypeID((CFTypeRef)value) == CFBooleanGetTypeID()) ? PC_TX_T_BOOL : PC_TX_T_NUMBER;
    return PC_TX_T_STRING;
}

static id PCTXValueAtPath(NSDictionary *arguments, const char *path)
{
    NSArray *parts = [[NSString stringWithUTF8String:path] componentsSeparatedByString:@"."];
    id cursor = arguments;
    NSUInteger i;
    for (i = 0; i < [parts count]; i++) {
        if (![cursor isKindOfClass:[NSDictionary class]]) return nil;
        cursor = [(NSDictionary *)cursor objectForKey:[parts objectAtIndex:i]];
    }
    return cursor;
}

static NSString *PCTXString(const char *s)
{
    NSString *r = (s != NULL ? [NSString stringWithUTF8String:s] : nil);
    return (r != nil ? r : @"");
}

static NSArray *PCTXSplit(const char *joined)
{
    NSString *s = PCTXString(joined);
    if ([s length] == 0U) return [NSArray array];
    return [s componentsSeparatedByString:@"|"];
}

static NSArray *PCTXBlockers(const pc_tx_blockers *b)
{
    NSMutableArray *ids = [NSMutableArray array];
    int i;
    for (i = 0; i < b->count; i++) [ids addObject:PCTXString(b->ids[i])];
    return ids;
}

/* C02 §3: facts are propagated unchanged and losslessly (canonical value
 * restored to its structured form; never truncated). */
static id PCTXFacts(const char *facts)
{
    id value;
    if (facts == NULL || facts[0] == '\0') return [NSDictionary dictionary];
    value = [PCJSON parseJSONString:PCTXString(facts) error:NULL];
    return (value != nil ? value : PCTXString(facts));
}

static int PCTXDependencyKind(NSString *kind, pc_tx_dep_kind *out)
{
    if (![kind isKindOfClass:[NSString class]] || out == NULL) return 0;
    if ([kind isEqualToString:@"EXTERNAL_EVIDENCE"]) *out = PC_TX_DEP_EXTERNAL_EVIDENCE;
    else if ([kind isEqualToString:@"USER_TEST"]) *out = PC_TX_DEP_USER_TEST;
    else if ([kind isEqualToString:@"LOCAL_ACCESS"]) *out = PC_TX_DEP_LOCAL_ACCESS;
    else return 0;
    return 1;
}

/* Direct specialists own dependency production.  The adapter validates and
 * copies only the structured C02 dependency declaration; it never guesses a
 * dependency from the capability name or result prose. */
static int PCTXCopyDependencies(NSDictionary *result, pc_tx_dependency *dependencies, int *dependencyCount, NSString **failure)
{
    id raw = [result objectForKey:@"dependencies"];
    NSUInteger i;
    if (raw == nil) return 1;
    if (![raw isKindOfClass:[NSArray class]] || [(NSArray *)raw count] > PC_TX_MAX_DEPS) {
        if (failure != NULL) *failure = @"DEPENDENCY_DECLARATION_INVALID";
        return 0;
    }
    for (i = 0; i < [(NSArray *)raw count]; i++) {
        id item = [(NSArray *)raw objectAtIndex:i];
        NSString *kind, *owner, *ownerRef, *scope;
        pc_tx_dependency *d;
        if (![item isKindOfClass:[NSDictionary class]]) { if (failure != NULL) *failure=@"DEPENDENCY_DECLARATION_INVALID"; return 0; }
        kind=[item objectForKey:@"kind"]; owner=[item objectForKey:@"owner"]; ownerRef=[item objectForKey:@"owner_ref"]; scope=[item objectForKey:@"dependent_scope"];
        if (![owner isKindOfClass:[NSString class]] || [owner length]==0U ||
            ![ownerRef isKindOfClass:[NSString class]] || [ownerRef length]==0U ||
            ![scope isKindOfClass:[NSString class]] || [scope length]==0U) {
            if (failure != NULL) *failure=@"DEPENDENCY_DECLARATION_INVALID"; return 0;
        }
        d=&dependencies[*dependencyCount];
        if (!PCTXDependencyKind(kind,&d->kind)) { if (failure != NULL) *failure=@"DEPENDENCY_KIND_UNREGISTERED"; return 0; }
        if (!pc_id_copy(d->owner, sizeof(d->owner), [owner UTF8String]) ||
            !pc_id_copy(d->owner_ref, sizeof(d->owner_ref), [ownerRef UTF8String]) ||
            !pc_id_copy(d->dependent_scope, sizeof(d->dependent_scope), [scope UTF8String])) {
            if (failure != NULL) *failure = @"DEPENDENCY_IDENTITY_CAPACITY";
            return 0;
        }
        (*dependencyCount)++;
    }
    return 1;
}

static int PCTXCopyOwnerDependencies(NSDictionary *result, pc_tx_direct_outcome *out, NSString **failure)
{
    return PCTXCopyDependencies(result, out->dependencies, &out->dependency_count, failure);
}

/* C01 J11 is declared by the scientific owner.  A scientific-effect success
 * without this declaration is a producer defect; the adapter never derives a
 * commit from capability metadata. */
static int PCTXCopyOwnerScientificCommit(NSDictionary *result, int required, pc_tx_direct_outcome *out, NSString **failure)
{
    id raw=[result objectForKey:@"scientific_commit"], committed, ids;
    pc_tx_direct_outcome *staged;
    NSUInteger i;
    if (raw == nil) {
        if (required && failure != NULL) *failure=@"SCIENTIFIC_COMMIT_DECLARATION_MISSING";
        return required ? 0 : 1;
    }
    if (![raw isKindOfClass:[NSDictionary class]]) { if (failure != NULL) *failure=@"SCIENTIFIC_COMMIT_DECLARATION_INVALID"; return 0; }
    committed=[raw objectForKey:@"committed"]; ids=[raw objectForKey:@"record_ids"];
    if (![committed isKindOfClass:[NSNumber class]] || !([committed doubleValue]==0.0 || [committed doubleValue]==1.0) || ![ids isKindOfClass:[NSArray class]] ||
        (![committed boolValue] && [ids count]>0U)) {
        if (failure != NULL) *failure=@"SCIENTIFIC_COMMIT_DECLARATION_INVALID"; return 0;
    }
    if ([committed boolValue] && [ids count]==0U) { if (failure != NULL) *failure=@"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING"; return 0; }
    if (out->record_count!=0 || out->record_overflow!=NULL) { if (failure!=NULL) *failure=@"SCIENTIFIC_COMMIT_DECLARATION_INVALID"; return 0; }
    staged=(pc_tx_direct_outcome *)calloc(1,sizeof(*staged));
    if (staged==NULL) { if (failure!=NULL) *failure=@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY"; return 0; }
    for (i=0;i<[ids count];i++) {
        id rid=[ids objectAtIndex:i]; const char *u=([rid isKindOfClass:[NSString class]] ? [rid UTF8String] : NULL);
        if (u==NULL || u[0]=='\0' || strlen(u)!=[(NSString *)rid lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || strlen(u)>=PC_CANONICAL_ID_CAP) {
            if (failure!=NULL) *failure=@"SCIENTIFIC_COMMIT_DECLARATION_INVALID";
            free(staged->record_overflow); free(staged); return 0;
        }
        if (!pc_tx_direct_outcome_add_record(staged,u)) {
            if (failure!=NULL) *failure=@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY";
            free(staged->record_overflow); free(staged); return 0;
        }
    }
    out->committed=[committed boolValue] ? 1 : 0;
    out->record_count=staged->record_count;
    memcpy(out->record_ids,staged->record_ids,sizeof(out->record_ids));
    out->record_overflow=staged->record_overflow; out->record_overflow_capacity=staged->record_overflow_capacity;
    free(staged);
    return 1;
}

/* C8: every supplied key under an object whose children are declared
 * ("a.b"; array items "a[].b") is reported so unknown ones are MALFORMED. */
/* G5C16 PD-13: is `prefix` ("a", "a.b", "a[]") the path of an object whose presentation row is open_object (typed children AND
 * additionalProperties:true)?  Its keys are never "unknown", so they are not collected (and cannot overflow the nested bound). */
static BOOL PCTXIsOpenPrefix(const pc_tx_capability *cap, NSString *prefix)
{
    NSString *objectPath = ([prefix hasSuffix:@"[]"] ? [prefix substringToIndex:[prefix length] - 2U] : prefix);
    const char *want = [objectPath UTF8String];
    int i;
    if (want == NULL || cap->presentation == NULL) return NO;
    for (i = 0; i < cap->presentation_count; i++)
        if (cap->presentation[i].path != NULL && strcmp(cap->presentation[i].path, want) == 0) return cap->presentation[i].open_object ? YES : NO;
    return NO;
}

static void PCTXCollectNested(const pc_tx_capability *cap, NSDictionary *arguments, pc_tx_input *input)
{
    NSMutableSet *prefixes = [NSMutableSet set];
    NSEnumerator *e;
    NSString *prefix;
    int i;
    for (i = 0; i < cap->field_count; i++) {
        NSString *path = [NSString stringWithUTF8String:cap->fields[i].path];
        NSRange dot = [path rangeOfString:@"." options:NSBackwardsSearch];
        if (dot.location != NSNotFound) [prefixes addObject:[path substringToIndex:dot.location]];
    }
    e = [prefixes objectEnumerator];
    while ((prefix = [e nextObject]) != nil) {
        NSMutableArray *objects = [NSMutableArray array];
        NSEnumerator *oe;
        NSDictionary *object;
        if (PCTXIsOpenPrefix(cap, prefix)) continue;      /* PD-13: an open object has no unknown keys */
        if ([prefix hasSuffix:@"[]"]) {
            id array = PCTXValueAtPath(arguments, [[prefix substringToIndex:[prefix length] - 2U] UTF8String]);
            if ([array isKindOfClass:[NSArray class]]) [objects addObjectsFromArray:array];
        } else {
            id object0 = PCTXValueAtPath(arguments, [prefix UTF8String]);
            if (object0 != nil) [objects addObject:object0];
        }
        oe = [objects objectEnumerator];
        while ((object = [oe nextObject]) != nil) {
            NSEnumerator *ke;
            id key;
            if (![object isKindOfClass:[NSDictionary class]]) continue;
            ke = [object keyEnumerator];
            while ((key = [ke nextObject]) != nil) {
                NSString *name = [NSString stringWithFormat:@"%@.%@", prefix, [key description]];
                const char *p = [name UTF8String];
                int k, seen = 0;
                if (p == NULL || strlen(p) != [name lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || strlen(p) >= PC_TX_NAME) { input->overflow_name = 1; continue; }
                for (k = 0; k < input->nested_count; k++) if (strcmp(input->nested[k], p) == 0) seen = 1;
                if (!seen) {
                    if (input->nested_count >= PC_TX_MAX_NESTED) input->overflow_nested = 1;
                    else strcpy(input->nested[input->nested_count++], p);
                }
            }
        }
    }
}

static NSArray *PCTXEvents(const pc_tx_envelope *env)
{
    NSMutableArray *events = [NSMutableArray array];
    int i;
    for (i = 0; i < env->event_count; i++)
        [events addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(pc_tx_event_name(env->events[i].event)), @"event",
            PCTXString(env->events[i].obligation_id), @"obligation_id",
            PCTXString(env->events[i].obligation_class), @"obligation_class",
            PCTXString(env->events[i].reason), @"reason", nil]];
    return events;
}

/* G5C16 PD-11: is `value` the declared sentinel of a presentation row (mechanisms §2.3)? */
static BOOL PCTXIsSentinelValue(id value, const pc_tx_field_presentation *pr)
{
    /* RC584 WO-01B: one rule - C02's (pc_tx_presented_value_is_sentinel), not a second hand-written comparison */
    return [PCTransactionAdapter value:value isDeclaredSentinel:(int)pr->sentinel integer:pr->sentinel_integer];
}

/* The node with the sentinel at parts[index..] removed ("x[]" walks every element of array x).  Returns `node` itself when
 * nothing changes; never mutates its argument. */
static id PCTXWithoutSentinel(id node, NSArray *parts, NSUInteger index, const pc_tx_field_presentation *pr)
{
    NSString *part, *key;
    BOOL each;
    id child, rebuilt;
    NSMutableDictionary *copy;
    if (index >= [parts count] || ![node isKindOfClass:[NSDictionary class]]) return node;
    part = [parts objectAtIndex:index];
    each = [part hasSuffix:@"[]"];
    key = (each ? [part substringToIndex:[part length] - 2U] : part);
    child = [(NSDictionary *)node objectForKey:key];
    if (child == nil) return node;
    if (index + 1U == [parts count] && !each) {
        if (!PCTXIsSentinelValue(child, pr)) return node;
        copy = [NSMutableDictionary dictionaryWithDictionary:node];
        [copy removeObjectForKey:key];
        return copy;
    }
    if (each) {
        NSMutableArray *elements;
        NSUInteger k;
        BOOL changed = NO;
        if (![child isKindOfClass:[NSArray class]] || index + 1U >= [parts count]) return node;
        elements = [NSMutableArray arrayWithCapacity:[(NSArray *)child count]];
        for (k = 0U; k < [(NSArray *)child count]; k++) {
            id element = [(NSArray *)child objectAtIndex:k];
            id stripped = PCTXWithoutSentinel(element, parts, index + 1U, pr);
            if (stripped != element) changed = YES;
            [elements addObject:stripped];
        }
        if (!changed) return node;
        rebuilt = elements;
    } else {
        rebuilt = PCTXWithoutSentinel(child, parts, index + 1U, pr);
        if (rebuilt == child) return node;
    }
    copy = [NSMutableDictionary dictionaryWithDictionary:node];
    [copy setObject:rebuilt forKey:key];
    return copy;
}

/* ------------------------------------------------------------------ */

@interface PCTransactionAdapter (Private)
- (NSDictionary *)guardedBodyContinueRecoveredReconciliation:(NSString *)transaction expectedCall:(NSDictionary *)expected reason:(NSString **)reason;
- (NSDictionary *)guardedBodyFinishRecoveredAppliedTransaction:(NSString *)transaction reason:(NSString **)reason;
- (BOOL)guardedBodyModelDecisionCompletedForTurn:(unsigned long)turn reason:(NSString **)reason;
- (BOOL)guardedBodyReconcileBeforeModelTurn:(NSString **)reason;
- (BOOL)guardedBodyReconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason;
- (NSDictionary *)guardedBodyRecoveredRevisionForTransaction:(NSString *)transaction expectedCall:(NSDictionary *)expected;
- (BOOL)guardedBodyRegisterDirectCapabilitiesFromCanonicalRecords:(NSArray *)records reason:(NSString **)reason;
@end

@implementation PCTransactionAdapter

/* Exact prelaunch owner declaration and the dispatch journal sampled around
 * this call. The three bracket values are retained in kernel_result. */
+ (BOOL)commandPrelaunchRefusalProofValid:(NSDictionary *)source
{
    NSDictionary *commit, *journal;
    NSArray *owners, *hosts;
    unsigned long before=0UL, after=0UL, depth=0UL, seq=0UL, value=0UL;
    BOOL flagsValid=NO;
    if (![source isKindOfClass:[NSDictionary class]]) return NO;
    commit=[source objectForKey:@"scientific_commit"];
    journal=([commit isKindOfClass:[NSDictionary class]] ? [commit objectForKey:@"mutation_journal"] : nil);
    if (![journal isKindOfClass:[NSDictionary class]]) return NO;
    owners=[journal objectForKey:@"owner_entries"]; hosts=[journal objectForKey:@"host_entries"];
    if (!PCRefusalDeclarationIsComplete(source,NULL) || PCRefusalProvenanceOf(source)!=PC_PROV_HOST ||
        PCRefusalDispositionOf(source)!=PC_DISP_HOST_INTERNAL || PCRefusalMutationOf(source)!=PC_MUT_NONE ||
        ![[source objectForKey:@"code"] isEqual:@"COMMAND_CUSTODY_UNAVAILABLE"] || ![[source objectForKey:@"emitter"] isEqual:@"COMMAND_POLICY"] ||
        ![[source objectForKey:@"invariant"] isEqual:@"COMMAND_OWNER_SETTLEMENT"] || [[source objectForKey:@"host_facts"] count]!=0U ||
        [source objectForKey:@"known_surviving_records"]!=nil || PCRefusalHasPartialCommitFlags(source,&flagsValid) || !flagsValid ||
        ![commit isKindOfClass:[NSDictionary class]] || !PCTXBoolIs([commit objectForKey:@"committed"],NO) ||
        ![[commit objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] || [[commit objectForKey:@"record_ids"] count]!=0U ||
        ![journal isKindOfClass:[NSDictionary class]] || ![owners isKindOfClass:[NSArray class]] || [owners count]!=0U ||
        ![hosts isKindOfClass:[NSArray class]] || [hosts count]!=0U ||
        !PCRefusalJournalUnsigned([source objectForKey:@"journal_seq_before"],&before) ||
        !PCRefusalJournalUnsigned([source objectForKey:@"journal_seq_after"],&after) ||
        !PCRefusalJournalUnsigned([source objectForKey:@"journal_depth_after"],&depth) || depth!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) || before>=seq || seq!=after ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&value) || value!=1UL) return NO;
    for (NSString *key in [NSArray arrayWithObjects:@"aborted",@"levels_unwound",@"owner_count",@"host_count",@"syncs_unlabelled_owner",@"syncs_unlabelled_host",@"overflow",nil])
        if (!PCRefusalJournalUnsigned([journal objectForKey:key],&value) || value!=0UL) return NO;
    for (NSString *key in [NSArray arrayWithObjects:@"reconciliation_required",@"workspace_mutated",@"rebuild_required",@"evidence_retention_incomplete",@"operation_custody_failed",nil]) {
        id fact=[source objectForKey:key];
        if (fact!=nil && !PCTXBoolIs(fact,NO)) return NO;
    }
    if ([source objectForKey:@"defect_record"]!=nil || [source objectForKey:@"recovery_disclosure"]!=nil ||
        ([source objectForKey:@"host_defects"]!=nil && (![[source objectForKey:@"host_defects"] isKindOfClass:[NSArray class]] || [[source objectForKey:@"host_defects"] count]!=0U)) ||
        ([source objectForKey:@"dependencies"]!=nil && (![[source objectForKey:@"dependencies"] isKindOfClass:[NSArray class]] || [[source objectForKey:@"dependencies"] count]!=0U))) return NO;
    return YES;
}

+ (BOOL)verifyRetainedCompletedNegativeCommand:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                       lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash
{
    if (![result isKindOfClass:[NSDictionary class]] ||
        (![[result objectForKey:@"operation_result_kind"] isEqual:@"COMPLETED_COMMAND_NONZERO"] &&
         ![[result objectForKey:@"operation_result_kind"] isEqual:@"COMPLETED_COMMAND_SIGNALLED"]) ||
        !PCTXBoolIs([result objectForKey:@"ok"],YES) || !PCTXBoolIs([result objectForKey:@"owner_clean_pass"],NO)) return NO;
    if (([[result objectForKey:@"operation_result_kind"] isEqual:@"COMPLETED_COMMAND_SIGNALLED"] !=
         [[result objectForKey:@"execution_effective_status"] isEqual:@"LEADER_SIGNALLED"])) return NO;
    id record=[result objectForKey:@"result"];
    id identifier=([record isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"command_identifier"] : nil);
    if (![identifier isKindOfClass:[NSString class]] || workspaceRoot==nil || lineage==nil || callID==nil || journalHash==nil) return NO;
    NSMutableDictionary *raw=[NSMutableDictionary dictionaryWithDictionary:result];
    [raw setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
    if ([[raw objectForKey:@"code"] isEqual:@""]) [raw removeObjectForKey:@"code"];
    NSDictionary *context=[NSDictionary dictionaryWithObjectsAndKeys:workspaceRoot,@"workspace_root",lineage,@"lineage_id",callID,@"call_id",
        [NSNumber numberWithUnsignedInt:turn],@"turn",journalHash,@"journal_hash",identifier,@"owner_test_command_id",nil];
    return PCTXCompletedNegativeCommand(@"run_command",raw,context);
}

+ (BOOL)verifyRetainedCompletedNegativeTest:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                   lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash
{
    if (![result isKindOfClass:[NSDictionary class]] || ![[result objectForKey:@"operation_result_kind"] isEqual:@"COMPLETED_NEGATIVE"] ||
        !PCTXBoolIs([result objectForKey:@"ok"],YES) || !PCTXBoolIs([result objectForKey:@"owner_clean_pass"],NO)) return NO;
    id payload=[result objectForKey:@"result"], command=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"command_result"] : nil);
    id record=([command isKindOfClass:[NSDictionary class]] ? [command objectForKey:@"result"] : nil);
    id identifier=([record isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"command_identifier"] : nil);
    if (![identifier isKindOfClass:[NSString class]] || workspaceRoot==nil || lineage==nil || callID==nil || journalHash==nil) return NO;
    NSMutableDictionary *raw=[NSMutableDictionary dictionaryWithDictionary:result];
    [raw setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
    if ([[raw objectForKey:@"code"] isEqual:@""]) [raw removeObjectForKey:@"code"];
    NSDictionary *context=[NSDictionary dictionaryWithObjectsAndKeys:workspaceRoot,@"workspace_root",lineage,@"lineage_id",callID,@"call_id",
        [NSNumber numberWithUnsignedInt:turn],@"turn",journalHash,@"journal_hash",identifier,@"owner_test_command_id",nil];
    return PCTXCompletedNegativeTest(@"run_tests",raw,context);
}
+ (BOOL)verifyRetainedCompletedTestTargetBuild:(NSDictionary *)result workspaceRoot:(NSString *)workspaceRoot
                                      lineage:(NSString *)lineage callID:(NSString *)callID turn:(unsigned int)turn journalHash:(NSString *)journalHash
{
    if (![result isKindOfClass:[NSDictionary class]] || ![[result objectForKey:@"operation_result_kind"] isEqual:@"COMPLETED_TARGET_BUILD"] ||
        !PCTXBoolIs([result objectForKey:@"ok"],YES) || !PCTXBoolIs([result objectForKey:@"owner_clean_pass"],NO)) return NO;
    id payload=[result objectForKey:@"result"], identifier=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"build_identifier"] : nil);
    if (![identifier isKindOfClass:[NSString class]] || workspaceRoot==nil || lineage==nil || callID==nil || journalHash==nil) return NO;
    NSMutableDictionary *raw=[NSMutableDictionary dictionaryWithDictionary:result];
    [raw setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
    if ([[raw objectForKey:@"code"] isEqual:@""]) [raw removeObjectForKey:@"code"];
    NSDictionary *context=[NSDictionary dictionaryWithObjectsAndKeys:workspaceRoot,@"workspace_root",lineage,@"lineage_id",callID,@"call_id",
        [NSNumber numberWithUnsignedInt:turn],@"turn",journalHash,@"journal_hash",identifier,@"owner_test_build_id",nil];
    return PCTXCompletedTestTargetBuild(@"run_tests",raw,context);
}



- (id)initWithLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason
{
    pc_ln_status status = PC_LN_OK;
    pc_ln_lease *lease;
    int oldCancel;
    PCTransactionAdapter *initialising;
    self = [super init];
    if (self == nil) return nil;
    _owner = [owner retain];
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) { [self release]; return nil; }
    initialising=self;
    pthread_cleanup_push(PCTXCancelAdapterInitialisation,&initialising);
    @try {
        @synchronized(owner) {
            lease = (pc_ln_lease *)[owner lineageLeaseHandleForTransactionAdmission];
            if (lease==NULL) status=PC_LN_NOT_HELD;
            else status=pc_ln_operation_attach(lease,self,&_leaseOperationGuard);
            if (status==PC_LN_OK) _engine=pc_tx_engine_open(lease,NULL,&status);
            if (_engine!=NULL && !pc_tx_bind_operation_guard((pc_tx_engine *)_engine,_leaseOperationGuard,self)) {
                pc_tx_engine_close((pc_tx_engine *)_engine); _engine=NULL; status=PC_LN_NOT_HELD;
            }
            if (_engine==NULL && _leaseOperationGuard!=NULL) {
                (void)pc_ln_operation_detach(_leaseOperationGuard,self);
                _leaseOperationGuard=NULL;
            }
        }
    } @catch (id exception) {
        initialising=nil;
        [self release];
        @throw;
    } @finally { (void)pthread_setcancelstate(oldCancel,NULL); }
    pthread_testcancel();
    initialising=nil;
    pthread_cleanup_pop(0);
    if (_engine == NULL) {
        if (reason != NULL)
            *reason = [NSString stringWithFormat:@"The lineage transaction journal could not be opened (%s); nothing was executed.",
                pc_ln_status_name(status)];
        [self release];
        return nil;
    }
    return self;
}

- (void)dealloc
{
    [self close];
    [_lastKernelResult release];
    [_hostDiagnostics release];
    [_numericIssues release];
    [_callContext release];
    [_lastBoundaryDefect release];
    [super dealloc];
}

- (void)close
{
    (void)[self closeChecked:NULL];
}

- (BOOL)closeChecked:(NSString **)reason
{
    BOOL closed=YES;
    PCLineageOwner *oldOwner=nil;
    int oldCancel;
    pc_ln_status st;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) {
        st=(_executorBindingOwner!=nil || _intentBindingOwner!=nil) ? PC_LN_HELD :
            (_leaseOperationGuard!=NULL ? pc_ln_operation_detach(_leaseOperationGuard,self) : PC_LN_OK);
        if (st!=PC_LN_OK) {
            closed=NO;
        } else {
            _leaseOperationGuard=NULL;
            if (_engine != NULL) pc_tx_engine_close((pc_tx_engine *)_engine);
            _engine=NULL;
            oldOwner=_owner; _owner=nil;
        }
    }
    @try { [oldOwner release]; }
    @finally { (void)pthread_setcancelstate(oldCancel,NULL); }
    if (!closed && reason!=NULL) *reason=[NSString stringWithFormat:@"The transaction engine is still held or its operation is uncertain (%s).",pc_ln_status_name(st)];
    return closed;
}

- (BOOL)reserveExecutorBindingOwner:(id)owner operation:(const void *)token
{
    BOOL ok=NO;
    if (owner==nil || ![self validateLeaseOperation:token allowTeardown:NO]) return NO;
    @synchronized(self) { if (!_leaseClosing && _engine!=NULL && _leaseOperationGuard!=NULL && (_executorBindingOwner==nil || _executorBindingOwner==owner)) { if (_executorBindingOwner==nil) _executorBindingOwner=[owner retain]; ok=YES; } }
    return ok;
}
- (BOOL)clearExecutorBindingOwner:(id)owner operation:(const void *)token
{
    id old=nil; BOOL ok=NO;
    if (owner==nil || ![self validateLeaseOperation:token allowTeardown:YES]) return NO;
    @synchronized(self) { if (_executorBindingOwner==owner && _engine!=NULL && pc_tx_owner_has_bindings((pc_tx_engine *)_engine,owner)==0) { old=_executorBindingOwner; _executorBindingOwner=nil; ok=YES; } }
    [old release]; return ok;
}
- (BOOL)reserveIntentBindingOwner:(id)owner operation:(const void *)token
{
    BOOL ok=NO;
    if (owner==nil || ![self validateLeaseOperation:token allowTeardown:NO]) return NO;
    @synchronized(self) { if (!_leaseClosing && _engine!=NULL && _leaseOperationGuard!=NULL && (_intentBindingOwner==nil || _intentBindingOwner==owner)) { if (_intentBindingOwner==nil) _intentBindingOwner=[owner retain]; ok=YES; } }
    return ok;
}
- (BOOL)clearIntentBindingOwner:(id)owner operation:(const void *)token
{
    id old=nil; BOOL ok=NO;
    if (owner==nil || ![self validateLeaseOperation:token allowTeardown:YES]) return NO;
    @synchronized(self) { if (_intentBindingOwner==owner && _engine!=NULL && pc_tx_owner_has_bindings((pc_tx_engine *)_engine,owner)==0) { old=_intentBindingOwner; _intentBindingOwner=nil; ok=YES; } }
    [old release]; return ok;
}

- (BOOL)beginLeaseOperation:(void *)token reason:(NSString **)reason
{
    pc_ln_status st;
    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) {
        [self retain];
        st=(_leaseClosing ? PC_LN_HELD : (_leaseOperationGuard!=NULL ? pc_ln_operation_begin(_leaseOperationGuard,self,(pc_ln_operation_token *)token) : PC_LN_NOT_HELD));
        if (st!=PC_LN_OK) [self release];
    }
    (void)pthread_setcancelstate(oldCancel,NULL);
    if (st!=PC_LN_OK && reason!=NULL) *reason=[NSString stringWithFormat:@"The transaction operation could not begin (%s).",pc_ln_status_name(st)];
    return st==PC_LN_OK;
}

- (BOOL)closeLeaseAdmissionForOwner:(PCLineageOwner *)owner
{
    BOOL accepted=NO;
    @synchronized(self) {
        if (owner!=nil && _owner==owner && _engine!=NULL && _leaseOperationGuard!=NULL) { _leaseClosing=YES; accepted=YES; }
    }
    return accepted;
}

- (BOOL)beginLeaseTeardown:(const void *)ticket token:(void *)token reason:(NSString **)reason
{
    pc_ln_status st;
    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) {
        [self retain];
        st=(_leaseOperationGuard!=NULL ? pc_ln_operation_begin_teardown(_leaseOperationGuard,self,(const pc_ln_release_ticket *)ticket,(pc_ln_operation_token *)token) : PC_LN_NOT_HELD);
        if (st!=PC_LN_OK) [self release];
    }
    (void)pthread_setcancelstate(oldCancel,NULL);
    if (st!=PC_LN_OK && reason!=NULL) *reason=[NSString stringWithFormat:@"The transaction teardown could not begin (%s).",pc_ln_status_name(st)];
    return st==PC_LN_OK;
}

- (BOOL)endLeaseOperation:(void *)token reason:(NSString **)reason
{
    pc_ln_status st;
    pc_ln_operation_token *operation=(pc_ln_operation_token *)token;
    BOOL hadToken=(operation!=NULL && operation->guard!=NULL);
    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) { st=(_leaseOperationGuard!=NULL ? pc_ln_operation_end(_leaseOperationGuard,self,operation) : PC_LN_NOT_HELD); }
    @try { if (hadToken && operation->guard==NULL) [self release]; }
    @finally { (void)pthread_setcancelstate(oldCancel,NULL); }
    if (st!=PC_LN_OK && reason!=NULL) *reason=[NSString stringWithFormat:@"The transaction operation did not settle cleanly (%s).",pc_ln_status_name(st)];
    return st==PC_LN_OK;
}

- (BOOL)abandonLeaseOperation:(void *)token reason:(NSString **)reason
{
    pc_ln_status st;
    int oldCancel;
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return NO;
    @synchronized(self) { st=(_leaseOperationGuard!=NULL ? pc_ln_operation_abandon(_leaseOperationGuard,self,(pc_ln_operation_token *)token) : PC_LN_NOT_HELD); }
    (void)pthread_setcancelstate(oldCancel,NULL);
    if (st!=PC_LN_OK && reason!=NULL) *reason=[NSString stringWithFormat:@"The transaction operation could not be quarantined (%s).",pc_ln_status_name(st)];
    return st==PC_LN_OK;
}

- (BOOL)restrictLeaseOperationToPublication:(const void *)token
{
    pc_ln_status st;
    @synchronized(self) { st=(_leaseOperationGuard!=NULL ? pc_ln_operation_restrict_to_publication(_leaseOperationGuard,self,(const pc_ln_operation_token *)token) : PC_LN_NOT_HELD); }
    return st==PC_LN_OK;
}

- (BOOL)isCurrentLeaseTeardown
{
    int mode=0; pc_ln_status st;
    PCLineageOwner *owner; const pc_ln_lease *lease;
    @synchronized(self) { owner=[_owner retain]; st=(_leaseOperationGuard!=NULL ? pc_ln_operation_current_mode(_leaseOperationGuard,self,&mode) : PC_LN_NOT_HELD); }
    lease=(st==PC_LN_OK ? (const pc_ln_lease *)[owner lineageLeaseHandle] : NULL);
    BOOL valid=(st==PC_LN_OK && mode==1 && lease!=NULL && pc_ln_fence_check(lease)==PC_LN_OK);
    [owner release]; return valid;
}


- (BOOL)validateLeaseOperation:(const void *)token allowTeardown:(BOOL)allowTeardown
{
    int mode=0; pc_ln_status st; PCLineageOwner *owner; const pc_ln_lease *lease;
    @synchronized(self) {
        owner=[_owner retain];
        st=(_leaseOperationGuard!=NULL ? pc_ln_operation_validate_token(_leaseOperationGuard,self,(const pc_ln_operation_token *)token,&mode) : PC_LN_NOT_HELD);
    }
    lease=(st==PC_LN_OK ? (const pc_ln_lease *)[owner lineageLeaseHandle] : NULL);
    BOOL valid=(st==PC_LN_OK && (mode==0 || (allowTeardown && mode==1)) && lease!=NULL && pc_ln_fence_check(lease)==PC_LN_OK);
    [owner release]; return valid;
}

- (BOOL)enterLeaseOperation:(pc_ln_operation_token *)token owned:(BOOL *)owned reason:(NSString **)reason
{
    memset(token,0,sizeof(*token)); *owned=NO;
    if (![self beginLeaseOperation:token reason:reason]) return NO;
    *owned=YES;
    return YES;
}

- (void *)engine { return _engine; }

- (void)setLastKernelResult:(NSDictionary *)kernelResult
{
    [_lastKernelResult release];
    _lastKernelResult = [kernelResult retain];
}

+ (NSString *)canonicalStringForValue:(id)value
{
    NSMutableString *out = [NSMutableString string];
    PCTXAppendCanonical(out, value);
    return out;
}

+ (NSString *)sha256ForString:(NSString *)value
{
    return ([value isKindOfClass:[NSString class]] ? PCTXSHA256Hex(value) : nil);
}

+ (BOOL)revisionOrigin:(NSDictionary *)origin matchesCanonicalArguments:(NSString *)canonical
{
    if (![origin isKindOfClass:[NSDictionary class]] || ![canonical isKindOfClass:[NSString class]]) return NO;
    id digest=[origin objectForKey:@"origin_arguments_canonical_sha256"], json=[origin objectForKey:@"origin_arguments_json"];
    if (digest!=nil) return ([digest isKindOfClass:[NSString class]] && json==nil && [digest isEqual:[self sha256ForString:canonical]]);
    return ([json isKindOfClass:[NSString class]] && [json isEqual:canonical]);
}

+ (BOOL)revisionPreparation:(NSDictionary *)prepared matchesResolvedArguments:(NSDictionary *)arguments originalArguments:(NSDictionary *)original
{
    if (![prepared isKindOfClass:[NSDictionary class]] || ![arguments isKindOfClass:[NSDictionary class]]) return NO;
    id version=[prepared objectForKey:@"resolvedArgumentsWitnessVersion"], json=[prepared objectForKey:@"resolvedArgumentsJSON"], digest=[prepared objectForKey:@"resolvedArgumentsSHA256"];
    if (version==nil && json==nil && digest==nil) {
        NSDictionary *origin=[prepared objectForKey:@"originCallContext"];
        return ([origin isKindOfClass:[NSDictionary class]] && [origin objectForKey:@"origin_arguments_canonical_sha256"]==nil &&
            [original isKindOfClass:[NSDictionary class]] && [[original objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]] &&
            [[original objectForKey:@"reconciliation"] isEqual:[arguments objectForKey:@"reconciliation"]]);
    }
    if (![version isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)version)==CFBooleanGetTypeID()) return NO;
    NSString *canonical=[self canonicalStringForValue:arguments];
    if ([version doubleValue]==1.0) return ([json isKindOfClass:[NSString class]] && digest==nil && [json isEqual:canonical]);
    if ([version doubleValue]==2.0) return ([digest isKindOfClass:[NSString class]] && json==nil && [digest isEqual:[self sha256ForString:canonical]]);
    return NO;
}

+ (BOOL)value:(id)value isDeclaredSentinel:(int)kind integer:(long)integer
{
    pc_tx_field_presentation pr;
    pc_tx_value v;
    const char *text = NULL;
    pc_tx_type type = PCTXTypeOf(value);
    if (value == nil || kind == (int)PC_TX_SENTINEL_NONE) return NO;
    if (type == PC_TX_T_STRING) text = [(NSString *)value UTF8String];                       /* STRING: the raw text */
    else if (type == PC_TX_T_ARRAY || type == PC_TX_T_BOOL || type == PC_TX_T_NUMBER)
        text = [[PCTransactionAdapter canonicalStringForValue:value] UTF8String];            /* the adapter's canonical JSON, as PCTXBuildInput feeds C02 */
    if (text == NULL) return NO;
    memset(&pr, 0, sizeof pr);
    memset(&v, 0, sizeof v);
    pr.sentinel = (pc_tx_sentinel_kind)kind;
    pr.sentinel_integer = integer;
    v.type = type;
    v.value = (char *)text;
    return pc_tx_presented_value_is_sentinel(&pr, &v) != 0;
}

+ (char *)newBlobForValue:(id)value
{
    const char *utf8;
    size_t n;
    char *copy;
    if (value == nil) return NULL;
    utf8 = [[self canonicalStringForValue:value] UTF8String];
    if (utf8 == NULL) return NULL;
    n = strlen(utf8);
    copy = (char *)malloc(n + 1);
    if (copy != NULL) memcpy(copy, utf8, n + 1);
    return copy;
}

+ (id)valueFromBlob:(const char *)blob
{
    NSString *text;
    if (blob == NULL || blob[0] == '\0') return nil;
    text = [NSString stringWithUTF8String:blob];
    if (text == nil) return nil;
    return [PCJSON parseJSONString:text error:NULL];
}

+ (NSDictionary *)argumentsOfTransaction:(const void *)transaction
{
    const pc_tx_txn *t = (const pc_tx_txn *)transaction;
    NSMutableDictionary *arguments = [NSMutableDictionary dictionary];
    int i;
    if (t == NULL) return arguments;
    for (i = 0; i < t->value_count; i++) {
        const pc_tx_value *v = &t->values[i];
        id value;
        if (strchr(v->path, '.') != NULL) continue;   /* nested paths live inside their parent */
        if (v->type == PC_TX_T_STRING) value = PCTXString(v->value);
        else value = [self valueFromBlob:v->value];
        if (value != nil) [arguments setObject:value forKey:PCTXString(v->path)];
    }
    return arguments;
}

+ (NSDictionary *)argumentsOfTransaction:(const void *)transaction capability:(const void *)capability
{
    const pc_tx_capability *cap = (const pc_tx_capability *)capability;
    NSDictionary *arguments = [self argumentsOfTransaction:transaction];
    int i;
    if (cap == NULL || cap->presentation == NULL) return arguments;
    for (i = 0; i < cap->presentation_count; i++) {
        const pc_tx_field_presentation *pr = &cap->presentation[i];
        if (pr->path == NULL || pr->path[0] == '\0' || pr->sentinel == PC_TX_SENTINEL_NONE) continue;
        arguments = PCTXWithoutSentinel(arguments,
            [[NSString stringWithUTF8String:pr->path] componentsSeparatedByString:@"."], 0U, pr);
    }
    return arguments;
}

+ (id)resultOfTransaction:(const void *)transaction step:(int)step
{
    const pc_tx_txn *t = (const pc_tx_txn *)transaction;
    if (t == NULL || step < 0 || step >= PC_TX_MAX_STEPS) return nil;
    return [self valueFromBlob:t->steps[step].blob];
}

- (NSDictionary *)dictionaryForEnvelope:(const pc_tx_envelope *)env
{
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    NSMutableArray *list;
    int i;
    id result = nil;

    [d setObject:[NSNumber numberWithBool:(env->ok ? YES : NO)] forKey:@"ok"];
    if (env->crossing_token != 0UL)
        [d setObject:[NSNumber numberWithUnsignedLong:env->crossing_token] forKey:@"c02_crossing_token"];
    [d setObject:PCTXString(env->capability) forKey:@"capability"];
    [d setObject:PCTXString(env->capability) forKey:@"action"];
    if (env->transaction_id[0] != '\0')
        [d setObject:PCTXString(env->transaction_id) forKey:@"transaction_id"];
    [d setObject:PCTXString(pc_tx_outcome_name(env->outcome)) forKey:@"outcome_class"];
    [d setObject:PCTXString(pc_tx_outcome_name(env->outcome)) forKey:@"outcomeClass"];
    if (env->outcome == PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL)
        [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(env->scientific_reason.authority), @"authority",
            PCTXString(env->scientific_reason.code), @"code",
            PCTXFacts(env->scientific_reason.facts), @"facts", nil] forKey:@"scientific_reason"];
    if (env->outcome == PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL)
        [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(env->code), @"code",
            PCTXFacts(env->denial_facts), @"facts", nil] forKey:@"admissibility_reason"];
    if (env->outcome == PC_TX_OUT_TASK_REQUIREMENT_UNMET)
        [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(env->code), @"code",
            PCTXFacts(env->denial_facts), @"facts", nil] forKey:@"task_requirement_reason"];
    [d setObject:PCTXString(env->code) forKey:@"code"];

    list = [NSMutableArray array];
    for (i = 0; i < env->deficiency_count; i++) {
        const pc_tx_deficiency *f = &env->deficiencies[i];
        NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            PCTXString(pc_tx_def_kind_name(f->kind)), @"kind",
            PCTXString(f->field), @"field",
            PCTXString(f->expected), @"expected", nil];
        if (f->allowed[0] != '\0') [entry setObject:PCTXSplit(f->allowed) forKey:@"allowed_values"];
        [list addObject:entry];
    }
    [d setObject:list forKey:@"deficiencies"];

    list = [NSMutableArray array];
    for (i = 0; i < env->decision_count; i++) {
        const pc_tx_decision *x = &env->decisions[i];
        [list addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(x->decision), @"decision", PCTXString(x->field), @"field",
            PCTXSplit(x->allowed), @"allowed_values", PCTXString(x->evidence), @"evidence",
            PCTXBlockers(&x->blocked_by), @"blocked_by_dependency_ids", nil]];
    }
    [d setObject:list forKey:@"decisions_required"];

    [d setObject:[NSNumber numberWithBool:(env->replayed ? YES : NO)] forKey:@"replayed"];
    [d setObject:PCTXString(pc_tx_origin_name(env->replay_origin)) forKey:@"replay_origin"];

    [d setObject:PCTXEvents(env) forKey:@"obligation_events"];

    list = [NSMutableArray array];
    for (i = 0; i < env->addressed_count; i++) [list addObject:PCTXString(env->addressed[i])];
    [d setObject:list forKey:@"addressed_obligations"];

    list = [NSMutableArray array];
    for (i = 0; i < env->dependency_count; i++)
        [list addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCTXString(pc_tx_dep_kind_name(env->dependencies[i].kind)), @"kind",
            PCTXString(env->dependencies[i].owner), @"owner",
            PCTXString(env->dependencies[i].owner_ref), @"owner_ref",
            PCTXString(env->dependencies[i].dependent_scope), @"dependent_scope", nil]];
    [d setObject:list forKey:@"dependencies"];

    list = [NSMutableArray array];
    for (i = 0; i < env->record_count; i++) [list addObject:PCTXString(env->record_ids[i])];
    [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:(env->committed ? YES : NO)], @"committed", list, @"record_ids", nil]
          forKey:@"scientific_commit"];

    /* Rev5 R1 (REV5-RES-01): historical commit truth, beside the unchanged `scientific_commit` (= progress created by THIS call).
     * Present for every journaled applied envelope; origin says whether this envelope is fresh work, a replay of an already
     * committed transaction, or the adoption of an effect that landed before an interruption. */
    if (env->transaction_id[0] != '\0' && (env->outcome == PC_TX_OUT_APPLIED || env->durable_record_count > 0)) {
        NSMutableArray *durable = [NSMutableArray array];
        const char *origin = (env->recovery_origin == PC_TX_RECOVERY_REPLAY_OF_COMMITTED ? "REPLAY_OF_COMMITTED"
            : (env->recovery_origin == PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION ? "ADOPTED_AFTER_INTERRUPTION" : (env->recovery_origin == PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION ? "RESUMED_AFTER_INTERRUPTION" : "FRESH")));
        for (i = 0; i < env->durable_record_count; i++) [durable addObject:PCTXString(env->durable_record_ids[i])];
        [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
            [NSString stringWithUTF8String:origin], @"origin",
            [NSNumber numberWithBool:(env->durable_record_count > 0 ? YES : NO)], @"durable_scientific_commit",
            durable, @"durable_record_ids",
            [NSNumber numberWithBool:(env->committed ? YES : NO)], @"new_effect_this_call",
            @"scientific_commit.committed reports an effect created by this execution. A replay or an adoption alone reports false; a recovered continuation can also create a new effect. durable_scientific_commit and durable_record_ids describe retained effects.", @"meaning",
            nil] forKey:@"recovery_disclosure"];
    }

    list = [NSMutableArray array];
    for (i = 0; i < env->defect_count; i++) [list addObject:PCTXString(env->host_defects[i])];
    [d setObject:list forKey:@"host_defects"];

    result = [PCTransactionAdapter valueFromBlob:env->result];
    [d setObject:(result != nil ? result : [NSDictionary dictionary]) forKey:@"result"];
    {   /* Rev5 R1: an adopted or replayed envelope may carry no tool payload; say so rather than letting an empty object read as "nothing happened" */
        NSDictionary *rd = [d objectForKey:@"recovery_disclosure"];
        if (rd != nil) {
            NSMutableDictionary *m = [NSMutableDictionary dictionaryWithDictionary:rd];
            BOOL empty = (result == nil || ([result isKindOfClass:[NSDictionary class]] && [(NSDictionary *)result count] == 0));
            [m setObject:[NSNumber numberWithBool:(empty ? NO : YES)] forKey:@"result_available"];
            if (empty) {
                BOOL hasRefusal=(!env->ok && env->code[0]!='\0' && [_lastKernelResult isKindOfClass:[NSDictionary class]] && [[_lastKernelResult objectForKey:@"code"] isEqual:PCTXString(env->code)]);
                [m setObject:(hasRefusal ? @"No successful result payload is present; the current refusal details are available in kernel_result." : @"The original tool payload was not retained for this recovered call; the durable record ids above identify the committed effect.") forKey:@"result_note"];
            }
            [d setObject:m forKey:@"recovery_disclosure"];
        }
    }
    {   /* RC579.10: a routed non-HOST step refusal reached the model with an EMPTY top-level message (Task 26 NOT_EXTERNAL; the text was
         * only inside kernel_result).  The engine never receives a refusal's declared text - pc_tx_step_io carries code, disposition and
         * facts only - so it presents "" (or, on an open journaled transaction, the generic answer-template sentence).  The declared text
         * is this call's kernel result "error" (the lead refusal's PCRDErrorText; reset before every invocation).  Present it first.
         * Only declared non-HOST refusals are affected: HOST outcomes, successes and decisions without a declared refusal are unchanged;
         * codes, dispositions and routing are untouched; no text is repeated when the engine's message already contains it. */
        NSString *message = PCTXString(env->message);
        if ([message length]==0U && strcmp(env->code,"HYPOTHESIS_CREATION_HISTORICAL_EFFECT")==0) {
            id explanation=[PCTXFacts(env->denial_facts) objectForKey:@"message"];
            if ([explanation isKindOfClass:[NSString class]]) message=explanation;
        }
        id declared = (_lastKernelResult != nil ? [_lastKernelResult objectForKey:@"error"] : nil);
        if (!env->ok && env->provenance != 0 && env->provenance != PC_PROV_HOST && env->outcome != PC_TX_OUT_HOST_INCONSISTENCY &&
            [declared isKindOfClass:[NSString class]] && [(NSString *)declared length] > 0U &&
            [message rangeOfString:(NSString *)declared].location == NSNotFound)
            message = ([message length] > 0U ? [NSString stringWithFormat:@"%@ %@", declared, message] : (NSString *)declared);
        [d setObject:message forKey:@"message"];
        if (!env->ok)   /* human-readable only; no consumer parses it (C02 §3) */
            [d setObject:([message length] > 0U ? message : PCTXString(env->code)) forKey:@"error"];
    }
    if (!env->ok && _lastKernelResult != nil)
        [d setObject:_lastKernelResult forKey:@"kernel_result"];
    /* G5C16 R3 (provenance A.4.1, amend-provenance §3.3): the emitter's declaration, carried unchanged */
    if (env->provenance != 0)
        [d setObject:PCTXString(pc_refusal_provenance_name(env->provenance)) forKey:@"provenance"];
    if (env->declared_disposition != 0)
        [d setObject:[NSNumber numberWithInt:env->declared_disposition] forKey:@"disposition"];
    if (env->mutation != 0)
        [d setObject:PCTXString(pc_refusal_mutation_name(env->mutation)) forKey:@"mutation"];
    if (env->invariant[0] != '\0')
        [d setObject:PCTXString(env->invariant) forKey:@"invariant"];
    if (env->host_facts != NULL && env->host_facts[0] != '\0')
        [d setObject:PCTXFacts(env->host_facts) forKey:@"host_facts"];
    if (env->registry_gap)
        [d setObject:[NSNumber numberWithBool:YES] forKey:@"registry_gap"];
    /* G5C16 R11 / R7: the C02 host-invariant record, or the RESOURCE_BOUND record */
    if (env->defect_facts != NULL && env->defect_facts[0] != '\0')
        [d setObject:PCTXString(env->defect_facts) forKey:@"defect_record"];
    /* G5C16 RD-14 (amend-final M3.3 5(b)): the refusing journaled step's mutation journal summary */
    if (env->mj_seq != 0UL || env->mj_aborted || env->mj_levels_unwound != 0U || env->mj_owner_count != 0UL)
        [d setObject:[NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithUnsignedLong:env->mj_seq], @"seq",
            [NSNumber numberWithInt:env->mj_closed], @"closed",
            [NSNumber numberWithInt:env->mj_aborted], @"aborted",
            [NSNumber numberWithUnsignedInt:env->mj_levels_unwound], @"levels_unwound",
            [NSNumber numberWithUnsignedLong:env->mj_owner_count], @"owner_count",
            [NSNumber numberWithUnsignedLong:env->mj_syncs_unlabelled_owner], @"syncs_unlabelled_owner",
            [NSNumber numberWithInt:env->mj_overflow], @"overflow",
            PCTXString(env->mj_first_path), @"first_path", nil] forKey:@"mutation_journal"];
    return d;
}

/* G5C16 R6 (mechanisms §2.2.5, §2.4): the ONE input builder of -invokeCapability: and -admitDirectArguments:.  The adapter's
 * two former silent truncations are typed deficiencies (overflow flags); every array element of a declared "a[]" (scalar
 * presentation `items`) and every child value of an object element ("a[].b") is typed; a string that cannot be encoded as
 * UTF-8 carries a NULL value (validate_static reports it).  Returns NO only on allocation failure. */
static int PCTXSetValue(pc_tx_value *v, const char *path, id value)
{
    strncpy(v->path, path, PC_TX_NAME - 1);
    v->path[PC_TX_NAME - 1] = '\0';
    v->type = PCTXTypeOf(value);
    if (v->type == PC_TX_T_STRING) {
        NSString *text = ([value isKindOfClass:[NSString class]] ? (NSString *)value : [value description]);
        const char *s = [text UTF8String];   /* nil for an unpaired surrogate: not encodable (G7(c)) */
        /* Rev5 closure (Haiku W1-25-006): a string with an embedded U+0000 (JSON "\u0000") cannot be carried as a C string: it would
         * be cut at the NUL, so two different arguments could share an identity and the engine would see only the prefix.  It is
         * not encodable, like an unpaired surrogate: NULL, and validate_static reports it. */
        if (s != NULL && strlen(s) != [text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]) s = NULL;
        v->value = (s != NULL ? strdup(s) : NULL);
        if (s != NULL && v->value == NULL) return 0;
    } else if (value != nil) {
        NSString *text=[PCTransactionAdapter canonicalStringForValue:value];
        const char *s=[text UTF8String];
        if (s!=NULL && strlen(s)==[text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]) {
            v->value=strdup(s);
            if (v->value==NULL) return 0;
        } else v->type=PC_TX_T_NULL; /* invalid blob remains a model-input deficiency */
    }
    return 1;
}

static int PCTXAddElement(pc_tx_input *input, const char *path, id value)
{
    if (input->element_count >= PC_TX_MAX_ELEMENTS) { input->overflow_elements = 1; return 1; }   /* PD-11 */
    return PCTXSetValue(&input->elements[input->element_count++], path, value);
}

/* RC584 WO-15: an element of an object array ("a[]" with declared "a[].b" children) is typed as an element in its own right, with its
 * index, so a null / scalar / array element is a TYPE deficiency at a[<i>] and never silently dropped. */
static int PCTXAddIndexedElement(pc_tx_input *input, const char *path, id value, NSUInteger index)
{
    if (input->element_count >= PC_TX_MAX_ELEMENTS) { input->overflow_elements = 1; return 1; }
    if (!PCTXSetValue(&input->elements[input->element_count], path, value)) return 0;
    input->elements[input->element_count].index_plus1 = (int)index + 1;
    input->element_count++;
    return 1;
}

static int PCTXCollectElements(const pc_tx_capability *cap, NSDictionary *arguments, pc_tx_input *input, NSDictionary *issues, NSMutableSet *matchedIssues)
{
    int i;
    /* scalar arrays: the presentation `items` column */
    for (i = 0; cap->presentation != NULL && i < cap->presentation_count; i++) {
        const pc_tx_field_presentation *pr = &cap->presentation[i];
        id array;
        NSUInteger k;
        char path[PC_TX_NAME];
        if (pr->path == NULL || pr->items == PC_TX_T_ABSENT) continue;
        array = PCTXValueAtPath(arguments, pr->path);
        if (![array isKindOfClass:[NSArray class]]) continue;
        if (strlen(pr->path) + 3U > sizeof(path)) { input->overflow_name = 1; continue; }
        sprintf(path, "%s[]", pr->path);
        for (k = 0; k < [(NSArray *)array count]; k++) {
            int before=input->element_count;
            NSArray *keyPath=[[[NSString stringWithUTF8String:pr->path] componentsSeparatedByString:@"."] arrayByAddingObject:[NSNumber numberWithUnsignedInteger:k]];
            if (!PCTXAddElement(input, path, [(NSArray *)array objectAtIndex:k])) return 0;
            if (input->element_count>before) {
                id issue=[issues objectForKey:keyPath];
                input->elements[input->element_count-1].numeric_issue=[issue intValue];
                if (issue!=nil) [matchedIssues addObject:keyPath];
            }
        }
    }
    /* object elements: every declared "a[].b" child of every element of a */
    for (i = 0; i < cap->field_count; i++) {
        const char *fp = cap->fields[i].path;
        const char *mark = strstr(fp, "[].");
        char arrayPath[PC_TX_NAME];
        size_t n;
        id array;
        NSUInteger k;
        if (mark == NULL || strstr(mark + 3, "[]") != NULL) continue;   /* one level: a[].b */
        n = (size_t)(mark - fp);
        if (n == 0U || n >= sizeof(arrayPath)) continue;
        memcpy(arrayPath, fp, n);
        arrayPath[n] = '\0';
        array = PCTXValueAtPath(arguments, arrayPath);
        if (![array isKindOfClass:[NSArray class]]) continue;
        {   /* the array's own element rows, once per array (the first declared child), unless it is a scalar array (rows emitted above) */
            const pc_tx_field_presentation *apr = NULL;
            int j, first = 1, scalar = 0;
            char rowPath[PC_TX_NAME];
            for (j = 0; j < i; j++)
                if (strncmp(cap->fields[j].path, arrayPath, n) == 0 && strncmp(cap->fields[j].path + n, "[].", 3) == 0) first = 0;
            for (j = 0; cap->presentation != NULL && j < cap->presentation_count; j++)
                if (cap->presentation[j].path != NULL && strcmp(cap->presentation[j].path, arrayPath) == 0) apr = &cap->presentation[j];
            scalar = (apr != NULL && apr->items != PC_TX_T_ABSENT);
            if (first && !scalar && n + 3U <= sizeof(rowPath)) {
                sprintf(rowPath, "%s[]", arrayPath);
                for (k = 0; k < [(NSArray *)array count]; k++)
                    if (!PCTXAddIndexedElement(input, rowPath, [(NSArray *)array objectAtIndex:k], k)) return 0;
            }
        }
        for (k = 0; k < [(NSArray *)array count]; k++) {
            id element = [(NSArray *)array objectAtIndex:k];
            id child;
            if (![element isKindOfClass:[NSDictionary class]]) continue;   /* the element's own type is the a[] row's */
            child = [(NSDictionary *)element objectForKey:[NSString stringWithUTF8String:mark + 3]];
            if (child == nil) continue;
            int priorElementCount=input->element_count;
            if (!PCTXAddElement(input, fp, child)) return 0;
            if (input->element_count>priorElementCount) {
                NSArray *keyPath=[[[[NSString stringWithUTF8String:arrayPath] componentsSeparatedByString:@"."] arrayByAddingObject:[NSNumber numberWithUnsignedInteger:k]] arrayByAddingObject:[NSString stringWithUTF8String:mark+3]];
                id issue=[issues objectForKey:keyPath];
                input->elements[input->element_count-1].numeric_issue=[issue intValue];
                if (issue!=nil) [matchedIssues addObject:keyPath];
            }
            if (input->element_count>priorElementCount && strcmp(fp,"evidence_items[].classification")==0 && [child isKindOfClass:[NSString class]]) {
                id carry=[(NSDictionary *)element objectForKey:@"carry_forward_contract_id"];
                /* An explicit carry names a retained contract; its other
                 * scientific fields are ignored by the acquisition owner. */
                if (!(carry!=nil && !([carry isKindOfClass:[NSString class]] && [(NSString *)carry length]==0U))) {
                    const pc_tx_field_presentation *classificationPresentation=NULL; int j;
                    for (j=0;cap->presentation!=NULL && j<cap->presentation_count;j++)
                        if (cap->presentation[j].path!=NULL && strcmp(cap->presentation[j].path,fp)==0) { classificationPresentation=&cap->presentation[j]; break; }
                    pc_tx_note_acquisition_classification(input,&cap->fields[i],
                        classificationPresentation,&input->elements[input->element_count-1]);
                }
            }
        }
    }
    /* Stream the three declared breadth reference lists to the C owner. A
     * valid item uses no element slot, so large valid lists keep the existing
     * capacity contract. Empty or omitted arrays contribute no defect. */
    for (i=0; cap->presentation!=NULL && i<cap->presentation_count; i++) {
        const pc_tx_field_presentation *pr=&cap->presentation[i];
        const char *mark; char outer[PC_TX_NAME]; id rows; NSUInteger k,j; size_t n; unsigned int slot;
        if (pr->path==NULL || pr->items!=PC_TX_T_STRING) continue;
        if (strcmp(pr->path,"source_coverage[].evidence_refs")==0) slot=0U;
        else if (strcmp(pr->path,"evidence_gaps[].evidence_refs")==0) slot=1U;
        else if (strcmp(pr->path,"evidence_gaps[].resolution_basis.evidence_refs")==0) slot=2U;
        else continue;
        mark=strstr(pr->path,"[]."); n=(size_t)(mark-pr->path);
        if (n==0U || n>=sizeof(outer)) { input->overflow_name=1; continue; }
        memcpy(outer,pr->path,n); outer[n]='\0'; rows=PCTXValueAtPath(arguments,outer);
        if (![rows isKindOfClass:[NSArray class]]) continue;
        for (k=0U;k<[(NSArray *)rows count];k++) {
            id row=[(NSArray *)rows objectAtIndex:k];
            id refs=([row isKindOfClass:[NSDictionary class]] ? PCTXValueAtPath(row,mark+3) : nil);
            if (![refs isKindOfClass:[NSArray class]]) continue;
            for (j=0U;j<[(NSArray *)refs count];j++) {
                id value=[(NSArray *)refs objectAtIndex:j];
                pc_tx_type type=PCTXTypeOf(value);
                const char *utf8=NULL;
                if (type==PC_TX_T_STRING) {
                    NSString *text=([value isKindOfClass:[NSString class]] ? value : [value description]);
                    utf8=[text UTF8String];
                    if (utf8!=NULL && strlen(utf8)!=[text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]) utf8=NULL;
                }
                pc_tx_note_breadth_reference(input,slot,type,utf8);
            }
        }
    }
    /* The resolution basis is an optional object within each evidence gap.
     * When present, its rationale is required but may be the empty string. */
    for (i = 0; i < cap->field_count; i++) {
        const char *path = "evidence_gaps[].resolution_basis.rationale";
        id gaps;
        NSUInteger k;
        if (strcmp(cap->fields[i].path, path) != 0) continue;
        gaps = [arguments objectForKey:@"evidence_gaps"];
        if (![gaps isKindOfClass:[NSArray class]]) break;
        for (k = 0; k < [(NSArray *)gaps count]; k++) {
            id gap = [(NSArray *)gaps objectAtIndex:k];
            id basis = ([gap isKindOfClass:[NSDictionary class]] ? [gap objectForKey:@"resolution_basis"] : nil);
            if ([basis isKindOfClass:[NSDictionary class]])
                if (!PCTXAddElement(input, path, [basis objectForKey:@"rationale"])) return 0;
        }
        break;
    }
    return 1;
}

static int PCTXBuildInput(const pc_tx_capability *cap, NSDictionary *arguments, pc_tx_input *input, NSDictionary *issues)
{
    NSEnumerator *keys;
    id key;
    int i;
    NSMutableSet *matchedIssues=[NSMutableSet set];
    /* every supplied top-level key (unknown fields are MALFORMED, never dropped or truncated) */
    keys = [arguments keyEnumerator];
    while ((key = [keys nextObject]) != nil) {
        NSString *name=[key description]; const char *k = [name UTF8String];
        if (k == NULL || strlen(k) != [name lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || strlen(k) >= PC_TX_NAME) { input->overflow_name = 1; continue; }
        if (input->top_level_count >= PC_TX_MAX_INPUT) { input->overflow_top_level = 1; break; }
        strcpy(input->top_level[input->top_level_count], k);
        input->top_level_count++;
    }
    /* declared paths with canonical values */
    for (i = 0; cap != NULL && i < cap->field_count; i++) {
        id value;
        if (strstr(cap->fields[i].path, "[]") != NULL) continue;   /* elements below */
        value = PCTXValueAtPath(arguments, cap->fields[i].path);
        if (value == nil) continue;
        if (input->count >= PC_TX_MAX_INPUT) { input->overflow_top_level = 1; break; }
        if (!PCTXSetValue(&input->items[input->count], cap->fields[i].path, value)) return 0;
        NSArray *keyPath=[[NSString stringWithUTF8String:cap->fields[i].path] componentsSeparatedByString:@"."];
        id issue=[issues objectForKey:keyPath];
        input->items[input->count].numeric_issue=[issue intValue];
        if (issue!=nil) [matchedIssues addObject:keyPath];
        input->count++;
    }
    if (cap != NULL) {
        PCTXCollectNested(cap, arguments, input);
        /* Pharos selectors are validated exhaustively by their owner and the
         * complete array is already in the canonical identity item above.
         * Expanding every selector into the legacy fixed element scratchpad
         * would impose an unrelated function-count limit. Invalid Pharos
         * inputs still take the ordinary structural validation path. */
        if (!(cap->name!=NULL && strcmp(cap->name,PC_PHAROS_CAPABILITY)==0 && PCPharosNormalizeArguments(arguments,NULL)!=nil) &&
            !PCTXCollectElements(cap, arguments, input, issues, matchedIssues)) return 0;
    }
    for (id issuePath in issues) if (![matchedIssues containsObject:issuePath]) {
        int issue=[[issues objectForKey:issuePath] intValue];
        input->numeric_issue_unrepresented=(unsigned char)(issue==2 ? 2 : 1);
        break;
    }
    return 1;
}

static void PCTXFreeInput(pc_tx_input *input)
{
    int i;
    if (input == NULL) return;
    for (i = 0; i < input->count; i++) free(input->items[i].value);
    for (i = 0; i < input->element_count && i < PC_TX_MAX_ELEMENTS; i++) free(input->elements[i].value);
    free(input);
}

/* RC584 WO-15: the one builder's element collection, exposed so the capacity test (QUALIFICATION/objc_gnustep/rc584_element_capacity) feeds the
 * REAL adapter -- not a hand-built engine input -- with the largest schema-valid call of a capability and reads back how many element
 * values it produced.  Returns the count; *overflow is set when the call did not fit PC_TX_MAX_ELEMENTS.  No behaviour of its own. */

static NSDictionary *PCTXEngineUnavailable(NSString *capability, NSString *text)
{
    return PCRefusalWithExtras(PCRefusalHost(@"INTENT_TRANSACTION", @"TRANSACTION_ENGINE_UNAVAILABLE", @"TRANSACTION_ENGINE_AVAILABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:([capability isKindOfClass:[NSString class]] ? capability : @""), @"capability", nil],
            text),
        [NSDictionary dictionaryWithObjectsAndKeys:([capability isKindOfClass:[NSString class]] ? capability : @""), @"capability",
            @"HOST_INCONSISTENCY", @"outcome_class", @"HOST_INCONSISTENCY", @"outcomeClass", nil]);
}

static NSDictionary *PCTXOutOfMemory(NSString *capability)
{
    return PCRefusalWithExtras(PCRefusalHost(@"INTENT_TRANSACTION", @"TRANSACTION_ENGINE_OUT_OF_MEMORY", @"TRANSACTION_ENGINE_MEMORY_AVAILABLE",
            [NSDictionary dictionaryWithObjectsAndKeys:([capability isKindOfClass:[NSString class]] ? capability : @""), @"capability", nil],
            @"The transaction engine could not allocate its call record; nothing was executed."),
        [NSDictionary dictionaryWithObjectsAndKeys:@"HOST_INCONSISTENCY", @"outcome_class", nil]);
}

static NSDictionary *PCTXNormaliseHostArguments(NSString *capability, NSDictionary *arguments, NSDictionary **issues)
{
    NSDictionary *schema=[[PCCapabilityDefinitions recordNamed:capability] objectForKey:@"parameters"];
    if (![schema isKindOfClass:[NSDictionary class]]) { if (issues!=NULL) *issues=nil; return arguments; }
    return [PCCapabilityRegistry argumentsByNormalisingIntegers:arguments schema:schema numericTokens:nil
        strictCallLimits:PCToolDeclaresCallLimits(capability) issues:issues];
}

/* C05's acquisition recovery proof compares the retained call with C02's
 * actual input representation. This is read-only: it neither admits a call
 * nor changes the transaction. The owner receipt remains a separate proof. */
static const pc_tx_field_spec *PCTXRetainedField(const pc_tx_capability *cap, const char *path)
{
    int i;
    for (i=0;i<cap->field_count;i++) if (strcmp(cap->fields[i].path,path)==0) return &cap->fields[i];
    return NULL;
}

static const pc_tx_field_presentation *PCTXRetainedPresentation(const pc_tx_capability *cap, const char *path)
{
    int i;
    for (i=0;i<cap->presentation_count;i++)
        if (cap->presentation[i].path!=NULL && strcmp(cap->presentation[i].path,path)==0) return &cap->presentation[i];
    return NULL;
}

static BOOL PCTXRetainedNumberValid(const pc_tx_capability *cap,const pc_tx_value *value)
{
    long long exact=0LL;
    const pc_tx_field_presentation *pr;
    if (value->numeric_issue!=0) return NO;
    if (value->type!=PC_TX_T_NUMBER) return YES;
    if (pc_tx_exact_integer(value->value,&exact,NULL)!=PC_TX_NUM_WHOLE) return NO;
    pr=PCTXRetainedPresentation(cap,value->path);
    return pr==NULL || !pr->has_range || pc_tx_presented_value_is_sentinel(pr,value) ||
        (exact>=pr->minimum && exact<=pr->maximum);
}

+ (BOOL)retainedArguments:(NSDictionary *)arguments matchTransaction:(const void *)transaction capability:(const void *)capability
{
    const pc_tx_txn *t=(const pc_tx_txn *)transaction;
    const pc_tx_capability *cap=(const pc_tx_capability *)capability;
    pc_tx_input *input=NULL;
    NSDictionary *issues=nil;
    BOOL matches=NO;
    int i,j;
    if (![arguments isKindOfClass:[NSDictionary class]] || t==NULL || cap==NULL || cap->name==NULL ||
        !pc_acq_is_family_capability(cap->name) || memchr(t->capability_name,'\0',sizeof(t->capability_name))==NULL ||
        strcmp(t->capability_name,cap->name)!=0 || cap->fields==NULL || cap->field_count<1 || cap->field_count>PC_TX_MAX_FIELDS ||
        cap->steps==NULL || cap->step_count<1 || cap->step_count>PC_TX_MAX_STEPS || cap->presentation==NULL ||
        t->value_count<0 || t->value_count>PC_TX_MAX_FIELDS) return NO;
    for (id key in arguments) if (![key isKindOfClass:[NSString class]]) return NO;
    arguments=PCTXNormaliseHostArguments([NSString stringWithUTF8String:cap->name],arguments,&issues);
    if (![arguments isKindOfClass:[NSDictionary class]] || [issues count]!=0U) return NO;
    input=(pc_tx_input *)calloc(1,sizeof(*input));
    if (input==NULL) return NO;
    if (!PCTXBuildInput(cap,arguments,input,issues) || input->overflow_top_level || input->overflow_name ||
        input->overflow_nested || input->overflow_elements || input->numeric_issue_unrepresented ||
        input->acquisition_classification_bad) goto done;
    /* Closed-object paths are collected by the shared builder; it already
     * excludes the declared open objects. No unknown key may disappear from
     * this comparison just because it was not stored as a C02 field. */
    for (i=0;i<input->top_level_count;i++) if (PCTXRetainedField(cap,input->top_level[i])==NULL) goto done;
    for (i=0;i<input->nested_count;i++) if (PCTXRetainedField(cap,input->nested[i])==NULL) goto done;
    for (i=0;i<input->element_count;i++) {
        const pc_tx_value *v=&input->elements[i];
        const pc_tx_field_spec *f=PCTXRetainedField(cap,v->path);
        pc_tx_type expected=(f!=NULL ? f->type : PC_TX_T_ABSENT);
        size_t length=strlen(v->path);
        if (expected==PC_TX_T_ABSENT && length>2U && strcmp(v->path+length-2U,"[]")==0) {
            char parent[PC_TX_NAME];
            const pc_tx_field_presentation *pr;
            memcpy(parent,v->path,length-2U); parent[length-2U]='\0';
            pr=PCTXRetainedPresentation(cap,parent);
            if (pr!=NULL) expected=pr->items;
            if (expected==PC_TX_T_ABSENT)
                for (j=0;j<cap->field_count;j++)
                    if (strncmp(cap->fields[j].path,v->path,length)==0 && cap->fields[j].path[length]=='.') { expected=PC_TX_T_OBJECT; break; }
        }
        if (v->value==NULL || !PCTXRetainedNumberValid(cap,v) || v->type==PC_TX_T_NULL ||
            (expected!=PC_TX_T_ABSENT && v->type!=expected)) goto done;
    }
    /* Stored rows have one declared path and one type. A duplicate or a
     * stored sentinel cannot be a txn_store_values/txn_merge_values result. */
    for (i=0;i<t->value_count;i++) {
        const pc_tx_value *v=&t->values[i];
        const pc_tx_field_spec *f;
        if (memchr(v->path,'\0',sizeof(v->path))==NULL || v->value==NULL) goto done;
        f=PCTXRetainedField(cap,v->path);
        if (f==NULL || strstr(f->path,"[]")!=NULL || v->type!=f->type || !PCTXRetainedNumberValid(cap,v) ||
            pc_tx_presented_value_is_sentinel(PCTXRetainedPresentation(cap,f->path),v)) goto done;
        for (j=0;j<i;j++) if (strcmp(t->values[j].path,v->path)==0) goto done;
    }
    for (i=0;i<cap->field_count;i++) {
        const pc_tx_field_spec *f=&cap->fields[i];
        const pc_tx_value *v=NULL,*retained=NULL;
        BOOL sentinel=NO,committedInput=NO;
        /* Array children are not separate retained rows. Their complete
         * canonical parent array binds every selector and its ordering. */
        if (strstr(f->path,"[]")!=NULL) continue;
        for (j=0;j<input->count;j++) if (strcmp(input->items[j].path,f->path)==0) { v=&input->items[j]; break; }
        for (j=0;j<t->value_count;j++) if (strcmp(t->values[j].path,f->path)==0) { retained=&t->values[j]; break; }
        if (v!=NULL) {
            if (v->type!=f->type || v->value==NULL || !PCTXRetainedNumberValid(cap,v)) goto done;
            sentinel=pc_tx_presented_value_is_sentinel(PCTXRetainedPresentation(cap,f->path),v) ? YES : NO;
        }
        if (f->cls==PC_TX_FIELD_IDENTITY) {
            /* gap_id and target.* legitimately use a declared sentinel;
             * C02 omits those rows. Omission from the call is not proof of
             * the exact original identity, whereas explicit absence is. */
            if (v==NULL || (sentinel && retained!=NULL)) goto done;
        }
        if (v!=NULL && !sentinel) {
            if (retained==NULL || retained->type!=v->type || strcmp(retained->value,v->value)!=0) goto done;
        } else if (retained!=NULL) {
            /* txn_merge_values keeps unanswered inputs only when their
             * declared step mask backs an already committed scientific step. */
            for (j=0;j<cap->step_count;j++)
                if ((f->invalidates_steps & (1U<<j)) && t->steps[j].state==PC_TX_STEP_APPLIED &&
                    cap->steps[j].effect==PC_TX_EFFECT_SCIENTIFIC) { committedInput=YES; break; }
            if (!committedInput) goto done;
        }
    }
    matches=YES;
done:
    PCTXFreeInput(input);
    return matches;
}

- (NSDictionary *)invokeCapability:(NSString *)capability arguments:(NSDictionary *)arguments
{
    pc_tx_engine *e = (pc_tx_engine *)_engine;
    const pc_tx_capability *cap;
    pc_tx_input *input;
    pc_tx_envelope *env;
    NSDictionary *rendered, *numericIssues=_numericIssues;

    if (![arguments isKindOfClass:[NSDictionary class]]) arguments = [NSDictionary dictionary];
    if (numericIssues==nil) arguments=PCTXNormaliseHostArguments(capability,arguments,&numericIssues);
    if (e == NULL)
        return PCTXEngineUnavailable(capability, @"The lineage transaction engine is not open; nothing was executed.");
    cap = pc_tx_find_capability(e, [capability UTF8String]);
    input = (pc_tx_input *)calloc(1, sizeof(pc_tx_input));
    env = (pc_tx_envelope *)calloc(1, sizeof(pc_tx_envelope));
    if (input == NULL || env == NULL) {
        free(input); free(env);
        return PCTXOutOfMemory(capability);
    }
    if (!PCTXBuildInput(cap, arguments, input, numericIssues)) { PCTXFreeInput(input); free(env); return PCTXOutOfMemory(capability); }
    [self setLastKernelResult:nil];
    pc_tx_envelope_init(env);
    pc_tx_invoke(e, [capability UTF8String], input, env);
    rendered = [self dictionaryForEnvelope:env];
    PCTXFreeInput(input);
    pc_tx_envelope_clear(env);
    free(env);
    [self setLastKernelResult:nil];
    return rendered;
}

/* ------------------------------------------------------------------ */
/* G5C16 R5 / R6: the turn offer and typed admission                    */
/* ------------------------------------------------------------------ */

- (int)setOfferRevision:(unsigned long)revision absence:(NSData *)absence
{
    if (_engine == NULL || ![absence isKindOfClass:[NSData class]]) return 0;
    return pc_tx_set_offer((pc_tx_engine *)_engine, revision, (const unsigned char *)[absence bytes], (unsigned)[absence length]);
}

- (BOOL)offerInstalled { return (_engine != NULL && pc_tx_offer_installed((const pc_tx_engine *)_engine)) ? YES : NO; }
- (unsigned long)offerRevision { return (_engine != NULL ? pc_tx_offer_revision((const pc_tx_engine *)_engine) : 0UL); }

- (int)offerAbsenceForCapability:(NSString *)capability
{
    int index;
    if (_engine == NULL || ![capability isKindOfClass:[NSString class]] || !pc_tx_offer_installed((const pc_tx_engine *)_engine))
        return -1;
    index = PCCanonicalCapabilityAuthorityIndex([capability UTF8String]);
    if (index < 0) return -1;
    return (int)pc_tx_offer_absence((const pc_tx_engine *)_engine, (unsigned)index);
}

- (BOOL)registerDirectCapabilitiesFromCanonicalRecords:(NSArray *)records reason:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO, result=NO;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return NO;
    @try { result=[self guardedBodyRegisterDirectCapabilitiesFromCanonicalRecords:records reason:reason]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally {
        if (owned && token.guard!=NULL) {
            if (result) { if (![self endLeaseOperation:&token reason:reason]) result=NO; }
            else (void)[self abandonLeaseOperation:&token reason:NULL];
        }
    }
    return result;
}

- (BOOL)guardedBodyRegisterDirectCapabilitiesFromCanonicalRecords:(NSArray *)records reason:(NSString **)reason
{
    pc_tx_engine *e = (pc_tx_engine *)_engine;
    NSEnumerator *enumerator;
    NSDictionary *record;
    if (e == NULL) { if (reason != NULL) *reason = @"TRANSACTION_ENGINE_UNAVAILABLE"; return NO; }
    enumerator = [records objectEnumerator];
    while ((record = [enumerator nextObject]) != nil) {
        NSString *name = ([record isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"name"] : nil);
        const pc_tx_field_spec *fields;
        const pc_tx_field_presentation *presentation = NULL;
        int fieldCount = 0, presentationCount = 0;
        NSString *error = nil;
        pc_tx_capability capability;
        const char *persistentName;
        if (![name isKindOfClass:[NSString class]] || [name length] == 0U) {
            if (reason != NULL) *reason = @"CANONICAL_RECORD_NAME_MISSING";
            return NO;
        }
        if (pc_tx_find_capability(e, [name UTF8String]) != NULL) continue;     /* journaled: its owner registered it */
        if ([PCCapabilityRegistry isJournaledCapability:name]) continue;       /* registered by the intent layer */
        fields = [PCCapabilityRegistry fieldSpecsForCanonicalRecord:record count:&fieldCount presentation:&presentation
                                                  presentationCount:&presentationCount error:&error];
        if (fields == NULL && fieldCount != 0) {
            if (reason != NULL) *reason = [NSString stringWithFormat:@"FIELD_SPEC_DERIVATION_FAILED %@: %@", name, (error != nil ? error : @"")];
            return NO;
        }
        if (fields == NULL && error != nil) {
            if (reason != NULL) *reason = [NSString stringWithFormat:@"FIELD_SPEC_DERIVATION_FAILED %@: %@", name, error];
            return NO;
        }
        /* process-lifetime name: the engine keeps the pointer (the canonical authority row's name is one) */
        persistentName = PCCanonicalCapabilityAuthorityNameAt((unsigned)PCCanonicalCapabilityAuthorityIndex([name UTF8String]));
        if (PCCanonicalCapabilityAuthorityIndex([name UTF8String]) < 0 || persistentName == NULL) {
            if (reason != NULL) *reason = [NSString stringWithFormat:@"CAPABILITY_ROW_MISSING_FOR_CANONICAL_RECORD %@", name];
            return NO;
        }
        memset(&capability, 0, sizeof(capability));
        capability.name = persistentName;
        capability.direct = 1;
        capability.fields = fields;
        capability.field_count = (fields != NULL ? fieldCount : 0);
        capability.presentation = presentation;
        capability.presentation_count = (presentation != NULL ? presentationCount : 0);
        if (!pc_tx_register_capability(e, &capability)) {
            if (reason != NULL) *reason = [NSString stringWithFormat:@"DIRECT_CAPABILITY_REGISTRATION_REFUSED %@", name];
            return NO;
        }
    }
    return YES;
}

- (NSDictionary *)admitDirectArguments:(NSDictionary *)arguments forCapability:(NSString *)capability
{
    pc_tx_engine *e = (pc_tx_engine *)_engine;
    const pc_tx_capability *cap;
    pc_tx_input *input;
    pc_tx_envelope *env;
    NSDictionary *rendered = nil, *numericIssues=_numericIssues;
    int status;
    if (![capability isKindOfClass:[NSString class]]) return PCTXEngineUnavailable(capability, @"No capability was named.");
    if (e == NULL) return PCTXEngineUnavailable(capability, @"The lineage transaction engine is not open; nothing was executed.");
    cap = pc_tx_find_capability(e, [capability UTF8String]);
    if (cap == NULL || !cap->direct) return nil;   /* journaled capabilities are admitted by pc_tx_invoke itself */
    if (![arguments isKindOfClass:[NSDictionary class]]) arguments = [NSDictionary dictionary];
    if (numericIssues==nil) arguments=PCTXNormaliseHostArguments(capability,arguments,&numericIssues);
    input = (pc_tx_input *)calloc(1, sizeof(pc_tx_input));
    env = (pc_tx_envelope *)calloc(1, sizeof(pc_tx_envelope));
    if (input == NULL || env == NULL) { free(input); free(env); return PCTXOutOfMemory(capability); }
    if (!PCTXBuildInput(cap, arguments, input, numericIssues)) { PCTXFreeInput(input); free(env); return PCTXOutOfMemory(capability); }
    [self setLastKernelResult:nil];
    pc_tx_envelope_init(env);
    status = pc_tx_admit_direct(e, [capability UTF8String], input, env);
    if (status != 1) rendered = [self dictionaryForEnvelope:env];   /* 0: MALFORMED / HOST / RESOURCE_BOUND; -1: durable failure */
    PCTXFreeInput(input);
    pc_tx_envelope_clear(env);
    free(env);
    return rendered;
}

/* ------------------------------------------------------------------ */
/* direct-capability boundary (C02 §3 for one-step capabilities)       */
/* ------------------------------------------------------------------ */

static NSString *PCTXStructuredCode(NSDictionary *result)
{
    id code = [result objectForKey:@"code"];
    if (![code isKindOfClass:[NSString class]] || [(NSString *)code length] == 0U)
        code = [result objectForKey:@"policy_code"];
    return ([code isKindOfClass:[NSString class]] && [(NSString *)code length] > 0U) ? (NSString *)code : nil;
}

/* The owner's lossless facts: every key that is not the call status, its prose or its declaration. */
static NSString *PCTXFactsOfResult(NSDictionary *result)
{
    NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:result];
    [facts removeObjectsForKeys:[NSArray arrayWithObjects:@"ok", @"code", @"policy_code", @"error", @"action",
        @"outcomeClass", @"outcome_class", @"provenance", @"disposition", @"mutation", @"mutation_records", @"invariant",
        @"host_facts", @"emitter", nil]];
    return [PCTransactionAdapter canonicalStringForValue:facts];
}

static void PCTXCopyName(char *dst, size_t cap, NSString *s)
{
    const char *u = ([s isKindOfClass:[NSString class]] ? [s UTF8String] : NULL);
    if (cap == 0U) return;
    strncpy(dst, (u != NULL ? u : ""), cap - 1U);
    dst[cap - 1U] = '\0';
}

static NSString *PCTXSHA256Hex(NSString *text)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    /* Rev5 closure (Haiku W1-25-006): the digest covers every byte of the text; strlen stopped at an embedded NUL. */
    NSData *bytes = [(text != nil ? text : @"") dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableString *hex = [NSMutableString stringWithCapacity:64U];
    unsigned i;
    if (bytes == nil) bytes = [NSData data];
    CC_SHA256([bytes bytes], (CC_LONG)[bytes length], digest);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", (unsigned int)digest[i]];
    return hex;
}

/* RC584 WO-14a (F-014a): the canonical target is the MODEL's value (a path, a name), so its length is not a host invariant.  A target that fits the
 * 256-byte identity field is carried verbatim (every existing identity is unchanged).  A longer one is carried as a bounded, collision-resistant
 * identity: a printable prefix of at most 160 bytes cut at a composed-character boundary, then "#sha256:" and the SHA-256 of the WHOLE value.  Two
 * distinct long targets keep two distinct identities; nothing is truncated silently, and no host fault is raised for a model value (same form as
 * PCUnknownCapabilityIdentity).
 * Cost: the search for the cut starts at MIN(length,160) UTF-16 units (a prefix longer than 160 units cannot fit 160 bytes), so it is at most 160
 * steps whatever the length of the value, plus one pass for the byte length and one for the digest (the first version started at the full length
 * and re-measured each prefix: 4.3 s and 2.1 GB for a 64K-character value).  Exported (not static) only so the unit test can exercise it. */
NSString *PCTXBoundedTargetIdentity(NSString *target)
{
    NSUInteger length = [target length];
    NSUInteger bytes = [target lengthOfBytesUsingEncoding:NSUTF8StringEncoding], cut;
    if (bytes < (NSUInteger)PC_TX_TEXT) return target;
    cut = (length < 160U ? length : 160U);
    while (cut > 0U) {
        NSString *prefix;
        /* the cut is moved to a composed-character boundary BEFORE the prefix is measured: a prefix that ends inside a surrogate pair is not valid
         * text, and measuring it raises on some Foundations (GNUstep: NSCharacterConversionException) */
        if (cut < length) {
            NSRange c = [target rangeOfComposedCharacterSequenceAtIndex:cut];
            if (c.location < cut) { cut = c.location; if (cut == 0U) break; }
        }
        prefix = [target substringWithRange:NSMakeRange(0U, cut)];
        if ([prefix lengthOfBytesUsingEncoding:NSUTF8StringEncoding] <= 160U)
            return [NSString stringWithFormat:@"%@#sha256:%@", prefix, PCTXSHA256Hex(target)];
        cut--;
    }
    return [NSString stringWithFormat:@"#sha256:%@", PCTXSHA256Hex(target)];
}

/* S1 "emitter is a known owner": the guards.tsv authority vocabulary (and the gateway's SESSION). */
static BOOL PCTXKnownEmitter(NSString *emitter)
{
    static NSMutableSet *known = nil;
    if (known == nil) {
        unsigned i, n = PCCanonicalGuardAuthorityCount();
        known = [[NSMutableSet alloc] init];
        for (i = 0U; i < n; i++) {
            const PCCanonicalGuardAuthorityRow *g = PCCanonicalGuardAuthorityAt(i);
            if (g != NULL && g->authority != NULL && g->authority[0] != '\0')
                [known addObject:[NSString stringWithUTF8String:g->authority]];
        }
        [known addObject:@"SESSION"];
    }
    return ([emitter isKindOfClass:[NSString class]] && [known containsObject:emitter]) ? YES : NO;
}

/* S3(e) (amend-provenance §7.5-§7.6 G4-T): capabilities whose owners write durable state on other threads (runtime, debugger,
 * build, command and terminal threads).  Static backstop of the generated ASYNC_WRITER_CAPABILITIES list: every capability
 * requiring one of these task-contract intents. */
static BOOL PCTXAsyncWriterCapability(NSString *capability)
{
    static const char *const intents[] = { "build", "command", "debug", "launch", "observe_runtime", "run_tests", "terminate", NULL };
    const char *c = ([capability isKindOfClass:[NSString class]] ? [capability UTF8String] : NULL);
    int i;
    if (c == NULL) return NO;
    for (i = 0; intents[i] != NULL; i++) if (PCCanonicalCapabilityRequiresIntent(c, intents[i])) return YES;
    return NO;
}

/* S3(f) (provenance A.4.5, amend-provenance §7.6 DECLARED_EMITTERS): codes whose emitters write before refusing. */
static BOOL PCTXDeclaredEmitterCode(NSString *code)
{
    if (![code isKindOfClass:[NSString class]]) return YES;
    return ([code hasPrefix:@"BLOCKED_PREFLIGHT_"] || [code hasPrefix:@"INCONCLUSIVE_PREFLIGHT_"] ||
            [code isEqualToString:@"SOURCE_DEFECT"] || [code isEqualToString:@"COMPILER_INCOMPATIBILITY"] ||
            [code isEqualToString:@"MISSING_PROVIDER"] || [code isEqualToString:@"MODEL_IMPLEMENTATION_ERROR"]) ? YES : NO;
}

static BOOL PCTXTrueOrMalformedFlag(id value)
{
    if (value==nil) return NO;
    if (![value isKindOfClass:[NSNumber class]] || !([value doubleValue]==0.0 || [value doubleValue]==1.0)) return YES;
    return [value boolValue];
}

static unsigned long PCTXUnsignedLong(id value, unsigned long fallback)
{
    return ([value isKindOfClass:[NSNumber class]] ? [(NSNumber *)value unsignedLongValue] : fallback);
}

static NSString *PCTXFailingFact(const char *code)
{
    if (code == NULL) return @"";
    if (strcmp(code, "REFUSAL_NOT_MODEL_ATTRIBUTED") == 0 || strcmp(code, "REFUSAL_PROVENANCE_MISSING") == 0) return @"S1";
    if (strcmp(code, "REFUSAL_ADMISSION_UNCERTAIN") == 0) return @"S2";
    if (strcmp(code, "REFUSAL_MUTATION_UNCERTAIN") == 0) return @"S3";
    return @"S4";
}

/* G5C16 D2 (provenance A.4.4 as amended by amend-provenance §3.3, §7.4 and amend-final M3.4): the ONE evaluation of S1-S4 for both
 * routes (the journaled route calls it through the class method below).  `journal` = {present, seq, closed, aborted,
 * owner_count, syncs_unlabelled_owner, overflow, host_count, syncs_unlabelled_host}; `before` / `after` / `depthAfter` the
 * call's pc_mj_last_seq() / pc_mj_depth() bracket (haveBracket NO = absent: fail closed). */
static const char *PCTXEvaluateD2(NSDictionary *result, NSString *code, NSString *capability, pc_rr_verdict verdict, BOOL admitted,
                                  NSDictionary *journal, BOOL haveBracket, unsigned long before, unsigned long after,
                                  unsigned long depthAfter, const char **subReason)
{
    pc_rr_d2_facts f;
    id ok = [result objectForKey:@"ok"];
    NSDictionary *commit = ([[result objectForKey:@"scientific_commit"] isKindOfClass:[NSDictionary class]]
        ? [result objectForKey:@"scientific_commit"] : nil);
    NSString *outcome = [result objectForKey:@"outcome_class"];
    NSString *outcomeCamel = [result objectForKey:@"outcomeClass"];
    NSString *invariant = [result objectForKey:@"invariant"];
    id hostFacts = [result objectForKey:@"host_facts"];
    id records = [result objectForKey:@"mutation_records"];
    unsigned long seq=0UL, closed=0UL, aborted=0UL, overflow=0UL, unwound=0UL, ownerCount=0UL, unlabelled=0UL;
    BOOL journalValid=(PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) &&
        PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&closed) && closed==1UL &&
        PCRefusalJournalUnsigned([journal objectForKey:@"aborted"],&aborted) && aborted==0UL &&
        PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) && overflow==0UL &&
        PCRefusalJournalUnsigned([journal objectForKey:@"levels_unwound"],&unwound) && unwound==0UL &&
        PCRefusalJournalUnsigned([journal objectForKey:@"owner_count"],&ownerCount) &&
        PCRefusalJournalUnsigned([journal objectForKey:@"syncs_unlabelled_owner"],&unlabelled) &&
        !PCTXMutationContradicted(result,journal,YES,NULL));
    memset(&f, 0, sizeof(f));
    f.ok_is_false_bool = ([ok isKindOfClass:[NSNumber class]] && ![ok boolValue]) ? 1 : 0;
    f.code = [code UTF8String];
    f.provenance = PCRefusalProvenanceOf(result);
    f.disposition = PCRefusalDispositionOf(result);
    f.mutation = PCRefusalMutationOf(result);
    f.invariant = ([invariant isKindOfClass:[NSString class]] ? [invariant UTF8String] : NULL);
    f.host_facts_empty = ([hostFacts isKindOfClass:[NSDictionary class]] && [(NSDictionary *)hostFacts count] == 0U) ? 1 : 0;
    f.emitter_known = PCTXKnownEmitter([result objectForKey:@"emitter"]) ? 1 : 0;
    f.rewrapped = ([outcome isEqual:@"HOST_INCONSISTENCY"] || [outcomeCamel isEqual:@"HOST_INCONSISTENCY"] ||
                   [result objectForKey:@"binary_lab_tool_execution_succeeded"] != nil) ? 1 : 0;
    f.admitted = admitted ? 1 : 0;
    f.mutation_records_empty = ([records isKindOfClass:[NSArray class]] && [(NSArray *)records count] == 0U) ? 1 : 0;
    f.truth_keys_mutated = (PCRefusalHasPartialCommitFlags(result,NULL) ||
                            PCTXTrueOrMalformedFlag([result objectForKey:@"reconciliation_required"]) ||
                            PCTXTrueOrMalformedFlag([result objectForKey:@"workspace_mutated"])) ? 1 : 0;
    f.scientific_commit_present = (commit != nil) ? 1 : 0;
    f.committed = (![[commit objectForKey:@"committed"] isKindOfClass:[NSNumber class]] ||
                   PCTXTrueOrMalformedFlag([commit objectForKey:@"committed"])) ? 1 : 0;
    f.record_ids_empty = ([[commit objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] &&
                          [(NSArray *)[commit objectForKey:@"record_ids"] count] == 0U) ? 1 : 0;
    f.owner_receipt_failed = PCTXTrueOrMalformedFlag([commit objectForKey:@"owner_receipt_failed"]) ? 1 : 0;
    f.authority_read_failure = ([commit objectForKey:@"authority_read_failure"] != nil) ? 1 : 0;
    f.journal_present = (journal != nil && seq != 0UL) ? 1 : 0;
    f.journal_closed = journalValid ? 1 : 0;
    f.journal_aborted = journalValid ? 0 : 1;
    f.journal_this_call = (journalValid && haveBracket && before < seq && seq == after) ? 1 : 0;
    f.scope_depth_after = (haveBracket && depthAfter==0UL ? 0 : 1);
    f.owner_count = ownerCount;
    f.syncs_unlabelled_owner = unlabelled;
    f.overflow = journalValid ? 0 : 1;
    f.async_writer = PCTXAsyncWriterCapability(capability) ? 1 : 0;
    f.declared_emitter = PCTXDeclaredEmitterCode(code) ? 1 : 0;
    f.verdict = verdict;
    return pc_rr_d2_evaluate(&f, subReason);
}

/* The REGISTRY_GAP record (provenance A.4.4; amend-provenance §3.3 emitter_disposition; §7.4 host_cache_writes). */
static NSMutableDictionary *PCTXRegistryGapRecord(NSDictionary *result, NSString *code, NSString *capability, NSString *gap,
                                                  NSString *route, NSString *transactionID, int step, NSDictionary *arguments,
                                                  NSDictionary *journal, NSDictionary *context)
{
    const PCCanonicalGuardAuthorityRow *g = ([code isKindOfClass:[NSString class]] ? PCCanonicalGuardAuthorityLookup([code UTF8String]) : NULL);
    NSDictionary *row = [NSDictionary dictionary];
    id turn = [context objectForKey:@"turn"];
    id callID = [context objectForKey:@"call_id"];
    id fingerprint = [context objectForKey:@"source_tree_fingerprint"];
    if (g != NULL)
        row = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:g->disposition], @"disposition",
            [NSNumber numberWithInt:g->precondition_advertised], @"advertised",
            [NSString stringWithUTF8String:(g->refusing_csv != NULL ? g->refusing_csv : "")], @"refusing_csv", nil];
    if (![turn isKindOfClass:[NSNumber class]]) turn = [NSNumber numberWithInt:-1];
    if (![callID isKindOfClass:[NSString class]]) callID = @"";
    if (![fingerprint isKindOfClass:[NSString class]] || [(NSString *)fingerprint length] == 0U)
        fingerprint = @PC_SOURCE_TREE_FINGERPRINT;
    return [NSMutableDictionary dictionaryWithObjectsAndKeys:
        @"REGISTRY_GAP", @"kind",
        (gap != nil ? gap : @""), @"gap",
        (code != nil ? code : @""), @"code",
        (capability != nil ? capability : @""), @"capability",
        ([[result objectForKey:@"emitter"] isKindOfClass:[NSString class]] ? [result objectForKey:@"emitter"] : @""), @"emitter",
        ([[result objectForKey:@"provenance"] isKindOfClass:[NSString class]] ? [result objectForKey:@"provenance"] : @""), @"provenance",
        [NSNumber numberWithInt:PCRefusalDispositionOf(result)], @"emitter_disposition",
        route, @"route",
        (transactionID != nil ? transactionID : @""), @"transaction_id",
        [NSNumber numberWithInt:step], @"step",
        turn, @"turn",
        callID, @"call_id",
        PCTXSHA256Hex([PCTransactionAdapter canonicalStringForValue:([arguments isKindOfClass:[NSDictionary class]] ? arguments : [NSDictionary dictionary])]),
            @"argument_fingerprint",
        row, @"registry_row",
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithUnsignedLong:PCTXUnsignedLong([journal objectForKey:@"host_count"], 0UL)], @"host_count",
            [NSNumber numberWithUnsignedLong:PCTXUnsignedLong([journal objectForKey:@"syncs_unlabelled_host"], 0UL)], @"syncs_unlabelled_host",
            ([[journal objectForKey:@"host_entries"] isKindOfClass:[NSArray class]] ? [journal objectForKey:@"host_entries"] : [NSArray array]), @"host_entries",
            nil], @"host_cache_writes",
        fingerprint, @"source_tree_fingerprint",
        turn, @"first_seen_turn",
        [NSNumber numberWithInt:1], @"occurrence_count",
        nil];
}

static NSString *PCTXJSON(id value)
{
    return [PCTransactionAdapter canonicalStringForValue:(value != nil ? value : [NSDictionary dictionary])];
}

/* A declared host failure of the direct route (out->kind HOST_FAILURE); `facts` become the envelope host_facts. */
static void PCTXHostFailure(pc_tx_direct_outcome *out, NSString *code, NSString *invariant, NSDictionary *facts)
{
    pc_rr_release(out);
    memset(out, 0, sizeof(*out));
    out->kind = PC_TX_DIRECT_HOST_FAILURE;
    PCTXCopyName(out->failure_code, sizeof(out->failure_code), code);
    PCTXCopyName(out->code, sizeof(out->code), code);
    out->provenance = PC_PROV_HOST;
    out->declared_disposition = PC_DISP_HOST_INTERNAL;
    out->mutation = PC_MUT_NONE;
    PCTXCopyName(out->invariant, sizeof(out->invariant), ([invariant length] > 0U ? invariant : code));
    {
        const char *u = [PCTXJSON(facts) UTF8String];
        out->host_facts = strdup(u != NULL ? u : "{}");
    }
}

/* The emitter's declaration as the router's input. */
static void PCTXDeclaration(NSDictionary *result, pc_rr_declaration *decl, NSString **hostFactsJSON)
{
    id invariant = [result objectForKey:@"invariant"];
    *hostFactsJSON = PCTXJSON([[result objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"host_facts"] : nil);
    memset(decl, 0, sizeof(*decl));
    decl->provenance = PCRefusalProvenanceOf(result);
    decl->disposition = PCRefusalDispositionOf(result);
    decl->mutation = PCRefusalMutationOf(result);
    decl->invariant = ([invariant isKindOfClass:[NSString class]] ? [(NSString *)invariant UTF8String] : "NONE");
    decl->host_facts = [*hostFactsJSON UTF8String];
}

/* G5C16 D2: the shared evaluator and record for the journaled route (PCInvestigationIntentLayer).  Same rules, one code. */
+ (NSString *)registryGapHostDefectForResult:(NSDictionary *)result code:(NSString *)code capability:(NSString *)capability
                                     verdict:(int)verdict admitted:(BOOL)admitted journal:(NSDictionary *)journal
                                 haveBracket:(BOOL)haveBracket before:(unsigned long)before after:(unsigned long)after
                                  depthAfter:(unsigned long)depthAfter subReason:(NSString **)subReason
{
    const char *sub = "";
    const char *defect = PCTXEvaluateD2(result, code, capability, (pc_rr_verdict)verdict, admitted, journal, haveBracket,
                                        before, after, depthAfter, &sub);
    if (subReason != NULL) *subReason = (sub != NULL ? [NSString stringWithUTF8String:sub] : @"");
    return (defect != NULL ? [NSString stringWithUTF8String:defect] : nil);
}

+ (NSMutableDictionary *)registryGapRecordForResult:(NSDictionary *)result code:(NSString *)code capability:(NSString *)capability
                                                gap:(NSString *)gap route:(NSString *)route transaction:(NSString *)transactionID
                                               step:(int)step arguments:(NSDictionary *)arguments journal:(NSDictionary *)journal
                                            context:(NSDictionary *)context
{
    return PCTXRegistryGapRecord(result, code, capability, gap, route, transactionID, step, arguments, journal, context);
}

- (void)setNumericIssues:(NSDictionary *)issues
{
    [_numericIssues release];
    _numericIssues=([issues isKindOfClass:[NSDictionary class]] ? [issues copy] : nil);
}

- (void)setCurrentCallContext:(NSDictionary *)context
{
    [_callContext release];
    _callContext = ([context isKindOfClass:[NSDictionary class]] ? [context copy] : nil);
}

- (NSDictionary *)currentCallContext { return (_callContext != nil ? _callContext : [NSDictionary dictionary]); }

- (NSArray *)drainHostDiagnostics
{
    NSArray *drained = [NSArray arrayWithArray:(_hostDiagnostics != nil ? _hostDiagnostics : [NSArray array])];
    [_hostDiagnostics removeAllObjects];
    return drained;
}

- (void)noteHostDiagnostic:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return;
    if (_hostDiagnostics == nil) _hostDiagnostics = [[NSMutableArray alloc] init];
    [_hostDiagnostics addObject:record];
}

/* A.4.3 addition (amend-provenance §7.4): the journal of THIS call contradicts the declared mutation.  NO = consistent. */
/* Rev5 closure (Haiku W1-25-005): "a record id is a path component of its record": the id must BE a component of the owner path, or
 * the stem of one ("EVD-1" names ".../EVD-1" and ".../EVD-1.plist"), never a substring of a longer one ("EVD-1" is not "EVD-10"). */
BOOL PCTXPathNamesRecord(NSString *path, NSString *recordName)
{
    NSUInteger plen = [path length], rlen = [recordName length], from = 0U;
    if (rlen == 0U) return NO;
    while (from < plen) {
        NSRange hit = [path rangeOfString:recordName options:0 range:NSMakeRange(from, plen - from)];
        NSUInteger end;
        if (hit.location == NSNotFound) return NO;
        end = hit.location + hit.length;
        if ((hit.location == 0U || [path characterAtIndex:hit.location - 1U] == '/') &&
            (end == plen || [path characterAtIndex:end] == '/' || [path characterAtIndex:end] == '.')) return YES;
        from = hit.location + 1U;
    }
    return NO;
}

BOOL PCTXMutationContradicted(NSDictionary *result, NSDictionary *journal, BOOL thisCall, NSArray **unlisted)   /* RC584 WO-03: external linkage (declared in the header) so the negative control can call the real check; no logic change */
{
    int mutation = PCRefusalMutationOf(result);
    NSArray *entries = ([[journal objectForKey:@"owner_entries"] isKindOfClass:[NSArray class]] ? [journal objectForKey:@"owner_entries"] : nil);
    NSArray *records = ([[result objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]] ? [result objectForKey:@"mutation_records"] : nil);
    NSMutableArray *missing = [NSMutableArray array];
    NSEnumerator *e;
    NSDictionary *entry;
    if (unlisted != NULL) *unlisted = missing;
    if (!thisCall || journal == nil) return NO;
    unsigned long ownerCount=0UL, unlabelled=0UL, overflow=0UL;
    if (!PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) || overflow!=0UL || entries==nil ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"owner_count"],&ownerCount) ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"syncs_unlabelled_owner"],&unlabelled) || ownerCount!=(unsigned long)[entries count]) return YES;
    if (mutation == PC_MUT_NONE)
        return (PCTXUnsignedLong([journal objectForKey:@"owner_count"], 0UL) > 0UL ||
                PCTXUnsignedLong([journal objectForKey:@"syncs_unlabelled_owner"], 0UL) > 0UL) ? YES : NO;
    if (mutation != PC_MUT_DECLARED && mutation != PC_MUT_ROLLED_BACK) return NO;
    if (PCTXUnsignedLong([journal objectForKey:@"syncs_unlabelled_owner"], 0UL)>0UL) return YES;
    /* every owner entry's path must name one of the declared record ids (a record id is a path component of its record) */
    e = [entries objectEnumerator];
    while ((entry = [e nextObject]) != nil) {
        NSString *path = ([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"path"] : nil);
        NSEnumerator *re = [records objectEnumerator];
        id record;
        BOOL listed = NO;
        if (![path isKindOfClass:[NSString class]] || [path length]==0U) { [missing addObject:@"<unattributed owner write>"]; continue; }
        while (!listed && (record = [re nextObject]) != nil)
            if ([record isKindOfClass:[NSString class]] && [(NSString *)record length] > 0U) {
                /* A ledger owner may declare the exact durable file path.
                 * Never treat a path prefix as proof that another file was
                 * declared. Ordinary non-path receipt ids retain the original
                 * journal-component matching rule. */
                NSString *recordName = (NSString *)record;
                if ([recordName hasPrefix:@"/"] ? [path isEqualToString:recordName]
                    : PCTXPathNamesRecord(path, recordName)) listed = YES;
            }
        if (!listed) [missing addObject:path];
    }
    return ([missing count] > 0U) ? YES : NO;
}

/* R2 review fix (WO-12, I-12.1 on the direct route): a direct capability's model-input refusal carries the owner's field channel
 * (PCRefusalWithDeficiency) into the ONE envelope's deficiencies, as PCIILCarryRefusalDeficiencies does for a journaled step; the raw
 * owner key is then not carried beside the envelope (one channel).  Bounded by PC_TX_MAX_DEF; code, provenance, disposition and message
 * are untouched. */
static void PCTXCarryOwnerDeficiencies(pc_tx_envelope *env, NSDictionary *result)
{
    NSArray *list = PCRefusalDeficienciesOf(result);
    NSUInteger i;
    if (env == NULL || env->ok || env->provenance != PC_PROV_MODEL_INPUT || env->outcome == PC_TX_OUT_HOST_INCONSISTENCY) return;
    for (i = 0U; i < [list count] && env->deficiency_count < PC_TX_MAX_DEF; i++) {
        NSDictionary *d = [list objectAtIndex:i];
        NSString *kind = ([d isKindOfClass:[NSDictionary class]] ? [d objectForKey:@"kind"] : nil);
        pc_tx_deficiency *out;
        if (![kind isKindOfClass:[NSString class]] || ![[d objectForKey:@"field"] isKindOfClass:[NSString class]] ||
            [(NSString *)[d objectForKey:@"field"] length] == 0U) continue;
        out = &env->deficiencies[env->deficiency_count++];
        memset(out, 0, sizeof(*out));
        out->kind = ([kind isEqualToString:@"MISSING"] ? PC_TX_DEF_MISSING : [kind isEqualToString:@"TYPE"] ? PC_TX_DEF_TYPE :
                     [kind isEqualToString:@"ENUM"] ? PC_TX_DEF_ENUM : [kind isEqualToString:@"CONFLICT"] ? PC_TX_DEF_CONFLICT : PC_TX_DEF_RANGE);
        PCTXCopyName(out->field, sizeof(out->field), [d objectForKey:@"field"]);
        PCTXCopyName(out->expected, sizeof(out->expected), [d objectForKey:@"expected"]);
        PCTXCopyName(out->allowed, sizeof(out->allowed), [d objectForKey:@"allowed"]);
    }
}

/* Carry only the existing independently measured test epoch through a
 * refusal. The owner's process/capture outcome remains unchanged. */
static NSDictionary *PCTXTestEpochProjection(id source)
{
    NSMutableDictionary *epoch=[NSMutableDictionary dictionary];
    NSArray *prefixes=[NSArray arrayWithObjects:@"workspace_change",@"workspace_source_change",nil];
    if (![source isKindOfClass:[NSDictionary class]]) return nil;
    for (NSString *prefix in prefixes) {
        NSString *assessmentKey=[prefix stringByAppendingString:@"_assessment"];
        NSString *observedKey=([prefix isEqual:@"workspace_change"] ? @"workspace_changes_observed" : @"workspace_source_changes_observed");
        NSString *countKey=([prefix isEqual:@"workspace_change"] ? @"workspace_changed_path_count" : @"workspace_source_changed_path_count");
        NSString *pathsKey=([prefix isEqual:@"workspace_change"] ? @"workspace_changed_paths" : @"workspace_source_changed_paths");
        id assessment=[source objectForKey:assessmentKey], observed=[source objectForKey:observedKey], count=[source objectForKey:countKey], paths=[source objectForKey:pathsKey];
        if (![assessment isEqual:@"ASSESSED"] && ![assessment isEqual:@"NOT_ASSESSED"]) return nil;
        [epoch setObject:assessment forKey:assessmentKey];
        if ([assessment isEqual:@"ASSESSED"]) {
            if (![observed isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)observed)!=CFBooleanGetTypeID() ||
                ![count isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)count)==CFBooleanGetTypeID() ||
                CFNumberIsFloatType((CFNumberRef)count) || [count longLongValue]<0 || [count unsignedLongLongValue]>100000ULL ||
                ![paths isKindOfClass:[NSArray class]] || [paths count]!=(NSUInteger)MIN([count unsignedLongLongValue],100ULL) ||
                [observed boolValue]!=([count unsignedLongLongValue]>0ULL)) return nil;
            for (id path in paths) if (![path isKindOfClass:[NSString class]] || [path length]>4096U) return nil;
            [epoch setObject:observed forKey:observedKey]; [epoch setObject:count forKey:countKey]; [epoch setObject:paths forKey:pathsKey];
        }
    }
    if ([[source objectForKey:@"workspace_source_change_rule"] isEqual:@"TRACKED_BUILD_INPUTS_V1"])
        [epoch setObject:[source objectForKey:@"workspace_source_change_rule"] forKey:@"workspace_source_change_rule"];
    return epoch;
}

- (NSDictionary *)envelopeForDirectCapability:(NSString *)capability
                                    arguments:(NSDictionary *)arguments
                                       result:(NSDictionary *)result
                                      context:(NSDictionary *)context
{
    pc_tx_engine *e = (pc_tx_engine *)_engine;
    const PCCanonicalCapabilityAuthorityRow *row;
    const pc_tx_capability *registered;
    pc_tx_direct_outcome *out;
    pc_tx_envelope *env;
    NSMutableDictionary *merged, *callContext;
    NSDictionary *rendered, *journal = nil, *commit;
    id rawJournal=nil;
    NSString *code;
    NSString *finishName;
    NSString *canonicalTarget = @"";
    BOOL canonicalTargetKnown = NO;
    NSString *unknownIdentity = nil;
    BOOL ok, validNegative=NO, commandNegative=NO, targetBuild=NO, thisCall = NO, haveBracket;
    unsigned long before = 0UL, after = 0UL, depthAfter = 0UL;

    /* the call context: the Session's per-call context (-setCurrentCallContext:) overridden by this crossing's own */
    callContext = [NSMutableDictionary dictionaryWithDictionary:[self currentCallContext]];
    if ([context isKindOfClass:[NSDictionary class]]) [callContext addEntriesFromDictionary:context];
    if (![capability isKindOfClass:[NSString class]]) capability = @"$UNKNOWN_CAPABILITY";
    if (e == NULL)
        return PCTXEngineUnavailable(capability, @"The lineage transaction engine is not open; the call result was not admitted.");
    row = PCCanonicalCapabilityAuthorityLookup([capability UTF8String]);
    canonicalTargetKnown = (row != NULL && row->canonical_target_argument != NULL && row->canonical_target_argument[0] == '\0');
    registered = pc_tx_find_capability(e, [capability UTF8String]);
    /* A registered TRANSACTION capability's APPLIED result always arrives with the engine's crossing token (it never reaches
     * this boundary).  G5C15 R1d: a FAILED result of such a capability that arrives here is a refusal raised BEFORE its
     * transaction was invoked (the Session gateway) and crosses the same declared boundary as every other refusal. */
    if ([result isKindOfClass:[NSDictionary class]] && registered != NULL && !registered->direct &&
        [[result objectForKey:@"ok"] boolValue])
        return result;

    out = (pc_tx_direct_outcome *)calloc(1, sizeof(pc_tx_direct_outcome));
    env = (pc_tx_envelope *)calloc(1, sizeof(pc_tx_envelope));
    if (out == NULL || env == NULL) { free(out); free(env); return PCTXOutOfMemory(capability); }
    finishName = capability;

    if (![result isKindOfClass:[NSDictionary class]]) {
        /* G5C16 amend-contract §1.4: the non-dictionary guard's failure is HOST, never a raw pass-through */
        PCTXHostFailure(out, @"KERNEL_FAILURE_WITHOUT_CODE", @"CAPABILITY_RESULT_IS_DICTIONARY",
            [NSDictionary dictionaryWithObjectsAndKeys:capability, @"capability",
                (result != nil ? NSStringFromClass([result class]) : @"nil"), @"result_class", nil]);
        result = [NSDictionary dictionary];
        goto finish;
    }

    /* the call's own mutation journal (RD-14 S3(d)): scientific_commit.mutation_journal plus the dispatch bracket */
    commit = ([[result objectForKey:@"scientific_commit"] isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"scientific_commit"] : nil);
    rawJournal=[commit objectForKey:@"mutation_journal"];
    journal = ([rawJournal isKindOfClass:[NSDictionary class]] ? rawJournal : nil);
    haveBracket = (PCRefusalJournalUnsigned([callContext objectForKey:@"journal_seq_before"],&before) &&
                   PCRefusalJournalUnsigned([callContext objectForKey:@"journal_seq_after"],&after) &&
                   PCRefusalJournalUnsigned([callContext objectForKey:@"journal_depth_after"],&depthAfter));
    if (haveBracket && journal!=nil) {
        unsigned long closed=0UL, aborted=0UL, seq=0UL, overflow=0UL, unwound=0UL;
        thisCall=(PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&closed) && closed==1UL &&
                  PCRefusalJournalUnsigned([journal objectForKey:@"aborted"],&aborted) && aborted==0UL &&
                  PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) && overflow==0UL &&
                  PCRefusalJournalUnsigned([journal objectForKey:@"levels_unwound"],&unwound) && unwound==0UL &&
                  PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) && before<seq && seq==after && depthAfter==0UL);
    }
    ok = [[result objectForKey:@"ok"] boolValue];
    code = PCTXStructuredCode(result);
    validNegative=PCTXCompletedNegativeTest(capability,result,callContext);
    commandNegative=PCTXCompletedNegativeCommand(capability,result,callContext);
    targetBuild=PCTXCompletedTestTargetBuild(capability,result,callContext);

    if (row == NULL) {
        /* G5C16 R2 (amend-contract §1.4): a name with no authority row */
        if (!ok && code != nil &&
            ([code isEqualToString:@"CAPABILITY_NOT_ADVERTISED"] || [code isEqualToString:@"TOOL_EXPLICITLY_PROHIBITED_BY_USER"]) &&
            PCRefusalProvenanceOf(result) == PC_PROV_MODEL_CHOICE && PCRefusalMutationOf(result) == PC_MUT_NONE) {
            NSDictionary *denial;
            const char *u;
            unknownIdentity = PCUnknownCapabilityIdentity(capability);
            denial = [NSDictionary dictionaryWithObjectsAndKeys:
                ([code isEqualToString:@"CAPABILITY_NOT_ADVERTISED"] ? @"OFFERED_SET" : @"USER_PROHIBITION"), @"gateway",
                unknownIdentity, @"requested_name_identity",
                [NSNumber numberWithUnsignedInt:(unsigned int)[capability length]], @"requested_name_utf16_length",
                [NSNumber numberWithUnsignedLong:pc_tx_offer_revision(e)], @"offer_revision", nil];
            out->kind = PC_TX_DIRECT_REFUSED;
            out->disposition = PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY;
            PCTXCopyName(out->code, sizeof(out->code), code);
            out->provenance = PC_PROV_MODEL_CHOICE;
            out->declared_disposition = PC_DISP_CAPABILITY_ADMISSIBILITY;
            out->mutation = PC_MUT_NONE;
            PCTXCopyName(out->invariant, sizeof(out->invariant), @"NONE");
            out->host_facts = strdup("{}");
            u = [PCTXJSON(denial) UTF8String];
            out->denial_facts = strdup(u != NULL ? u : "{}");
            canonicalTarget = unknownIdentity; canonicalTargetKnown = YES;
            finishName = @"$UNKNOWN_CAPABILITY";
        } else {
            /* the gateway admits only offered names, and every offered name has a row (+validateCanonicalRecords) */
            PCTXHostFailure(out, @"CAPABILITY_ROW_MISSING_FOR_ADMITTED_CALL", @"CAPABILITY_ROW_MISSING_FOR_ADMITTED_CALL",
                [NSDictionary dictionaryWithObjectsAndKeys:capability, @"capability", (code != nil ? code : @""), @"code",
                    [NSNumber numberWithBool:ok], @"ok", nil]);
        }
        goto finish;
    }

    if (row->canonical_target_argument != NULL && row->canonical_target_argument[0] != '\0' &&
        [arguments isKindOfClass:[NSDictionary class]]) {
        id targetValue = [arguments objectForKey:PCTXString(row->canonical_target_argument)];
        if (targetValue != nil) {
            if ([targetValue isKindOfClass:[NSString class]]) canonicalTarget = (NSString *)targetValue;
            else canonicalTarget = [PCTransactionAdapter canonicalStringForValue:targetValue];
            canonicalTargetKnown = (canonicalTarget != nil);
        }
    }

    if (ok || validNegative || commandNegative || targetBuild) {
        NSString *blob, *hostFailure = nil;
        out->kind = PC_TX_DIRECT_APPLIED;
        blob = [PCTransactionAdapter canonicalStringForValue:([result objectForKey:@"result"] != nil
                    ? [result objectForKey:@"result"] : [NSDictionary dictionary])];
        out->result = strdup([blob UTF8String] != NULL ? [blob UTF8String] : "{}");
        if (!PCTXCopyOwnerScientificCommit(result, (row->effect_class == PCLC_EFFECT_SCIENTIFIC_MUTATION), out, &hostFailure) ||
            !PCTXCopyOwnerDependencies(result, out, &hostFailure)) {
            free(out->result);
            out->result = NULL;
            /* a producer defect of the owner's result declaration (C01 L10): HOST, never admitted */
            PCTXHostFailure(out, hostFailure, hostFailure,
                [NSDictionary dictionaryWithObjectsAndKeys:capability, @"capability", @"OWNER_RESULT_DECLARATION", @"stage", nil]);
            /* Rev5 txn H-01: the owner returned ok, so its effect may be durable; NONE would be false (PC_MUT_UNKNOWN, as RC578 A2) */
            if (row->journal_effect != PCCAP_JOURNAL_READ_ONLY) out->mutation = PC_MUT_UNKNOWN;
        }
        goto finish;
    }

    /* ---- a refusal: classified by the EMITTER's declaration (provenance A.4.1) ---- */
    if (code == nil) {
        /* a failure without a structured code is a producer defect (C01 L10); never guessed into a class */
        PCTXHostFailure(out, @"KERNEL_FAILURE_WITHOUT_CODE", @"KERNEL_FAILURE_WITHOUT_CODE",
            [NSDictionary dictionaryWithObjectsAndKeys:capability, @"capability", nil]);
        goto finish;
    }
    {
        NSString *incomplete = nil, *hostFactsJSON = nil;
        pc_rr_declaration decl;
        pc_rr_verdict verdict, partialVerdict;
        int provenance;
        BOOL partialFlags, flagsValid=YES;
        if (!PCRefusalDeclarationIsComplete(result, &incomplete)) {
            PCTXHostFailure(out, @"REFUSAL_PROVENANCE_MISSING", @"REFUSAL_PROVENANCE_MISSING",
                [NSDictionary dictionaryWithObjectsAndKeys:code, @"code", capability, @"capability",
                    (incomplete != nil ? incomplete : @""), @"missing_field",
                    ([[result objectForKey:@"emitter"] isKindOfClass:[NSString class]] ? [result objectForKey:@"emitter"] : @""), @"emitter",
                    @"S1", @"failing_fact", nil]);
            goto finish;
        }
        provenance = PCRefusalProvenanceOf(result);
        partialFlags=PCRefusalHasPartialCommitFlags(result,&flagsValid);
        partialVerdict=pc_rr_partial_verdict(flagsValid,partialFlags,provenance);
        if (partialVerdict==PC_RR_DECLARATION_MISSING) {
            PCTXHostFailure(out,@"REFUSAL_PROVENANCE_MISSING",@"REFUSAL_PROVENANCE_MISSING",
                [NSDictionary dictionaryWithObjectsAndKeys:code,@"code",capability,@"capability",@"partial_commit or authority_committed",@"missing_field",nil]);
            out->mutation=PC_MUT_UNKNOWN;
            goto finish;
        }
        /* provenance A.1: a partial or authority commit is always HOST; any other provenance with either flag contradicts */
        if (partialVerdict==PC_RR_CONTRADICTION) {
            PCTXHostFailure(out, @"REFUSAL_CLASS_CONTRADICTION", @"REFUSAL_CLASS_CONTRADICTION",
                [NSDictionary dictionaryWithObjectsAndKeys:code, @"code", capability, @"capability",
                    [result objectForKey:@"emitter"], @"emitter", [result objectForKey:@"provenance"], @"emitter_provenance",
                    [result objectForKey:@"disposition"], @"emitter_disposition", @"PARTIAL_COMMIT_NOT_HOST", @"stage", nil]);
            out->mutation = PC_MUT_UNKNOWN;   /* the emitter declared a partial or authority commit: NONE would be false */
            goto finish;
        }
        if (provenance==PC_PROV_HOST && partialFlags && PCRefusalMutationOf(result)!=PC_MUT_DECLARED) {
            PCTXHostFailure(out,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:code,@"code",capability,@"capability",@"PARTIAL_COMMIT_NOT_DECLARED",@"stage",nil]);
            out->mutation=PC_MUT_UNKNOWN;
            goto finish;
        }
        PCTXDeclaration(result, &decl, &hostFactsJSON);
        verdict = pc_rr_route_direct_declared([capability UTF8String], [code UTF8String], NULL,
                                              [PCTXFactsOfResult(result) UTF8String], &decl, out);
        if ((verdict==PC_RR_HOST_DECLARED || verdict==PC_RR_ROUTED) && rawJournal!=nil && decl.mutation!=PC_MUT_UNKNOWN) {
            NSArray *unlisted=nil;
            if (!thisCall || [[journal objectForKey:@"overflow"] boolValue] || PCTXMutationContradicted(result,journal,YES,&unlisted)) {
                PCTXHostFailure(out,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                    [NSDictionary dictionaryWithObjectsAndKeys:code,@"code",capability,@"capability",
                        (unlisted!=nil?unlisted:[NSArray array]),@"unlisted_paths",nil]);
                out->mutation=PC_MUT_UNKNOWN;
                goto finish;
            }
        }
        if (verdict == PC_RR_HOST_DECLARED) {
            /* A partial owner may have written scientific records before reporting HOST. Its scoped declaration
             * reports those new effects; it does not turn the incomplete operation into a successful call. */
            if ([result objectForKey:@"scientific_commit"]!=nil) {
                NSString *effectFailure=nil;
                id raw=[result objectForKey:@"scientific_commit"];
                id marked=([raw isKindOfClass:[NSDictionary class]]?[raw objectForKey:@"committed"]:nil);
                id ids=([raw isKindOfClass:[NSDictionary class]]?[raw objectForKey:@"record_ids"]:nil);
                if (([marked isKindOfClass:[NSNumber class]] && ![marked boolValue] && [ids isKindOfClass:[NSArray class]] && [ids count]>0U) ||
                    !PCTXCopyOwnerScientificCommit(result,0,out,&effectFailure)) {
                    PCTXHostFailure(out,(effectFailure!=nil?effectFailure:@"SCIENTIFIC_COMMIT_DECLARATION_INVALID"),@"SCIENTIFIC_COMMIT_DECLARATION_VALID",nil);
                    out->mutation=PC_MUT_UNKNOWN;
                } else if (out->committed && out->mutation!=PC_MUT_DECLARED && out->mutation!=PC_MUT_UNKNOWN) {
                    out->mutation=PC_MUT_UNKNOWN;
                }
            }
            goto finish;
        }
        if (verdict == PC_RR_ROUTED) goto finish;
        if (verdict == PC_RR_DECLARATION_MISSING) {
            PCTXHostFailure(out, @"REFUSAL_PROVENANCE_MISSING", @"REFUSAL_PROVENANCE_MISSING",
                [NSDictionary dictionaryWithObjectsAndKeys:code, @"code", capability, @"capability", @"S1", @"failing_fact", nil]);
            goto finish;
        }
        if (verdict == PC_RR_CONTRADICTION || verdict == PC_RR_SATISFIER_UNRESOLVED) {
            /* A.4.3 (amend-provenance §3.3): the registry verifies and never reclassifies */
            const PCCanonicalGuardAuthorityRow *g = PCCanonicalGuardAuthorityLookup([code UTF8String]);
            PCTXHostFailure(out, @"REFUSAL_CLASS_CONTRADICTION", @"REFUSAL_CLASS_CONTRADICTION",
                [NSDictionary dictionaryWithObjectsAndKeys:code, @"code", capability, @"capability",
                    [result objectForKey:@"emitter"], @"emitter", [result objectForKey:@"provenance"], @"emitter_provenance",
                    [result objectForKey:@"disposition"], @"emitter_disposition",
                    [NSNumber numberWithInt:(g != NULL ? g->disposition : 0)], @"registry_disposition",
                    (verdict == PC_RR_SATISFIER_UNRESOLVED ? @"SATISFIER_UNRESOLVED" : @"DISPOSITION_MISMATCH"), @"stage", nil]);
            goto finish;
        }
        {   /* gap verdicts (UNREGISTERED / NOT_REFUSING / NOT_ADVERTISED) and REGISTRY_COVERAGE: the D2 predicate (A.4.4) */
            const char *sub = "";
            BOOL admitted = ([result objectForKey:@"c02_crossing_token"] != nil ||
                             [[result objectForKey:@"outcome_class"] isEqual:@"APPLIED"]) ? YES : NO;
            const char *defect = PCTXEvaluateD2(result, code, capability, verdict, admitted, journal, haveBracket,
                                                before, after, depthAfter, &sub);
            NSString *gap = PCTXString(pc_rr_gap_name(verdict));
            NSMutableDictionary *record = PCTXRegistryGapRecord(result, code, capability,
                ([gap length] > 0U ? gap : @"NOT_REFUSING_FOR_CAPABILITY"), @"DIRECT", @"", -1, arguments, journal, callContext);
            if (defect == NULL) {
                pc_rr_registry_gap_direct([code UTF8String], [PCTXFactsOfResult(result) UTF8String], &decl, out);
                [self noteHostDiagnostic:record];
            } else {
                [record setObject:PCTXFailingFact(defect) forKey:@"failing_fact"];
                [record setObject:(sub != NULL ? [NSString stringWithUTF8String:sub] : @"") forKey:@"sub_reason"];
                [record setObject:PCTXString(pc_rr_verdict_name(verdict)) forKey:@"router_verdict"];
                PCTXHostFailure(out, [NSString stringWithUTF8String:defect], [NSString stringWithUTF8String:defect], record);
            }
        }
    }

finish:
    /* V3 (H-01 residual, one rule for every classification failure of a refusal above): PCTXHostFailure declares NONE, but a refusal
     * whose emitter declared ROLLED_BACK, DECLARED or UNKNOWN keeps that declaration (G5C16 R3; as rr_carry_direct for HOST). */
    if (out->kind == PC_TX_DIRECT_HOST_FAILURE && out->mutation == PC_MUT_NONE && ![[result objectForKey:@"ok"] boolValue]) {
        int declaredMutation = PCRefusalMutationOf(result);
        if (declaredMutation == PC_MUT_ROLLED_BACK || declaredMutation == PC_MUT_DECLARED || declaredMutation == PC_MUT_UNKNOWN)
            out->mutation = declaredMutation;
    }
    if (out->kind == PC_TX_DIRECT_HOST_FAILURE &&
        PCRefusalHasPartialCommitFlags(result,NULL) &&
        !PCRefusalDeclarationIsComplete(result,NULL)) out->mutation=PC_MUT_UNKNOWN;
    if (out->kind == PC_TX_DIRECT_HOST_FAILURE && ![[result objectForKey:@"ok"] boolValue]) {
        id receiptFailure=[commit objectForKey:@"owner_receipt_failed"];
        id rawCommit=[result objectForKey:@"scientific_commit"];
        if ((rawCommit!=nil && commit==nil) || (rawJournal!=nil && (journal==nil || !thisCall || [[journal objectForKey:@"overflow"] boolValue] || PCTXMutationContradicted(result,journal,YES,NULL))) ||
            (receiptFailure!=nil && (![receiptFailure isKindOfClass:[NSNumber class]] || [receiptFailure boolValue]))) out->mutation=PC_MUT_UNKNOWN;
    }
    out->canonical_target_known = canonicalTargetKnown;
    if ([canonicalTarget length] > 0U &&
        !pc_id_copy(out->canonical_target, sizeof(out->canonical_target),
                                [PCTXBoundedTargetIdentity(canonicalTarget) UTF8String])) {
        /* unreachable for a model value (bounded above); kept as the host invariant for the bounded form itself */
        int wasApplied = (out->kind == PC_TX_DIRECT_APPLIED);   /* PCTXHostFailure clears out */
        PCTXHostFailure(out, @"CANONICAL_TARGET_IDENTITY_CAPACITY", @"CANONICAL_TARGET_IDENTITY_CAPACITY",
            [NSDictionary dictionaryWithObjectsAndKeys:finishName, @"capability",
                [NSNumber numberWithUnsignedLong:(unsigned long)[canonicalTarget lengthOfBytesUsingEncoding:NSUTF8StringEncoding]],
                @"actual_bytes", nil]);
        if (wasApplied) out->mutation = PC_MUT_UNKNOWN;   /* Rev5 txn H-01 family: the owner's effect already happened */
    }
    /* A routed refusal or HOST failure can follow real effects already
     * declared by the owner. Carry that existing per-call declaration at the
     * common final boundary, just as for an originally HOST-declared result.
     * Unknown mutation stays unknown; missing or malformed declarations never
     * create an effect. Do not duplicate an already-carried HOST declaration. */
    if ((out->kind==PC_TX_DIRECT_HOST_FAILURE || out->kind==PC_TX_DIRECT_REFUSED) && out->record_count==0) {
        id scoped=[result objectForKey:@"scientific_commit"];
        id marked=([scoped isKindOfClass:[NSDictionary class]] ? [scoped objectForKey:@"committed"] : nil);
        id ids=([scoped isKindOfClass:[NSDictionary class]] ? [scoped objectForKey:@"record_ids"] : nil);
        BOOL valid=([marked isKindOfClass:[NSNumber class]] && [marked boolValue] && [ids isKindOfClass:[NSArray class]] && [ids count]>0U);
        if (valid) for (id rid in ids) {
            const char *u=([rid isKindOfClass:[NSString class]] ? [rid UTF8String] : NULL);
            if (u==NULL || u[0]=='\0' || strlen(u)>=PC_CANONICAL_ID_CAP) { valid=NO; break; }
        }
        if (valid) {
            NSString *failure=nil;
            if (!PCTXCopyOwnerScientificCommit(result,0,out,&failure)) { out->committed=0; out->mutation=PC_MUT_UNKNOWN; }
            if (out->mutation!=PC_MUT_DECLARED && out->mutation!=PC_MUT_UNKNOWN) out->mutation=PC_MUT_UNKNOWN;
        }
    }
    pc_tx_envelope_init(env);
    (void)pc_tx_finish_direct(e, [finishName UTF8String], out, env);   /* -1 leaves HOST_INCONSISTENCY C02_DURABLE_WRITE_FAILED in env */
    PCTXCarryOwnerDeficiencies(env, result);
    rendered = [self dictionaryForEnvelope:env];
    merged = [NSMutableDictionary dictionaryWithDictionary:[PCTransactionAdapter envelope:rendered mergedWithOwnerResult:result]];
    /* CC-6: the notebook's byte limit is a measured presentation detail,
     * not a transaction enum. Retain its bounded typed deficiency in the
     * canonical envelope after direct-outcome classification. */
    if ([capability isEqual:@"notebook_update"] && env->provenance==PC_PROV_MODEL_INPUT && !env->ok) {
        NSArray *ownerFields=PCRefusalDeficienciesOf(result);
        if ([ownerFields count]==1U) {
            NSDictionary *item=[ownerFields objectAtIndex:0];
            if ([[item objectForKey:@"kind"] isEqual:@"TOO_LONG"] &&
                [[item objectForKey:@"field"] isKindOfClass:[NSString class]] &&
                [[item objectForKey:@"limit"] isKindOfClass:[NSNumber class]] &&
                [[item objectForKey:@"actual"] isKindOfClass:[NSNumber class]])
                [merged setObject:ownerFields forKey:@"deficiencies"];
        }
    }
    if ([capability isEqual:@"run_tests"] && ![[rendered objectForKey:@"outcome_class"] isEqual:@"APPLIED"]) {
        NSDictionary *epoch=PCTXTestEpochProjection([result objectForKey:@"result"]);
        if (epoch!=nil) [merged setObject:epoch forKey:@"result"];
    }
    if (validNegative && [[rendered objectForKey:@"outcome_class"] isEqual:@"APPLIED"]) {
        /* The crossed operation completed; the owner still reports a failed test. */
        [merged setObject:[NSNumber numberWithBool:YES] forKey:@"ok"];
        [merged setObject:[NSNumber numberWithBool:NO] forKey:@"owner_clean_pass"];
        [merged setObject:@"COMPLETED_NEGATIVE" forKey:@"operation_result_kind"];
    }
    if (commandNegative && [[rendered objectForKey:@"outcome_class"] isEqual:@"APPLIED"]) {
        [merged setObject:[NSNumber numberWithBool:YES] forKey:@"ok"];
        [merged setObject:[NSNumber numberWithBool:NO] forKey:@"owner_clean_pass"];
        [merged setObject:([[result objectForKey:@"execution_effective_status"] isEqual:@"LEADER_SIGNALLED"] ? @"COMPLETED_COMMAND_SIGNALLED" : @"COMPLETED_COMMAND_NONZERO") forKey:@"operation_result_kind"];
    }
    if (targetBuild && [[rendered objectForKey:@"outcome_class"] isEqual:@"APPLIED"]) {
        [merged setObject:[NSNumber numberWithBool:YES] forKey:@"ok"];
        [merged setObject:[NSNumber numberWithBool:NO] forKey:@"owner_clean_pass"];
        [merged setObject:@"COMPLETED_TARGET_BUILD" forKey:@"operation_result_kind"];
    }
    if (unknownIdentity != nil) {
        [merged setObject:@"$UNKNOWN_CAPABILITY" forKey:@"capability"];
        [merged setObject:@"$UNKNOWN_CAPABILITY" forKey:@"action"];
        [merged setObject:unknownIdentity forKey:@"canonical_target"];
    }
    pc_tx_envelope_clear(env);
    free(env);
    free(out->result);
    pc_rr_release(out);
    free(out);
    return merged;
}

/* G5C16 R5: the generated sentence of an offer-rule denial (denial_facts carries unoffered_satisfiers), or nil. */
static NSString *PCTXOfferDenialSentence(NSDictionary *rendered)
{
    NSString *outcome = [rendered objectForKey:@"outcome_class"];
    NSDictionary *reason = nil, *facts;
    NSArray *unoffered;
    NSMutableArray *names = [NSMutableArray array];
    NSString *recovery, *absence = @"";
    NSEnumerator *e;
    NSDictionary *item;
    if ([outcome isEqual:@"TASK_REQUIREMENT_UNMET"]) reason = [rendered objectForKey:@"task_requirement_reason"];
    else if ([outcome isEqual:@"CAPABILITY_ADMISSIBILITY_DENIAL"]) reason = [rendered objectForKey:@"admissibility_reason"];
    if (![reason isKindOfClass:[NSDictionary class]]) return nil;
    facts = [reason objectForKey:@"facts"];
    if (![facts isKindOfClass:[NSDictionary class]]) return nil;
    unoffered = [facts objectForKey:@"unoffered_satisfiers"];
    if (![unoffered isKindOfClass:[NSArray class]] || [unoffered count] == 0U) return nil;
    e = [unoffered objectEnumerator];
    while ((item = [e nextObject]) != nil) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        if ([[item objectForKey:@"capability"] isKindOfClass:[NSString class]]) [names addObject:[item objectForKey:@"capability"]];
        if ([absence length] == 0U && [[item objectForKey:@"absence"] isKindOfClass:[NSString class]]) absence = [item objectForKey:@"absence"];
    }
    recovery = ([[facts objectForKey:@"recovery"] isKindOfClass:[NSString class]] ? [facts objectForKey:@"recovery"] : @"NONE");
    return [NSString stringWithFormat:@"This route needs %@, which %@ not available in this task (%@). %@",
        [names componentsJoinedByString:@" or "], ([names count] > 1U ? @"are" : @"is"), absence,
        ([recovery isEqualToString:@"SCOPE_REVISION"]
            ? @"Continue without it, or yield and ask the user to revise the task scope."
            : ([recovery isEqualToString:@"USER_AUTHORITY"]
                ? @"Continue without it, or yield and ask the user to grant it."
                : @"Continue without it."))];
}

+ (NSDictionary *)userTestPublicationDisclosure:(NSDictionary *)envelope
{
    NSDictionary *payload=[envelope objectForKey:@"result"];
    NSString *identifier=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"requestIdentifier"] : nil);
    NSString *message=([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"human_message"] : nil);
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U || ![message isKindOfClass:[NSString class]]) return envelope;
    NSMutableDictionary *shown=[NSMutableDictionary dictionaryWithDictionary:payload];
    [shown setObject:[message stringByAppendingFormat:@"\n\nPublication retained user-test request %@ and updated the investigation manifest. These are tactical effects.",identifier] forKey:@"human_message"];
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:envelope];
    [result setObject:shown forKey:@"result"];
    return result;
}

+ (NSDictionary *)envelope:(NSDictionary *)rendered mergedWithOwnerResult:(NSDictionary *)result
{
    NSMutableDictionary *merged;
    NSString *outcome;
    NSEnumerator *keys;
    id key;
    if (![rendered isKindOfClass:[NSDictionary class]]) return rendered;
    if (![result isKindOfClass:[NSDictionary class]]) return rendered;
    merged = [NSMutableDictionary dictionaryWithDictionary:rendered];
    outcome = [rendered objectForKey:@"outcome_class"];
    keys = [result keyEnumerator];
    if ([outcome isEqual:@"APPLIED"]) {
        /* the specialist stays the owner of its own payload and status */
        NSSet *envelopeOwned=[NSSet setWithObjects:@"dependencies",@"scientific_commit",@"outcome_class",@"outcomeClass",nil];
        while ((key = [keys nextObject]) != nil)
            if (![envelopeOwned containsObject:key]) [merged setObject:[result objectForKey:key] forKey:key];
        [merged setObject:outcome forKey:@"outcomeClass"];
        if ([[rendered objectForKey:@"capability"] isEqual:@"binary_lab_request_user_test"]) {
            NSDictionary *shown=[self userTestPublicationDisclosure:merged];
            if (shown!=merged) [merged setDictionary:shown];
        }
    } else {
        /* refusal: the specialist's own keys (its facts, and its human-readable
         * error/message, which the model reads to correct the call) are carried
         * unread beside the envelope; the envelope owns every other key it renders */
        NSSet *proseKeys = [NSSet setWithObjects:@"error", @"message", nil];
        NSSet *channelKeys = [NSSet setWithObjects:@"field_deficiencies", nil];   /* R2 fix: rendered as deficiencies, never raw */
        NSString *code = PCTXStructuredCode(result);
        NSString *offerSentence = PCTXOfferDenialSentence(rendered);
        while ((key = [keys nextObject]) != nil)
            if (([rendered objectForKey:key] == nil || [proseKeys containsObject:key]) && ![channelKeys containsObject:key])
                [merged setObject:[result objectForKey:key] forKey:key];
        [merged setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
        if (code != nil && ![outcome isEqual:@"HOST_INCONSISTENCY"]) [merged setObject:code forKey:@"code"];
        /* G5C16 R5 (mechanisms §1.4 "Model-facing text"): the specialist's prose would name an unoffered route; the two
         * offer-rule outcomes carry ONE generated sentence built from denial_facts instead (one template, here). */
        if (offerSentence != nil) {
            [merged setObject:[NSString stringWithFormat:@"%@: %@", (code != nil ? code : PCTXString("")), offerSentence] forKey:@"error"];
            [merged setObject:offerSentence forKey:@"message"];
        } else if (![outcome isEqual:@"HOST_INCONSISTENCY"]) {
            /* RC583 P1 (AGENTTASK-A44CAC78DCACF072 seq 4212): a direct capability's declared refusal reached the model with an
             * EMPTY top-level message; its text was only in "error" (PCRDBuild writes error, never message).  The journaled
             * path presents the declared text since RC579.10; the direct path now does the same.  Human-readable only. */
            id shown = [merged objectForKey:@"message"];
            id declared = [result objectForKey:@"error"];
            if ((![shown isKindOfClass:[NSString class]] || [(NSString *)shown length] == 0U) &&
                [declared isKindOfClass:[NSString class]] && [(NSString *)declared length] > 0U)
                [merged setObject:declared forKey:@"message"];
        }
    }
    return merged;
}

+ (BOOL)copyOwnerDependenciesFromResult:(NSDictionary *)result toStepIO:(void *)io failure:(NSString **)failure
{
    pc_tx_step_io *stepIO = (pc_tx_step_io *)io;
    if (stepIO == NULL) return NO;
    return PCTXCopyDependencies(result, stepIO->dependencies, &stepIO->dependency_count, failure) ? YES : NO;
}

/* G5C16 R11: the C02 host-invariant record of a boundary operation, kept for -lastBoundaryDefect. */
- (void)noteBoundaryDefectOfEnvelope:(const pc_tx_envelope *)env
{
    [_lastBoundaryDefect release];
    _lastBoundaryDefect = nil;
    if (env != NULL && env->defect_facts != NULL && env->defect_facts[0] != '\0')
        _lastBoundaryDefect = [[NSDictionary alloc] initWithObjectsAndKeys:
            PCTXString(env->code), @"code", PCTXString(env->defect_facts), @"record", nil];
}

- (NSDictionary *)lastBoundaryDefect { return _lastBoundaryDefect; }

static BOOL PCTXBoundaryResult(int status, pc_tx_envelope *env, NSString **reason, NSString *what)
{
    if (status >= 0) return YES;
    if (reason != NULL) {
        if (status == -2 && env != NULL && env->code[0] != '\0')
            *reason = [NSString stringWithFormat:@"Contract 02 invariant %s: %s", env->code, env->message];
        else *reason = [NSString stringWithFormat:@"%@: %s", what, (env != NULL && env->code[0] ? env->code : "C02_DURABLE_WRITE_FAILED")];
    }
    return NO;
}

- (BOOL)reconcileBeforeModelTurn:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO; BOOL result=NO;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return NO;
    @try { result=[self guardedBodyReconcileBeforeModelTurn:reason]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=NO; }
    return result;
}

- (BOOL)guardedBodyReconcileBeforeModelTurn:(NSString **)reason
{
    pc_tx_envelope *env = (pc_tx_envelope *)calloc(1, sizeof(pc_tx_envelope));
    BOOL ok;
    if (env == NULL || _engine == NULL) { free(env); if (reason != NULL) *reason = @"Transaction engine unavailable"; return NO; }
    ok = PCTXBoundaryResult(pc_tx_reconcile_open_obligations((pc_tx_engine *)_engine, env), env, reason,
        @"Contract 02 obligation reconciliation before the model turn did not become durable");
    [self noteBoundaryDefectOfEnvelope:env];
    pc_tx_envelope_clear(env);
    free(env);
    return ok;
}

- (BOOL)modelDecisionCompletedForTurn:(unsigned long)turn reason:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO; BOOL result=NO;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return NO;
    @try { result=[self guardedBodyModelDecisionCompletedForTurn:turn reason:reason]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=NO; }
    return result;
}

- (BOOL)guardedBodyModelDecisionCompletedForTurn:(unsigned long)turn reason:(NSString **)reason
{
    pc_tx_envelope *env=(pc_tx_envelope *)calloc(1,sizeof(pc_tx_envelope)); BOOL ok;
    [self noteBoundaryDefectOfEnvelope:NULL];
    if (env==NULL || _engine==NULL) { free(env); if(reason)*reason=@"Transaction engine unavailable"; return NO; }
    ok=PCTXBoundaryResult(pc_tx_model_decision_completed_for_turn((pc_tx_engine *)_engine,turn,env),env,reason,@"Contract 02 keyed model-decision accounting did not become durable");
    [self noteBoundaryDefectOfEnvelope:env]; pc_tx_envelope_clear(env); free(env); return ok;
}

- (BOOL)pendingModelDecisionTurn:(unsigned long *)turn
{
    if (_engine==NULL || turn==NULL) return NO;
    *turn=pc_tx_pending_model_decision_turn((pc_tx_engine *)_engine);
    return YES;
}

- (BOOL)reconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO; BOOL result=NO;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return NO;
    @try { result=[self guardedBodyReconcileScopesAtBoundary:boundary reason:reason]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=NO; }
    return result;
}

- (BOOL)guardedBodyReconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason
{
    pc_tx_envelope *env = (pc_tx_envelope *)calloc(1, sizeof(pc_tx_envelope));
    int status;
    if (env == NULL || _engine == NULL) {
        free(env);
        if (reason != NULL) *reason = @"Transaction engine unavailable";
        return NO;
    }
    /* C14-11: the boundary's prerequisite, ensured here and nowhere else. */
    if (!_armedRecoveryComplete || !pc_tx_engine_healthy((pc_tx_engine *)_engine)) {
        int pending=pc_tx_finish_pending_model_decision((pc_tx_engine *)_engine,env);
        if (pending<0) {
            if (reason!=NULL) *reason=@"Contract 02 pending decision accounting could not be completed durably.";
            [self noteBoundaryDefectOfEnvelope:env]; pc_tx_envelope_clear(env); free(env); return NO;
        }
        pc_tx_envelope_clear(env);
        int a = 0, d = 0, u = 0, recovered = pc_tx_recover((pc_tx_engine *)_engine, &a, &d, &u);
        if (recovered < 0 || d > 0 || u > 0) {
            if (reason != NULL)
                *reason = (recovered < 0
                    ? @"Contract 02 ARMED-step recovery did not become durable (C02_DURABLE_WRITE_FAILED)."
                    : [NSString stringWithFormat:@"Contract 02 recovery found %d divergent and %d unrecoverable ARMED step(s); the continuation cannot proceed (HOST_INCONSISTENCY).", d, u]);
            pc_tx_envelope_clear(env);
            free(env);
            return NO;
        }
        _armedRecoveryComplete = YES;
    }
    status = pc_tx_reconcile_scopes((pc_tx_engine *)_engine, 0xFFFFFFFFU, env);
    [self noteBoundaryDefectOfEnvelope:env];
    if (status < 0 && reason != NULL)
        *reason = [NSString stringWithFormat:@"Contract 02 reconciliation at %@ did not become durable: %s",
            boundary, (env->code[0] ? env->code : "C02_DURABLE_WRITE_FAILED")];
    pc_tx_envelope_clear(env);
    free(env);
    return (status >= 0);
}

static int PCTXRevisionRecoveredNoEffectTail(void *user, const pc_tx_capability *cap, const pc_tx_txn *txn)
{
    (void)user;
    @try {
    if (cap==NULL || txn==NULL || strcmp(txn->capability_name,"binary_lab_revise_hypothesis")!=0 || cap->step_count!=4 ||
        txn->steps[0].state!=PC_TX_STEP_APPLIED || txn->steps[1].state!=PC_TX_STEP_APPLIED) return 0;
    NSDictionary *arguments=[PCTransactionAdapter argumentsOfTransaction:txn];
    NSDictionary *prepared=[PCTransactionAdapter resultOfTransaction:txn step:0];
    NSDictionary *record=[PCTransactionAdapter resultOfTransaction:txn step:1];
    NSDictionary *origin=([prepared isKindOfClass:[NSDictionary class]]?[prepared objectForKey:@"originCallContext"]:nil);
    if (![record isKindOfClass:[NSDictionary class]] || ![arguments isKindOfClass:[NSDictionary class]] || [arguments objectForKey:@"reconciliation"]!=nil ||
        ![origin isKindOfClass:[NSDictionary class]] || ![[origin objectForKey:@"call_id"] isKindOfClass:[NSString class]] ||
        ![[origin objectForKey:@"turn"] isKindOfClass:[NSNumber class]] ||
        (![[origin objectForKey:@"origin_arguments_json"] isKindOfClass:[NSString class]] &&
         !([[origin objectForKey:@"origin_arguments_canonical_sha256"] isKindOfClass:[NSString class]] && [[origin objectForKey:@"origin_arguments_canonical_sha256"] length]==64U)) ||
        ![[origin objectForKey:@"origin_arguments_sha256"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"ownerTransactionIdentifier"] isEqual:[NSString stringWithUTF8String:txn->transaction_id]] ||
        ![[record objectForKey:@"revisionIdentifier"] isEqual:[NSString stringWithUTF8String:txn->steps[1].record_id]]) return 0;
    return 1;
    } @catch (id exception) { (void)exception; return 0; }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return 0;
}

static int PCTXRevisionRecoveredIdentity(void *user, const pc_tx_capability *cap, const pc_tx_txn *txn)
{
    @try {
        if (cap==NULL || txn==NULL || strcmp(txn->capability_name,"binary_lab_revise_hypothesis")!=0 || cap->step_count!=4 ||
            txn->steps[0].state!=PC_TX_STEP_APPLIED || txn->steps[1].state!=PC_TX_STEP_APPLIED) return 0;
        NSDictionary *arguments=[PCTransactionAdapter argumentsOfTransaction:txn];
        NSDictionary *prepared=[PCTransactionAdapter resultOfTransaction:txn step:0];
        NSDictionary *record=[PCTransactionAdapter resultOfTransaction:txn step:1];
        NSDictionary *origin=([prepared isKindOfClass:[NSDictionary class]] ? [prepared objectForKey:@"originCallContext"] : nil);
        NSDictionary *expected=(NSDictionary *)user;
        if (![arguments isKindOfClass:[NSDictionary class]] || ![[arguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]] ||
            ![record isKindOfClass:[NSDictionary class]] || ![origin isKindOfClass:[NSDictionary class]] ||
            ![[origin objectForKey:@"call_id"] isKindOfClass:[NSString class]] || ![[origin objectForKey:@"turn"] isKindOfClass:[NSNumber class]] ||
            ![[origin objectForKey:@"origin_arguments_sha256"] isKindOfClass:[NSString class]] ||
            ![[record objectForKey:@"ownerTransactionIdentifier"] isEqual:[NSString stringWithUTF8String:txn->transaction_id]] ||
            ![[record objectForKey:@"revisionIdentifier"] isEqual:[NSString stringWithUTF8String:txn->steps[1].record_id]]) return 0;
        if (![expected isKindOfClass:[NSDictionary class]] ||
            ![[origin objectForKey:@"call_id"] isEqual:[expected objectForKey:@"call_id"]] ||
            ![[origin objectForKey:@"turn"] isEqual:[expected objectForKey:@"turn"]] ||
            ![PCTransactionAdapter revisionOrigin:origin matchesCanonicalArguments:[expected objectForKey:@"origin_arguments_json"]] ||
            ![[origin objectForKey:@"origin_arguments_sha256"] isEqual:[expected objectForKey:@"origin_arguments_sha256"]]) return 0;
        NSString *json=[origin objectForKey:@"origin_arguments_json"];
        id original=([json isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:json error:NULL] : nil);
        return [PCTransactionAdapter revisionPreparation:prepared matchesResolvedArguments:arguments originalArguments:original] ? 1 : 0;
    } @catch (id exception) { (void)exception; return 0; }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return 0;
}

static int PCTXRevisionRecoveredPendingReconciliation(void *user, const pc_tx_capability *cap, const pc_tx_txn *txn)
{
    if (PCTXRevisionRecoveredIdentity(user,cap,txn)<=0 ||
        (txn->steps[2].state!=PC_TX_STEP_PENDING && txn->steps[2].state!=PC_TX_STEP_APPLIED) || txn->steps[3].state!=PC_TX_STEP_PENDING ||
        cap->steps[2].owner!=PC_TX_OWNER_HOST || cap->steps[2].effect!=PC_TX_EFFECT_NONE) return 0;
    return 1;
}

- (NSDictionary *)finishRecoveredAppliedTransaction:(NSString *)transaction reason:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO; NSDictionary * result=nil;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return nil;
    @try { result=[self guardedBodyFinishRecoveredAppliedTransaction:transaction reason:reason]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=nil; }
    return result;
}

- (NSDictionary *)guardedBodyFinishRecoveredAppliedTransaction:(NSString *)transaction reason:(NSString **)reason
{
    pc_tx_envelope *env;
    NSDictionary *result=nil;
    int status;
    if (_engine==NULL || ![transaction isKindOfClass:[NSString class]] || [transaction length]==0U) {
        if (reason!=NULL) *reason=@"RECOVERED_TRANSACTION_IDENTITY_UNAVAILABLE";
        return nil;
    }
    env=(pc_tx_envelope *)calloc(1U,sizeof(*env));
    if (env==NULL) { if (reason!=NULL) *reason=@"RECOVERED_TRANSACTION_ALLOCATION_FAILED"; return nil; }
    pc_tx_envelope_init(env);
    status=pc_tx_finish_recovered_applied((pc_tx_engine *)_engine,[transaction UTF8String],env);
    if (status==0) status=pc_tx_finish_recovered_noeffect_tail((pc_tx_engine *)_engine,[transaction UTF8String],PCTXRevisionRecoveredNoEffectTail,NULL,env);
    if (status==1) result=[self dictionaryForEnvelope:env];
    else if (reason!=NULL) *reason=(status<0 ? @"RECOVERED_TRANSACTION_FINALIZE_NOT_DURABLE" : @"RECOVERED_TRANSACTION_NOT_PROVEN_COMPLETE");
    pc_tx_envelope_clear(env); free(env);
    return result;
}


- (BOOL)retireCompletedRefusalsBeforeOwnerBinding:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO, result=YES;
    pc_tx_envelope *env=NULL;
    if (reason!=NULL) *reason=nil;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return NO;
    @try {
        pc_tx_engine *engine=(pc_tx_engine *)_engine;
        env=(pc_tx_envelope *)calloc(1U,sizeof(*env));
        if (engine==NULL || env==NULL) result=NO;
        else for (int i=0; i<pc_tx_transaction_count(engine); i++) {
            const pc_tx_txn *t=pc_tx_transaction_at(engine,i);
            const pc_tx_capability *cap=(t!=NULL ? pc_tx_find_capability(engine,t->capability_name) : NULL);
            if (t==NULL || t->state!=PC_TX_TXN_OPEN || cap==NULL || cap->completed_refusal==NULL) continue;
            char transaction[PC_TX_NAME];
            memcpy(transaction,t->transaction_id,sizeof(transaction)); transaction[sizeof(transaction)-1U]='\0';
            int status=pc_tx_finish_completed_refusal(engine,transaction,env);
            if (status<0) { result=NO; break; }
        }
        if (!result && reason!=NULL) *reason=@"Completed-failure recovery could not confirm its exact retained outcome or publication.";
    }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally {
        if (env!=NULL) { pc_tx_envelope_clear(env); free(env); }
        if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=NO;
    }
    return result;
}

- (NSDictionary *)finishCompletedRefusalTransaction:(NSString *)transaction reason:(NSString **)reason
{
    pc_ln_operation_token token; BOOL owned=NO; NSDictionary *result=nil;
    pc_tx_envelope *env=NULL;
    if (reason!=NULL) *reason=nil;
    if (![self enterLeaseOperation:&token owned:&owned reason:reason]) return nil;
    @try {
        if (_engine!=NULL && [transaction isKindOfClass:[NSString class]] && [transaction length]>0U)
            env=(pc_tx_envelope *)calloc(1U,sizeof(*env));
        if (env!=NULL) {
            pc_tx_envelope_init(env);
            [self setLastKernelResult:nil];
            int status=pc_tx_finish_completed_refusal((pc_tx_engine *)_engine,[transaction UTF8String],env);
            if (status==1) {
                id owner=(env->result!=NULL ? [PCTransactionAdapter valueFromBlob:env->result] : nil);
                free(env->result); env->result=NULL;
                if ([owner isKindOfClass:[NSDictionary class]] && ![[owner objectForKey:@"ok"] boolValue] &&
                    [[owner objectForKey:@"code"] isEqual:PCTXString(env->code)]) {
                    [self setLastKernelResult:owner];
                    result=[PCTransactionAdapter envelope:[self dictionaryForEnvelope:env] mergedWithOwnerResult:owner];
                } else if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_PRESENTATION_UNAVAILABLE";
            }
            else if (reason!=NULL) *reason=(status<0 ? @"COMPLETED_REFUSAL_FINALIZE_UNAVAILABLE" : @"COMPLETED_REFUSAL_NOT_PROVEN");
        } else if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_TRANSACTION_UNAVAILABLE";
    }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally {
        if (env!=NULL) { pc_tx_envelope_clear(env); free(env); }
        if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:reason]) result=nil;
    }
    return result;
}

- (NSDictionary *)continueRecoveredReconciliation:(NSString *)transaction expectedCall:(NSDictionary *)expected operation:(const void *)token reason:(NSString **)reason
{
    pc_ln_status st;
    int teardown=0;
    @synchronized(self) { st=(_leaseOperationGuard!=NULL ? pc_ln_operation_validate_token(_leaseOperationGuard,self,(const pc_ln_operation_token *)token,&teardown) : PC_LN_NOT_HELD); }
    if (st!=PC_LN_OK || teardown) {
        if (reason!=NULL) *reason=@"The recovered call's original transaction operation is unavailable.";
        return nil;
    }
    return [self guardedBodyContinueRecoveredReconciliation:transaction expectedCall:expected reason:reason];
}

- (NSDictionary *)guardedBodyContinueRecoveredReconciliation:(NSString *)transaction expectedCall:(NSDictionary *)expected reason:(NSString **)reason
{
    pc_tx_envelope *env;
    NSDictionary *result=nil;
    int status;
    if (_engine==NULL || ![transaction isKindOfClass:[NSString class]] || [transaction length]==0U || ![expected isKindOfClass:[NSDictionary class]]) {
        if (reason!=NULL) *reason=@"RECOVERED_TRANSACTION_IDENTITY_UNAVAILABLE";
        return nil;
    }
    env=(pc_tx_envelope *)calloc(1U,sizeof(*env));
    if (env==NULL) { if (reason!=NULL) *reason=@"RECOVERED_TRANSACTION_ALLOCATION_FAILED"; return nil; }
    pc_tx_envelope_init(env);
    status=pc_tx_continue_recovered_tail((pc_tx_engine *)_engine,[transaction UTF8String],PCTXRevisionRecoveredPendingReconciliation,(void *)expected,2,env);
    if (status==1) result=[self dictionaryForEnvelope:env];
    else if (reason!=NULL) *reason=(status<0 ? @"RECOVERED_TRANSACTION_FINALIZE_NOT_DURABLE" : @"RECOVERED_TRANSACTION_NOT_PROVEN_COMPLETE");
    pc_tx_envelope_clear(env); free(env);
    return result;
}

- (NSDictionary *)recoveredRevisionForTransaction:(NSString *)transaction expectedCall:(NSDictionary *)expected
{
    pc_ln_operation_token token; BOOL owned=NO; NSDictionary *result=nil;
    if (![self enterLeaseOperation:&token owned:&owned reason:NULL]) return nil;
    @try { result=[self guardedBodyRecoveredRevisionForTransaction:transaction expectedCall:expected]; }
    @catch (id exception) { if (owned) (void)[self abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (owned && token.guard!=NULL && ![self endLeaseOperation:&token reason:NULL]) result=nil; }
    return result;
}

- (NSDictionary *)guardedBodyRecoveredRevisionForTransaction:(NSString *)transaction expectedCall:(NSDictionary *)expected
{
    pc_tx_engine *engine=(pc_tx_engine *)_engine;
    const pc_tx_capability *cap;
    const pc_tx_txn *found=NULL;
    int i, count=0;
    if (engine==NULL || ![transaction isKindOfClass:[NSString class]] || ![expected isKindOfClass:[NSDictionary class]]) return nil;
    cap=pc_tx_find_capability(engine,"binary_lab_revise_hypothesis");
    if (cap==NULL || cap->idempotent==NULL) return nil;
    for (i=0;i<pc_tx_transaction_count(engine);i++) {
        const pc_tx_txn *candidate=pc_tx_transaction_at(engine,i);
        if (candidate!=NULL && candidate->rev5_recovered && candidate->state==PC_TX_TXN_OPEN &&
            strcmp(candidate->transaction_id,[transaction UTF8String])==0) { found=candidate; count++; }
    }
    if (count!=1 || PCTXRevisionRecoveredIdentity((void *)expected,cap,found)<=0 || cap->idempotent(cap->user,found)<=0) return nil;
    NSDictionary *record=[PCTransactionAdapter resultOfTransaction:found step:1];
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSMutableDictionary *visible=[NSMutableDictionary dictionaryWithDictionary:record];
    [visible removeObjectForKey:@"ownerTransactionIdentifier"];
    return visible;
}
@end
