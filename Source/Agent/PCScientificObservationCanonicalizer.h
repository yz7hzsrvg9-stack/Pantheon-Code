#ifndef PC_SCIENTIFIC_OBSERVATION_CANONICALIZER_H
#define PC_SCIENTIFIC_OBSERVATION_CANONICALIZER_H

#import <Cocoa/Cocoa.h>
#import <CommonCrypto/CommonDigest.h>

/*
 * Pantheon Code 4.2.2.15
 *
 * Scientific novelty is tool-contract specific.  This file deliberately does
 * NOT implement a generic "strip metadata" heuristic.  A Binary Lab tool may
 * earn DIAGNOSTIC_PROGRESS from result novelty only when it has an explicit,
 * versioned canonical observation schema below.  Tools without a schema fail
 * closed to non-strong progress until their contract is defined and tested.
 *
 * The raw tool result remains authoritative/auditable elsewhere.  The
 * canonical observation is only the stable scientific identity used for
 * duplicate/progress accounting.
 */

static void PCSOAppendStableValue(NSMutableString *text, id value);

static void PCSOAppendStableString(NSMutableString *text, NSString *value)
{
    NSData *utf8 = [value dataUsingEncoding:NSUTF8StringEncoding];
    unsigned int length = (utf8 != nil ? (unsigned int)[utf8 length] : 0U);
    [text appendFormat:@"S%u:", length];
    if (value != nil)
        [text appendString:value];
}

static void PCSOAppendStableValue(NSMutableString *text, id value)
{
    if (value == nil || value == [NSNull null]) {
        [text appendString:@"Z;"];
        return;
    }

    if ([value isKindOfClass:[NSString class]]) {
        PCSOAppendStableString(text, value);
        [text appendString:@";"];
        return;
    }

    if ([value isKindOfClass:[NSNumber class]]) {
        /* NSNumber description is stable for the integer/bool fields used by
           these schemas.  Floats are retained as their actual contract value. */
        [text appendFormat:@"N%@;", [value description]];
        return;
    }

    if ([value isKindOfClass:[NSData class]]) {
        const unsigned char *bytes = (const unsigned char *)[value bytes];
        unsigned int i;
        [text appendFormat:@"B%u:", (unsigned int)[value length]];
        for (i = 0U; i < (unsigned int)[value length]; i++)
            [text appendFormat:@"%02x", bytes[i]];
        [text appendString:@";"];
        return;
    }

    if ([value isKindOfClass:[NSArray class]]) {
        unsigned int i;
        [text appendFormat:@"A%u[", (unsigned int)[value count]];
        for (i = 0U; i < (unsigned int)[value count]; i++)
            PCSOAppendStableValue(text, [value objectAtIndex:i]);
        [text appendString:@"];"];
        return;
    }

    if ([value isKindOfClass:[NSDictionary class]]) {
        NSArray *keys = [[value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        unsigned int i;
        [text appendFormat:@"D%u{", (unsigned int)[keys count]];
        for (i = 0U; i < (unsigned int)[keys count]; i++) {
            id key = [keys objectAtIndex:i];
            PCSOAppendStableString(text, [key description]);
            [text appendString:@"="];
            PCSOAppendStableValue(text, [value objectForKey:key]);
        }
        [text appendString:@"};"];
        return;
    }

    /* Fail-closed stable representation for unexpected Foundation scalars.
       Such values should be removed by the explicit schema before release. */
    [text appendString:@"X"];
    PCSOAppendStableString(text, NSStringFromClass([value class]));
    [text appendString:@":"];
    PCSOAppendStableString(text, [value description]);
    [text appendString:@";"];
}

static NSString *PCSOSHA256HexForString(NSString *value)
{
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex = [NSMutableString string];
    unsigned int i;

    if (data == nil)
        return nil;

    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

static NSDictionary *PCSOResultBySelectingKeys(NSDictionary *result,
                                                NSArray *keys)
{
    NSMutableDictionary *selected = [NSMutableDictionary dictionary];
    unsigned int i;

    if (![result isKindOfClass:[NSDictionary class]])
        return selected;

    for (i = 0U; i < (unsigned int)[keys count]; i++) {
        NSString *key = [keys objectAtIndex:i];
        id value = [result objectForKey:key];
        if (value != nil)
            [selected setObject:value forKey:key];
    }
    return selected;
}

static NSArray *PCSOSchemaKeysForToolName(NSString *toolName,
                                           NSString **schemaVersion)
{
    if (schemaVersion != NULL)
        *schemaVersion = nil;

    if ([toolName isEqualToString:@"binary_lab_inspect_debug_material"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_inspect_debug_material/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"path", @"kind", @"scanPolicy", @"interestingEntries",
            @"scannedEntries", @"maximumEntries", @"complete", @"truncated",
            @"resourceLimitHit", @"archiveSymbolTableCandidate", @"machO",
            @"uuidAuthority", @"pef", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_ppc_code_semantics"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_compare_ppc_code_semantics/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"leftPath", @"rightPath", @"leftInstructionCount",
            @"rightInstructionCount", @"comparableInstructionCount",
            @"exactSemanticClassMatches", @"discriminatingSignalCount",
            @"unsupportedCount", @"complete", @"lowInformationRegion",
            @"memorySemanticDifference", @"byteOrderSemanticDifference",
            @"conditionSemanticDifference", @"atomicProtocolDifference",
            @"criticalOrderingDifference", @"correspondenceCase",
            @"attributionBoundary", @"confidencePolicy", @"concurrencyInvariant", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_kexts"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_compare_kexts/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"leftKextPath", @"rightKextPath", @"leftBundleIdentifier",
            @"rightBundleIdentifier", @"leftBundleVersion", @"rightBundleVersion",
            @"leftInfoPlistSHA256", @"rightInfoPlistSHA256",
            @"leftExecutablePath", @"rightExecutablePath",
            @"leftExecutableSHA256", @"rightExecutableSHA256",
            @"leftExecutableSize", @"rightExecutableSize",
            @"leftOSBundleLibraries", @"rightOSBundleLibraries",
            @"globalSymbolsAddedOnRight", @"globalSymbolsRemovedOnRight",
            @"undefinedSymbolsAddedOnRight", @"undefinedSymbolsRemovedOnRight",
            @"dependenciesAddedOnRight", @"dependenciesRemovedOnRight",
            @"dependencyVersionChanges",
            @"machoStructureAddedOnRight", @"machoStructureRemovedOnRight",
            @"analysisStatus", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_link_closure"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_analyze_kext_link_closure/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"canonicalKextPath", @"canonicalKextExecutablePath",
            @"kextExecutableSHA256", @"kextInfoPlistSHA256",
            @"canonicalKernelPath", @"kernelSHA256", @"repositoryPaths",
            @"comparisonKernels", @"analysisStatus", @"privateKPIRequested",
            @"OSBundleLibraries", @"consumerUndefinedSymbols",
            @"kextlibsReportedUnresolvedOrMultidefCandidates",
            @"exactKernelReportedSymbolTextMatches",
            @"kextfindExplicitRepositoryProviderCandidates",
            @"kextfindProviderProbeSupported", @"kextfindSubjectIntegrityDiagnosticPerformed",
            @"exactUndefModeSupported", @"singleProviderModeSupported",
            @"nonKPIComparisonPerformed", @"exactKernelNoLoadDiagnosticPerformed", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_loader_decision"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_analyze_kext_loader_decision/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"canonicalKextPath", @"canonicalKextExecutablePath",
            @"kextExecutableSHA256", @"canonicalKernelPath", @"kernelSHA256",
            @"repositoryPaths", @"comparisonKernelPaths", @"comparisonRepositoryPaths",
            @"loaderDiagnosticPath", @"loaderDiagnosticSHA256",
            @"privateKPIAuthorizationDecision", @"privateKPIAuthorizationAuthority",
            @"undefinedSymbolClosureDecision", @"ppcValidatedUnsatisfiedSymbols",
            @"validationOrderingAuthority", @"validationPredicates",
            @"earliestProvenRejectionBoundary", @"finalLoaderAcceptanceDecision",
            @"analysisStatus", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_analyze_kext_symbol_usage"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_analyze_kext_symbol_usage/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"canonicalKextPath", @"canonicalKextExecutablePath",
            @"kextExecutableSHA256", @"kextInfoPlistSHA256", @"repositoryPaths",
            @"undefinedSymbols", @"symbolUsage", @"privateKPISymbols",
            @"privateKPIDeclared", @"privateKPIReferenceLineCount",
            @"unknownProviderSymbolCount", @"privateKPIDependencyAssessment",
            @"analysisStatus", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_classify_kext_unsatisfied_symbols"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_classify_kext_unsatisfied_symbols/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"canonicalKextPath", @"canonicalKextExecutablePath",
            @"kextExecutableSHA256", @"kextInfoPlistSHA256",
            @"canonicalKernelPath", @"kernelSHA256", @"repositoryPaths",
            @"comparisonKernelPaths", @"comparisonRepositoryPaths",
            @"analysisStatus", @"derivationMethod", @"consumerUndefinedSymbols",
            @"conservativeUnsatisfiedSymbols", @"ppcValidatedUnsatisfiedSymbols",
            @"symbolRecords", @"declaredDependencyBundleIdentifiers",
            @"observedLiveMissingCount",
            @"providerScanSetsAgree", @"ppcProviderValidationFailures",
            @"countCorroborated", @"privateKPIDeclared", @"privateKPIAssessment",
            @"privateAttributedSymbols", @"ppcConfirmedProviderSymbolCount",
            @"kernelResourceProviderSymbolCount", @"ppcUnconfirmedProviderSymbolCount", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_inspect_archive_package"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_inspect_archive_package/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"path", @"format", @"entries", @"packageScriptsInert",
            @"complete", @"truncated", @"maximumTotalBytes",
            @"maximumMemberBytes", @"parserWarning", @"resourceLimitHit",
            @"exactMember", @"materializedExactMember",
            @"compressionRatio", nil];
    }

    if ([toolName isEqualToString:@"binary_lab_compare_symbol_sets"]) {
        if (schemaVersion != NULL) *schemaVersion = @"binary_lab_compare_symbol_sets/SCIENTIFIC_OBSERVATION_V1";
        return [NSArray arrayWithObjects:
            @"consumerPath", @"consumerSHA256", @"consumerBundlePath",
            @"targetProviderPath", @"targetProviderSHA256",
            @"comparisonProviderPaths", @"repositoryPaths", @"requiredSymbols",
            @"presentExact", @"missingFromTarget", @"comparisonProviders",
            @"symbolRecords", @"analysisStatus", nil];
    }

    return nil;
}

static NSDictionary *PCScientificObservationDescriptor(NSString *toolName,
                                                         NSDictionary *toolResult)
{
    NSString *schemaVersion = nil;
    NSArray *keys = PCSOSchemaKeysForToolName(toolName, &schemaVersion);
    NSDictionary *result;
    NSMutableDictionary *canonical;
    NSMutableString *stable;
    NSString *fingerprint;
    id code;

    if (keys == nil || schemaVersion == nil ||
        ![toolResult isKindOfClass:[NSDictionary class]])
        return nil;

    result = [toolResult objectForKey:@"result"];
    canonical = [NSMutableDictionary dictionary];
    [canonical setObject:schemaVersion forKey:@"schema_version"];
    [canonical setObject:([toolResult objectForKey:@"ok"] != nil
        ? [toolResult objectForKey:@"ok"] : [NSNumber numberWithBool:NO])
                  forKey:@"ok"];
    [canonical setObject:PCSOResultBySelectingKeys(result, keys)
                  forKey:@"result"];

    /* Stable contract error/status codes are substantive.  Generated EVD IDs,
       analysis/report directory IDs, timestamps and report hashes are
       deliberately absent from every schema above. */
    code = [toolResult objectForKey:@"policy_code"];
    if (code == nil) code = [toolResult objectForKey:@"code"];
    if (code != nil) [canonical setObject:code forKey:@"status_code"];
    if (![[toolResult objectForKey:@"ok"] boolValue] && code == nil) {
        id error = [toolResult objectForKey:@"error"];
        if (error != nil) [canonical setObject:error forKey:@"error_without_stable_code"];
    }

    stable = [NSMutableString string];
    PCSOAppendStableValue(stable, canonical);
    fingerprint = PCSOSHA256HexForString(stable);
    if (fingerprint == nil)
        return nil;

    return [NSDictionary dictionaryWithObjectsAndKeys:
        schemaVersion, @"schema_version",
        canonical, @"canonical_observation",
        stable, @"canonical_serialization",
        fingerprint, @"fingerprint",
        nil];
}

#endif
