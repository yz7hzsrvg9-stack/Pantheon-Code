#ifndef PC_FAULT_POINT_H
#define PC_FAULT_POINT_H
/* IR1 R-05: deterministic, Debug-only named fault points for the crash-injection qualification steps
 * (C14 §4 a–c, C19 steps 6 and 14, C11 §5, M09 Q2, IR1 R-04 power-loss).
 *
 * Debug configuration only: the Xcode Debug build of the "Pantheon Code" target defines PANTHEON_FAULT_POINTS=1.  Then
 * PC_FAULT_POINT("NAME") terminates the process with _exit(137) — the status of kill -9 — when the environment variable
 * PANTHEON_FAULT_AT equals NAME exactly; otherwise it does nothing.  No authority effect: it only ends the process.
 *
 * G5C16 RD-5 (amend-contract §3.1): one mechanism, no copy.  PC_FAULT_FAILS moved here unchanged from PCRunBoundaryFault.h
 * (pure C: getenv/strcmp), so portable C cores and Objective-C share one predicate.  Two macros are added under the same
 * switch:
 *   PC_FAULT_INJECTED_CODE("POINT", "CODE")  evaluates to "CODE" when PANTHEON_FAULT_FAIL equals POINT, else NULL;
 *   PC_FAULT_CAPACITY("NAME", real)          evaluates to n when PANTHEON_FAULT_CAPACITY is exactly "NAME=<n>" with
 *                                            0 < n < real (a REDUCTION only), else real.
 *
 * Release (and every build without PANTHEON_FAULT_POINTS): PC_FAULT_POINT expands to ((void)0), PC_FAULT_FAILS to 0,
 * PC_FAULT_INJECTED_CODE to ((const char *)0) and PC_FAULT_CAPACITY to the real value.  Every argument except the real
 * capacity is discarded by the preprocessor, so neither a point name, an injected code nor the strings PANTHEON_FAULT_AT /
 * PANTHEON_FAULT_FAIL / PANTHEON_FAULT_CAPACITY exist in the Release binary (gate: QUALIFICATION/ir1/release_faultpoint_gate.sh;
 * G5: strings on the Release executable).  A Release build that defines PANTHEON_FAULT_POINTS together with NDEBUG is
 * refused at compile time. */
#if defined(PANTHEON_FAULT_POINTS) && PANTHEON_FAULT_POINTS
#if defined(NDEBUG)
#error "PANTHEON_FAULT_POINTS must never be defined in a Release (NDEBUG) build"
#endif
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
static void pc_fault_point_hit(const char *name) __attribute__((unused));
static void pc_fault_point_hit(const char *name)
{
    const char *at = getenv("PANTHEON_FAULT_AT");
    if (at != NULL && name != NULL && strcmp(at, name) == 0) {
        fprintf(stderr, "PANTHEON_FAULT_POINT %s: terminating (status 137)\n", name);
        fflush(stderr);
        _exit(137);
    }
}
static int pc_fault_fails_hit(const char *name) __attribute__((unused));
static int pc_fault_fails_hit(const char *name)
{
    const char *at = getenv("PANTHEON_FAULT_FAIL");
    if (at != NULL && name != NULL && strcmp(at, name) == 0) {
        fprintf(stderr, "PANTHEON_FAULT_FAIL %s: injected\n", name);   /* reachability marker for the qualification matrix */
        fflush(stderr);
        return 1;
    }
    return 0;
}
static unsigned long pc_fault_capacity_hit(const char *name, unsigned long real) __attribute__((unused));
static unsigned long pc_fault_capacity_hit(const char *name, unsigned long real)
{   /* PANTHEON_FAULT_CAPACITY="<name>=<n>": a REDUCTION only, 0 < n < real; anything else returns real */
    const char *at = getenv("PANTHEON_FAULT_CAPACITY"); size_t n; unsigned long v; char *end = NULL;
    if (at == NULL || name == NULL) return real;
    n = strlen(name);
    if (strncmp(at, name, n) != 0 || at[n] != '=') return real;
    v = strtoul(at + n + 1, &end, 10);
    if (end != NULL && *end == '\0' && v > 0UL && v < real) {
        fprintf(stderr, "PANTHEON_FAULT_CAPACITY %s: reduced to %lu\n", name, v);   /* reachability marker for the qualification matrix */
        fflush(stderr);
        return v;
    }
    return real;
}
#define PC_FAULT_POINT(name) pc_fault_point_hit(name)
#define PC_FAULT_FAILS(name) pc_fault_fails_hit(name)
/* PC_FAULT_THROW("NAME") raises an NSException named PANTHEON_FAULT_THROW when the environment variable PANTHEON_FAULT_THROW equals
 * NAME exactly (teardown/containment qualification: the exception must be contained).  MOVED unchanged from the retired
 * Agent/PCRunBoundaryFault.h (G5C6; savepoint 2.4).  Objective-C translation units only (it needs Foundation); a portable C unit
 * that uses it does not compile, which is the intent. */
#ifdef __OBJC__
#import <Foundation/Foundation.h>
static void pc_fault_throw_hit(const char *name) __attribute__((unused));
static void pc_fault_throw_hit(const char *name)
{
    const char *at = getenv("PANTHEON_FAULT_THROW");
    if (at != NULL && name != NULL && strcmp(at, name) == 0)
        [NSException raise:@"PANTHEON_FAULT_THROW" format:@"injected run-boundary fault %s", name];
}
#define PC_FAULT_THROW(name) pc_fault_throw_hit(name)
#endif
/* returns `code` when PANTHEON_FAULT_FAIL equals `point`, else NULL */
#define PC_FAULT_INJECTED_CODE(point, code) (pc_fault_fails_hit(point) ? (const char *)(code) : (const char *)0)
#define PC_FAULT_CAPACITY(name, real) pc_fault_capacity_hit((name), (unsigned long)(real))
#else
#define PC_FAULT_POINT(name) ((void)0)
#define PC_FAULT_FAILS(name) 0
#define PC_FAULT_THROW(name) ((void)0)
#define PC_FAULT_INJECTED_CODE(point, code) ((const char *)0)
#define PC_FAULT_CAPACITY(name, real) ((unsigned long)(real))
#endif
#endif
