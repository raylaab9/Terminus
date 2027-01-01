#import "../kaslr/offsets.h"
#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Stores one aligned 8-byte word through the active socket without reading
/// it back. The caller must own the target lifetime and any later proof. This
/// is for fields such as AST bits that the kernel can consume immediately.
FOUNDATION_EXPORT int krw_kwrite64_exact_noreadback(uint64_t kaddr, uint64_t value);
/// Performs a 64-bit write through the native ANE model write path (not socket EL1 memcpy).
FOUNDATION_EXPORT int krw_ane_write64(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);

/// Copies the exact machine/build layout selected for this KRW session.
FOUNDATION_EXPORT int krw_resolved_layout(KRWKernelLayout* layout);

NS_ASSUME_NONNULL_END
