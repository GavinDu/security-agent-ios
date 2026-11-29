#ifndef SA_OWNER_FRESHNESS_FFI_SMOKE_H
#define SA_OWNER_FRESHNESS_FFI_SMOKE_H
#include <stdint.h>
#include <stddef.h>
// Test-only Rust export, never link the ffi-smoke feature into a product.
typedef size_t (*SAFreshnessCallback)(void *, const uint8_t *, size_t, uint64_t, uint8_t *, size_t);
// Positive = verified socket payload length; -1 = proven refusal and empty EOF;
// 0 = harness/transport failure (never accepted as expected refusal).
intptr_t sa_owner_freshness_smoke(void *, const uint8_t *, size_t, SAFreshnessCallback,
                              SAFreshnessCallback, uint8_t *, size_t);
#endif
