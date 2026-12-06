#ifndef SA_SETTLEMENT_LEDGER_FFI_SMOKE_H
#define SA_SETTLEMENT_LEDGER_FFI_SMOKE_H
#include <stdint.h>
#include <stddef.h>
// Test-only symbols gated by macOS + ffi-smoke; never link into a product.
void *sa_settlement_ledger_smoke_open(const uint8_t *, size_t, const uint8_t *, size_t);
intptr_t sa_settlement_ledger_smoke_read(void *, uint8_t *, size_t);
int32_t sa_settlement_ledger_smoke_insert(void *, const uint8_t *, size_t);
void sa_settlement_ledger_smoke_close(void *);
#endif
