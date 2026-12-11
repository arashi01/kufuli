// kufuli's page sealer for an engine's C layer - a database's virtual file system sealing every page and log frame it
// writes: a context kufuli prepared under a key and handed over with `PageSealer.transfer()`. From the hand-over the
// engine owns the context and frees it with kufuli_pages_free. A context serves concurrent calls, and no call enters
// managed code.
#ifndef KUFULI_PAGES_H
#define KUFULI_PAGES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Bytes reserved at the end of every page: the tag (16), then the nonce (24).
#define KUFULI_PAGE_RESERVE 40

typedef struct kufuli_pages kufuli_pages;

// Seals the first size - KUFULI_PAGE_RESERVE bytes of page in place, bound to identity (the page's number and file, as
// the engine names it). Returns 1, or 0 when size leaves no body.
int kufuli_page_seal(const kufuli_pages *pages, uint8_t *page, size_t size, const uint8_t *identity, size_t identity_len);

// Opens page in place. Returns 1, or 0 with the body cleared when the page does not authenticate under identity: a
// page moved, altered or sealed under another key.
int kufuli_page_open(const kufuli_pages *pages, uint8_t *page, size_t size, const uint8_t *identity, size_t identity_len);

// Frees the context and erases its key schedule. NULL is ignored.
void kufuli_pages_free(kufuli_pages *pages);

#ifdef __cplusplus
}
#endif

#endif
