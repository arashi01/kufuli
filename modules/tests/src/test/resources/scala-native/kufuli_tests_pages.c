// An engine's C layer as the suites stand one up: it holds a context kufuli handed over and seals and opens pages
// with it, entering no managed code. Linked into the test binary only.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "kufuli_pages.h"

// Seals then opens count pages of size bytes, each bound to its number. Returns the pages that opened to what was
// sealed, or -1 when no buffer could be had.
int kufuli_tests_page_loop(const kufuli_pages *pages, int count, size_t size) {
  uint8_t *page = malloc(size);
  int verified = 0;
  if (page == NULL) return -1;
  for (int i = 0; i < count; i++) {
    memset(page, (uint8_t)i, size - KUFULI_PAGE_RESERVE);
    uint8_t id[4] = {(uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i};
    if (!kufuli_page_seal(pages, page, size, id, 4)) break;
    if (!kufuli_page_open(pages, page, size, id, 4)) break;
    if (page[0] != (uint8_t)i || page[size - KUFULI_PAGE_RESERVE - 1] != (uint8_t)i) break;
    verified++;
  }
  free(page);
  return verified;
}

// Seals one page in place, as the engine writes it.
int kufuli_tests_page_seal(const kufuli_pages *pages, uint8_t *page, size_t size, const uint8_t *identity,
                           size_t identity_len) {
  return kufuli_page_seal(pages, page, size, identity, identity_len);
}

// Opens one page in place, as the engine reads it back.
int kufuli_tests_page_open(const kufuli_pages *pages, uint8_t *page, size_t size, const uint8_t *identity,
                           size_t identity_len) {
  return kufuli_page_open(pages, page, size, identity, identity_len);
}

void kufuli_tests_pages_free(kufuli_pages *pages) { kufuli_pages_free(pages); }
