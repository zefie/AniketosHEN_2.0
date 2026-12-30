#pragma once

#include <stdbool.h>
#include <stdint.h>

#define ANIKETOS_UPDATE_PRODUCTION_PUBKEY_HEX                                     \
  "7a77ce2c1590c80e4e71f38e36a1ad9c3e764722f8612674d6887a198d02d999"

#ifndef ANIKETOS_UPDATE_PUBKEY_HEX
#define ANIKETOS_UPDATE_PUBKEY_HEX ANIKETOS_UPDATE_PRODUCTION_PUBKEY_HEX
#endif

static inline bool aniketos_update_parse_pubkey(const char *hex, uint8_t out[32]) {
  if (!hex || !out)
    return false;
  uint8_t parsed[32] = {0};
  uint8_t any = 0;
  for (int i = 0; i < 64; ++i) {
    const char c = hex[i];
    int nibble;
    if (c >= '0' && c <= '9')
      nibble = c - '0';
    else if (c >= 'a' && c <= 'f')
      nibble = c - 'a' + 10;
    else if (c >= 'A' && c <= 'F')
      nibble = c - 'A' + 10;
    else
      return false;
    const uint8_t value = (uint8_t)nibble;
    if (i % 2 == 0)
      parsed[i / 2] = (uint8_t)(value << 4);
    else
      parsed[i / 2] |= value;
    any |= value;
  }
  if (hex[64] != '\0' || any == 0)
    return false;
  for (int i = 0; i < 32; ++i)
    out[i] = parsed[i];
  return true;
}
