#pragma once

#include <cstdint>
#include <cstring>

namespace imgd {

// LZ4 block format decompressor (no frame header), compatible with fastman92 IMG Console 2.2
// internal `sub_40BF10` behavior (safe decompression, requires dstCapacity).
inline int Lz4DecompressSafe(const std::uint8_t* src, int srcSize, std::uint8_t* dst, int dstCapacity) {
  const std::uint8_t* ip = src;
  const std::uint8_t* iend = src + srcSize;
  std::uint8_t* op = dst;
  std::uint8_t* oend = dst + dstCapacity;

  while (ip < iend) {
    std::uint8_t token = *ip++;

    unsigned litLen = token >> 4;
    if (litLen == 15) {
      std::uint8_t s = 255;
      while (ip < iend && s == 255) {
        s = *ip++;
        litLen += s;
      }
    }

    if (ip + litLen > iend) return -1;
    if (op + litLen > oend) return -1;
    std::memcpy(op, ip, litLen);
    ip += litLen;
    op += litLen;

    if (ip >= iend) break; // last literals

    if (ip + 2 > iend) return -1;
    std::uint16_t offset = static_cast<std::uint16_t>(ip[0] | (ip[1] << 8));
    ip += 2;
    if (!offset) return -1;

    std::uint8_t* match = op - offset;
    if (match < dst) return -1;

    unsigned matchLen = token & 0xF;
    if (matchLen == 15) {
      std::uint8_t s = 255;
      while (ip < iend && s == 255) {
        s = *ip++;
        matchLen += s;
      }
    }
    matchLen += 4;
    if (op + matchLen > oend) return -1;

    while (matchLen--) {
      *op++ = *match++;
    }
  }

  return static_cast<int>(op - dst);
}

} // namespace imgd

