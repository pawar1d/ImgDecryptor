#pragma once

#include "util.hpp"

#include <cstring>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace imgd {

struct RwChunkHeader {
  std::uint32_t type = 0;
  std::uint32_t size = 0;
  std::uint32_t version = 0;
};

inline std::optional<RwChunkHeader> ReadRwHeader(const std::vector<std::uint8_t>& buf, size_t off) {
  if (off + 12 > buf.size()) return std::nullopt;
  RwChunkHeader h;
  h.type = ReadU32LE(buf.data() + off + 0);
  h.size = ReadU32LE(buf.data() + off + 4);
  h.version = ReadU32LE(buf.data() + off + 8);
  return h;
}

inline bool ValidateRwChunkTree(const std::vector<std::uint8_t>& buf,
                                size_t off,
                                size_t size,
                                int depth,
                                std::uint32_t parentChunkType,
                                std::string& why) {
  if (depth > 32) { why = "RW nesting too deep"; return false; }
  size_t pos = off;
  size_t end = off + size;
  while (pos < end) {
    // Allow zero padding at the end of a chunk stream (some RW files include it).
    if (end - pos < 12) {
      for (size_t i = pos; i < end; ++i) {
        if (buf[i] != 0) { why = "RW trailing non-zero padding at " + std::to_string(pos); return false; }
      }
      return true;
    }
    auto hdrOpt = ReadRwHeader(buf, pos);
    if (!hdrOpt) {
      for (size_t i = pos; i < end; ++i) {
        if (buf[i] != 0) { why = "RW header OOB at " + std::to_string(pos); return false; }
      }
      return true;
    }
    RwChunkHeader h = *hdrOpt;
    size_t chunkDataOff = pos + 12;
    size_t chunkEnd = chunkDataOff + h.size;
    if (chunkEnd < chunkDataOff) { why = "RW size overflow at " + std::to_string(pos); return false; }
    if (chunkEnd > end) {
      // Real-world compatibility: some assets have a broken STRUCT size (high byte set) but are still loadable by
      // tolerant RW readers that treat certain structs as fixed-size.
      //
      // Example observed: inside a CLUMP (0x10), the first child STRUCT has size 0x0100000C instead of 0x0000000C.
      // When this happens, clamp to the low 24 bits if they match a known fixed struct size.
      if ((parentChunkType == 0x10u || parentChunkType == 0x16u) && pos == off && h.type == 0x01u) {
        const std::uint32_t low24 = (h.size & 0x00FFFFFFu);
        if (low24 == 0x0Cu) {
          size_t fixedEnd = chunkDataOff + static_cast<size_t>(low24);
          if (fixedEnd <= end) {
            h.size = low24;
            chunkEnd = fixedEnd;
          }
        }
      }
      if (chunkEnd > end) { why = "RW chunk exceeds parent at " + std::to_string(pos); return false; }
    }

    // Heuristic: attempt to parse children; if it fails, treat as leaf.
    if (h.size >= 12) {
      std::string childWhy;
      (void)ValidateRwChunkTree(buf, chunkDataOff, h.size, depth + 1, h.type, childWhy);
    }
    pos = chunkEnd;
  }
  if (pos != end) { why = "RW chunks do not align (pos=" + std::to_string(pos) + ")"; return false; }
  return true;
}

inline bool ValidateRenderWare(const std::vector<std::uint8_t>& buf, const std::string& extLower, std::string& why) {
  // Strictly validate only RenderWare chunk-container formats here.
  // Non-RW formats should be handled as soft checks elsewhere, because filenames/extensions in IMG archives
  // are not always trustworthy.
  if (extLower != ".dff" && extLower != ".txd") return true;
  if (buf.size() < 12) { why = "file too small for RW header"; return false; }

  auto rootOpt = ReadRwHeader(buf, 0);
  if (!rootOpt) { why = "missing root header"; return false; }
  RwChunkHeader root = *rootOpt;
  if (root.size > buf.size() - 12) {
    why = "root.size exceeds file (root.size=" + std::to_string(root.size) + " file=" + std::to_string(buf.size()) + ")";
    return false;
  }

  // RenderWare chunk ids (common):
  // 0x10 = clump, 0x14 = atomic, 0x16 = texture dictionary.
  if (extLower == ".dff") {
    if (root.type != 0x10u && root.type != 0x14u) { why = "unexpected DFF root chunk id"; return false; }
  } else if (extLower == ".txd") {
    if (root.type != 0x16u) { why = "unexpected TXD root chunk id"; return false; }
  }

  std::string treeWhy;
  // Note: some RW files can have trailing bytes after the root chunk; do not require root.size == file_size-12.
  if (ValidateRwChunkTree(buf, 12, root.size, 0, root.type, treeWhy)) return true;

  // Some files in the wild have a broken root.size while still being readable by tolerant loaders.
  // Fallback: validate the chunk stream up to EOF (still strict bounds/alignment), keeping the root.id checks.
  treeWhy.clear();
  if (ValidateRwChunkTree(buf, 12, buf.size() - 12, 0, root.type, treeWhy)) return true;

  why = treeWhy;
  return false;
}

} // namespace imgd
