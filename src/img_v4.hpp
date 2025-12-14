#pragma once

#include "crypto.hpp"
#include "img_crypto_select.hpp"
#include "img_types.hpp"
#include "keys.hpp"
#include "log.hpp"
#include "util.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace imgd {

inline std::optional<ImgArchive> TryParseFastman92V4(FileReader& r, const KeySet& keys, const Logger& log) {
  if (r.size < 0x24) return std::nullopt;

  std::uint8_t hdr[0x24]{};
  r.ReadAt(0, hdr, sizeof(hdr));

  // Plain signature is 'VERF' (little-endian) as documented in RE/03_metadata_format.md.
  const std::uint32_t sig = ReadU32LE(hdr + 0);
  if (sig != 0x46524556u) return std::nullopt;

  std::uint32_t flags = ReadU32LE(hdr + 4);
  if ((flags & 0xFu) != 1u) {
    log.Warn("fastman92 header: flags low nibble != 1");
    return std::nullopt;
  }

  const char* marker = reinterpret_cast<const char*>(hdr + 8);
  std::string markerStr(marker, marker + 12);
  if (!StartsWith(markerStr, "fastman92")) {
    log.Warn("fastman92 header: marker mismatch");
    return std::nullopt;
  }

  std::uint32_t metaEncHint = (flags >> 4) & 0xFu;

  struct CandidateResult {
    std::uint32_t encType = 0;
    std::uint32_t entryCount = 0;
    int score = 0;
    std::vector<ImgEntry> entries;
  };

  std::vector<std::uint32_t> candidates;
  if (metaEncHint <= 2) candidates.push_back(metaEncHint);
  for (std::uint32_t t : {0u, 1u, 2u}) {
    if (std::find(candidates.begin(), candidates.end(), t) == candidates.end()) candidates.push_back(t);
  }

  std::optional<CandidateResult> best;

  for (std::uint32_t encType : candidates) {
    CandidateResult res;
    res.encType = encType;
    try {
      CryptoTransform tr = CryptoForFastman92(encType, keys);

      std::vector<std::uint8_t> decHeader(16);
      DecryptBuffer(tr, hdr + 0x14, decHeader.data(), 16);
      const std::uint32_t d0 = ReadU32LE(decHeader.data() + 0);
      const std::uint32_t entryCount = ReadU32LE(decHeader.data() + 4);
      const std::uint32_t d2 = ReadU32LE(decHeader.data() + 8);
      const std::uint32_t d3 = ReadU32LE(decHeader.data() + 12);
      if (d0 != 1u || d2 != 0u || d3 != 0u) continue;
      if (entryCount > 10'000'000u) continue;

      const std::uint64_t metadataSize = 0x24ull + static_cast<std::uint64_t>(entryCount) * 0x40ull;
      if (metadataSize > r.size) continue;

      res.entryCount = entryCount;
      res.score += 10;

      std::vector<std::uint8_t> encRec(0x40);
      std::vector<std::uint8_t> decRec(0x40);

      for (std::uint32_t i = 0; i < entryCount; ++i) {
        r.ReadAt(0x24ull + static_cast<std::uint64_t>(i) * 0x40ull, encRec.data(), encRec.size());
        DecryptBuffer(tr, encRec.data(), decRec.data(), decRec.size());

        ImgEntry e;
        e.blockOffset = ReadU32LE(decRec.data() + 0);
        std::uint16_t size1_sectors = ReadU16LE(decRec.data() + 4);
        std::uint16_t size1_pad = ReadU16LE(decRec.data() + 6);
        std::uint16_t size2_sectors = ReadU16LE(decRec.data() + 8);
        std::uint16_t size2_pad = ReadU16LE(decRec.data() + 10);
        std::uint32_t props = ReadU32LE(decRec.data() + 12);
        const char* name40 = reinterpret_cast<const char*>(decRec.data() + 16);
        std::uint32_t zero1 = ReadU32LE(decRec.data() + 0x38);
        std::uint32_t zero2 = ReadU32LE(decRec.data() + 0x3C);

        if (zero1 != 0u || zero2 != 0u) { res.score -= 5; continue; }
        if (!LooksAsciiFixedString(name40, 40)) { res.score -= 5; continue; }

        e.name = ReadNullTerminated(name40, 40);
        e.compressionType = props & 0xFu;
        e.encryptionType = (props >> 4) & 0xFu;

        if (e.compressionType > 2) { res.score -= 2; continue; }
        if (e.encryptionType > 2) { res.score -= 2; continue; }
        if (size1_pad > 2047u || size2_pad > 2047u) { res.score -= 2; continue; }
        if (size1_sectors == 0u && size1_pad != 0u) { res.score -= 2; continue; }
        if (size2_sectors == 0u && size2_pad != 0u) { res.score -= 2; continue; }

        std::uint64_t size1_bytes = (static_cast<std::uint64_t>(size1_sectors) << 11) - size1_pad;
        std::uint64_t size2_bytes = (static_cast<std::uint64_t>(size2_sectors) << 11) - size2_pad;
        if (size1_bytes > std::numeric_limits<std::uint32_t>::max()) { res.score -= 2; continue; }
        if (size2_bytes > std::numeric_limits<std::uint32_t>::max()) { res.score -= 2; continue; }
        e.uncompressedSizeBytes = static_cast<std::uint32_t>(size1_bytes);
        e.storedSizeBytes = static_cast<std::uint32_t>(size2_bytes);

        std::uint64_t offBytes = static_cast<std::uint64_t>(e.blockOffset) * kSectorSize;
        if (offBytes + e.storedSizeBytes > r.size) { res.score -= 3; continue; }

        res.score += 1;
        res.entries.push_back(std::move(e));
      }

      if (res.entries.size() != entryCount) res.score -= 20;
      if (!best || res.score > best->score) best = std::move(res);
    } catch (const std::exception& ex) {
      log.Debug("fastman92 candidate metaEnc=" + std::to_string(encType) + " failed: " + ex.what());
      continue;
    }
  }

  if (!best) return std::nullopt;
  if (best->score < 0) return std::nullopt;

  ImgArchive a;
  a.kind = ArchiveKind::Fastman92GTASA_V4;
  a.path = r.path;
  a.fileSize = r.size;
  a.versionId = 4;
  a.metadataEncryptionType = best->encType;
  a.entries = std::move(best->entries);
  return a;
}

} // namespace imgd
