#pragma once

#include "crypto.hpp"
#include "img_crypto_select.hpp"
#include "img_types.hpp"
#include "keys.hpp"
#include "log.hpp"
#include "util.hpp"

#include <cstring>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace imgd {

inline std::optional<ImgArchive> TryParseGTAIVV3(FileReader& r, const KeySet& keys, const Logger& log) {
  if (r.size < 0x14) return std::nullopt;

  std::vector<std::uint8_t> headerRaw = r.ReadVec(0, 0x14);
  std::uint32_t first = ReadU32LE(headerRaw.data());

  // Candidate order: if plaintext magic matches, try NONE first; else try encrypted first.
  std::vector<std::uint32_t> candidates = (first == 0xA94E2A52u) ? std::vector<std::uint32_t>{0u, 1u}
                                                                : std::vector<std::uint32_t>{1u, 0u};

  struct Candidate {
    std::uint32_t encType = 0;
    int score = 0;
    std::uint32_t numberOfItems = 0;
    std::uint32_t tableOfItemsSize = 0;
    std::vector<ImgEntry> entries;
  };

  std::optional<Candidate> best;

  for (std::uint32_t encType : candidates) {
    Candidate cand;
    cand.encType = encType;
    try {
      CryptoTransform tr = CryptoForV3(encType, keys);

      std::vector<std::uint8_t> headerDec(0x14);
      DecryptBuffer(tr, headerRaw.data(), headerDec.data(), headerDec.size());

      const std::uint32_t magic = ReadU32LE(headerDec.data() + 0);
      const std::uint32_t version = ReadU32LE(headerDec.data() + 4);
      const std::uint32_t numberOfItems = ReadU32LE(headerDec.data() + 8);
      const std::uint32_t tableOfItemsSize = ReadU32LE(headerDec.data() + 12);
      const std::uint32_t singleItemSize = ReadU32LE(headerDec.data() + 16);

      if (magic != 0xA94E2A52u) continue;
      if (version != 3u) continue;
      if (singleItemSize != 0x10u) continue;

      if (numberOfItems > 10'000'000u) continue;
      if (tableOfItemsSize < numberOfItems * 0x10u) continue;
      if (0x14ull + tableOfItemsSize > r.size) continue;

      cand.score += 10;
      cand.numberOfItems = numberOfItems;
      cand.tableOfItemsSize = tableOfItemsSize;

      std::vector<std::uint8_t> tableRaw = r.ReadVec(0x14, tableOfItemsSize);

      std::vector<std::uint8_t> itemRaw(0x10);
      std::vector<std::uint8_t> itemDec(0x10);

      std::vector<ImgEntry> entries;
      entries.reserve(numberOfItems);

      for (std::uint32_t i = 0; i < numberOfItems; ++i) {
        std::memcpy(itemRaw.data(), tableRaw.data() + i * 0x10u, 0x10u);
        DecryptBuffer(tr, itemRaw.data(), itemDec.data(), itemDec.size());

        ImgEntry e;
        e.uncompressedSizeBytes = ReadU32LE(itemDec.data() + 0);
        e.resourceType = ReadU32LE(itemDec.data() + 4);
        e.blockOffset = ReadU32LE(itemDec.data() + 8);
        std::uint16_t sizeBlocks = ReadU16LE(itemDec.data() + 12);
        std::uint16_t padBytes = ReadU16LE(itemDec.data() + 14) & 0x7FFu;

        std::uint64_t stored = (static_cast<std::uint64_t>(sizeBlocks) << 11) - padBytes;
        if (stored > std::numeric_limits<std::uint32_t>::max()) { cand.score -= 2; continue; }
        e.storedSizeBytes = static_cast<std::uint32_t>(stored);

        e.compressionType = 0; // v3 has no compression per ImgArchive_ReadFileData_Decode in the binary
        e.encryptionType = encType;

        std::uint64_t offBytes = static_cast<std::uint64_t>(e.blockOffset) * kSectorSize;
        if (offBytes + e.storedSizeBytes > r.size) { cand.score -= 2; continue; }
        if (e.storedSizeBytes != e.uncompressedSizeBytes) cand.score -= 1;

        entries.push_back(std::move(e));
        cand.score += 1;
      }

      if (entries.size() != numberOfItems) { cand.score -= 20; continue; }

      const std::uint32_t namesSize = tableOfItemsSize - numberOfItems * 0x10u;
      std::vector<std::uint8_t> namesRaw(namesSize);
      if (namesSize) std::memcpy(namesRaw.data(), tableRaw.data() + numberOfItems * 0x10u, namesSize);

      std::vector<std::uint8_t> namesDec(namesSize);
      if (namesSize) DecryptBuffer(tr, namesRaw.data(), namesDec.data(), namesDec.size());

      size_t pos = 0;
      for (std::uint32_t i = 0; i < numberOfItems; ++i) {
        if (pos >= namesDec.size()) { cand.score -= 20; break; }
        size_t start = pos;
        while (pos < namesDec.size() && namesDec[pos] != 0) ++pos;
        if (pos >= namesDec.size()) { cand.score -= 20; break; }
        std::string name(reinterpret_cast<const char*>(namesDec.data() + start),
                         reinterpret_cast<const char*>(namesDec.data() + pos));
        ++pos; // skip null
        if (name.empty()) { cand.score -= 2; name = "unnamed_" + std::to_string(i) + ".bin"; }
        entries[i].name = name;
        cand.score += 1;
      }

      int asciiOk = 0;
      for (const auto& e : entries) {
        bool ok = true;
        for (char c : e.name) {
          unsigned char uc = static_cast<unsigned char>(c);
          if (uc < 0x20 || uc > 0x7E) { ok = false; break; }
        }
        if (ok) ++asciiOk;
      }
      if (asciiOk < static_cast<int>(entries.size() / 2)) cand.score -= 10;

      cand.entries = std::move(entries);
      if (!best || cand.score > best->score) best = std::move(cand);
    } catch (const std::exception& ex) {
      log.Debug("v3 candidate encType=" + std::to_string(encType) + " failed: " + ex.what());
      continue;
    }
  }

  if (!best) return std::nullopt;
  if (best->score < 0) return std::nullopt;

  ImgArchive a;
  a.kind = ArchiveKind::GTAIV_V3;
  a.path = r.path;
  a.fileSize = r.size;
  a.versionId = 3;
  a.metadataEncryptionType = best->encType;
  a.fileEncryptionTypeDefault = best->encType;
  a.entries = std::move(best->entries);
  return a;
}

} // namespace imgd
