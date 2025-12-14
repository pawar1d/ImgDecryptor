#pragma once

#include "crypto.hpp"
#include "img_crypto_select.hpp"
#include "img_types.hpp"
#include "keys.hpp"
#include "log.hpp"
#include "lz4.hpp"
#include "util.hpp"
#include "zlib_dyn.hpp"

#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace imgd {

inline std::vector<std::uint8_t> DecodeEntryPayload(FileReader& r,
                                                    const ImgArchive& arch,
                                                    const ImgEntry& e,
                                                    const KeySet& keys,
                                                    const Logger& log,
                                                    bool debugDump,
                                                    const fs::path& debugDir) {
  std::uint64_t offBytes = static_cast<std::uint64_t>(e.blockOffset) * kSectorSize;
  std::vector<std::uint8_t> stored = r.ReadVec(offBytes, e.storedSizeBytes);

  auto dump = [&](const std::string& suffix, const std::vector<std::uint8_t>& data) {
    if (!debugDump) return;
    EnsureDir(debugDir);
    fs::path p = debugDir / (SanitizeFilename(e.name) + suffix);
    try {
      WriteFileAtomic(p, data, true);
    } catch (...) {
      // ignore debug dump errors
    }
  };

  dump(".stored.bin", stored);

  CryptoTransform tr;
  if (arch.kind == ArchiveKind::Fastman92GTASA_V4) {
    tr = CryptoForFastman92(e.encryptionType, keys);
  } else if (arch.kind == ArchiveKind::GTAIV_V3) {
    tr = CryptoForV3(e.encryptionType, keys);
  } else {
    throw std::runtime_error("Unsupported archive kind");
  }

  std::vector<std::uint8_t> decrypted(stored.size());
  if (!stored.empty()) DecryptBuffer(tr, stored.data(), decrypted.data(), stored.size());
  dump(".decrypted.bin", decrypted);

  if (e.compressionType == 0) {
    if (e.uncompressedSizeBytes != e.storedSizeBytes) {
      throw std::runtime_error("compression=none but uncompressedSize != storedSize");
    }
    return decrypted;
  }

  std::vector<std::uint8_t> decoded(e.uncompressedSizeBytes);
  if (e.compressionType == 1) {
    static ZlibDyn zlib(log);
    zlib.Uncompress(decoded, decrypted);
  } else if (e.compressionType == 2) {
    if (decrypted.size() > static_cast<size_t>(std::numeric_limits<int>::max()) ||
        decoded.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
      throw std::runtime_error("LZ4 size too large for int API");
    }
    int outLen = Lz4DecompressSafe(decrypted.data(), static_cast<int>(decrypted.size()), decoded.data(),
                                   static_cast<int>(decoded.size()));
    if (outLen != static_cast<int>(decoded.size())) {
      throw std::runtime_error("LZ4 decompress failed (outLen=" + std::to_string(outLen) + ")");
    }
  } else {
    throw std::runtime_error("Unsupported compressionType: " + std::to_string(e.compressionType));
  }

  dump(".decoded.bin", decoded);
  return decoded;
}

} // namespace imgd
