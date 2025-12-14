#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace imgd {

static constexpr std::uint32_t kSectorSize = 2048;

enum class ArchiveKind {
  Unknown,
  Fastman92GTASA_V4,
  GTAIV_V3,
};

struct ImgEntry {
  std::string name;
  std::uint32_t blockOffset = 0;            // 2048-byte blocks
  std::uint32_t uncompressedSizeBytes = 0;  // decoded size
  std::uint32_t storedSizeBytes = 0;        // on-disk size (without sector pad)
  std::uint32_t compressionType = 0;        // 0 none, 1 zlib, 2 lz4
  std::uint32_t encryptionType = 0;         // v4: 0 none,1 var1,2 var2; v3: 0 none,1 gtaiv_aes
  std::uint32_t resourceType = 0;           // v3 only
};

struct ImgArchive {
  ArchiveKind kind = ArchiveKind::Unknown;
  std::filesystem::path path;
  std::uint64_t fileSize = 0;

  std::uint32_t versionId = 0; // internal version id (3 or 4)
  std::uint32_t metadataEncryptionType = 0;
  std::uint32_t fileEncryptionTypeDefault = 0;

  std::vector<ImgEntry> entries;
};

} // namespace imgd

