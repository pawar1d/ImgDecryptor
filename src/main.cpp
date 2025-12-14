#include "cli.hpp"
#include "decode.hpp"
#include "img_v3.hpp"
#include "img_v4.hpp"
#include "keys.hpp"
#include "log.hpp"
#include "renderware.hpp"
#include "util.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void SoftValidateNonRwByExt(const imgd::Logger& log,
                                  const std::vector<std::uint8_t>& decoded,
                                  const std::string& extLower,
                                  const std::string& name) {
  if (decoded.size() < 4) return;

  const size_t prefixLen = std::min<size_t>(64, decoded.size());
  const bool prefixAllZero = std::all_of(decoded.begin(), decoded.begin() + prefixLen, [](std::uint8_t b) { return b == 0; });
  if (prefixAllZero) return;

  auto sig = [&](const char* s) { return std::memcmp(decoded.data(), s, 4) == 0; };

  if (extLower == ".ifp") {
    // Soft check: common headers are ANPK / ANP3.
    if (!sig("ANPK") && !sig("ANP3")) {
      log.Warn("Signature mismatch (soft): " + name + " expected ANPK/ANP3 got hexdump=" + imgd::HexDumpPrefix(decoded));
    }
  } else if (extLower == ".col") {
    // Soft check: common headers are COLL/COL2/COL3/COL4.
    if (!sig("COLL") && !sig("COL2") && !sig("COL3") && !sig("COL4")) {
      log.Warn("Signature mismatch (soft): " + name + " expected COLL/COL2/COL3/COL4 got hexdump=" + imgd::HexDumpPrefix(decoded));
    }
  }
}

static std::vector<std::uint32_t> GetEncTypeCandidates(const imgd::ImgArchive& arch, std::uint32_t preferred) {
  std::vector<std::uint32_t> out;
  out.push_back(preferred);
  auto push = [&](std::uint32_t v) {
    if (std::find(out.begin(), out.end(), v) == out.end()) out.push_back(v);
  };
  if (arch.kind == imgd::ArchiveKind::Fastman92GTASA_V4) {
    push(0);
    push(1);
    push(2);
  } else if (arch.kind == imgd::ArchiveKind::GTAIV_V3) {
    push(0);
    push(1);
  }
  return out;
}

struct ImgV2DirEntry {
  std::uint32_t positionBlocks = 0;
  std::uint16_t sizeBlocksLo = 0;
  std::uint16_t sizeBlocksHi = 0;
  std::array<char, 24> name{};
};

static std::uint32_t AlignUpU32(std::uint32_t v, std::uint32_t align) {
  return (v % align == 0) ? v : (v / align + 1) * align;
}

static void WriteImgV2DecryptedArchive(const imgd::Logger& log,
                                      const imgd::Options& opt,
                                      imgd::FileReader& r,
                                      const imgd::ImgArchive& arch,
                                      const imgd::KeySet& keys) {
  using namespace imgd;

  if (arch.kind != ArchiveKind::Fastman92GTASA_V4) {
    throw std::runtime_error("--make-decrypted-archive is currently supported only for fastman92_GTASA (v4) input");
  }

  fs::path in = arch.path;
  fs::path outImg = in.parent_path() / (in.stem().string() + "_decrypted.img");

  if (fs::exists(outImg) && !opt.overwrite) {
    throw std::runtime_error("Output archive exists (use --overwrite): " + outImg.string());
  }

  std::ofstream out(outImg, std::ios::binary | std::ios::trunc);
  if (!out) throw std::runtime_error("Failed to create output archive: " + outImg.string());

  const std::uint32_t nFiles = static_cast<std::uint32_t>(arch.entries.size());
  const std::uint32_t headerBytes = 8u + nFiles * 32u; // VER2 + nfiles + entries
  const std::uint32_t dataStartBytes = AlignUpU32(headerBytes, kSectorSize);
  const std::uint32_t dataStartBlocks = dataStartBytes / kSectorSize;

  // Reserve space for header (we'll backpatch entries after writing payloads).
  std::vector<std::uint8_t> header(dataStartBytes, 0);
  header[0] = 'V'; header[1] = 'E'; header[2] = 'R'; header[3] = '2';
  std::memcpy(header.data() + 4, &nFiles, 4);
  out.write(reinterpret_cast<const char*>(header.data()), static_cast<std::streamsize>(header.size()));

  std::vector<ImgV2DirEntry> dir;
  dir.reserve(arch.entries.size());

  std::uint32_t curBlock = dataStartBlocks;

  // Write payloads sequentially, decrypted+decompressed, unencrypted/uncompressed in output.
  for (std::size_t i = 0; i < arch.entries.size(); ++i) {
    const ImgEntry& e = arch.entries[i];
    std::string ext = GetExtLower(e.name);

    std::vector<std::uint8_t> decoded = DecodeEntryPayload(r, arch, e, keys, log, opt.debugDump, opt.outDir / "_debug");

    std::string why;
    if (!ValidateRenderWare(decoded, ext, why) && (ext == ".dff" || ext == ".txd")) {
      // Try override encType for this entry (same logic as extraction path).
      for (std::uint32_t encAlt : GetEncTypeCandidates(arch, e.encryptionType)) {
        if (encAlt == e.encryptionType) continue;
        try {
          ImgEntry alt = e;
          alt.encryptionType = encAlt;
          std::vector<std::uint8_t> decodedAlt = DecodeEntryPayload(r, arch, alt, keys, log, opt.debugDump, opt.outDir / "_debug");
          std::string whyAlt;
          if (ValidateRenderWare(decodedAlt, ext, whyAlt)) {
            log.Warn("Recovered RW decode by overriding encType for " + e.name + ": " +
                     std::to_string(e.encryptionType) + " -> " + std::to_string(encAlt));
            decoded = std::move(decodedAlt);
            break;
          }
        } catch (...) {
        }
      }
    }

    // Build v2 directory entry.
    ImgV2DirEntry de;
    de.positionBlocks = curBlock;

    const std::uint32_t sizeBytes = static_cast<std::uint32_t>(decoded.size());
    const std::uint32_t sizeBlocks = (sizeBytes == 0) ? 0 : ((sizeBytes + kSectorSize - 1) / kSectorSize);
    de.sizeBlocksLo = static_cast<std::uint16_t>(sizeBlocks & 0xFFFFu);
    de.sizeBlocksHi = static_cast<std::uint16_t>((sizeBlocks >> 16) & 0xFFFFu);

    std::string name = e.name;
    if (name.size() >= de.name.size()) {
      if (!opt.truncateNames) {
        throw std::runtime_error("Filename too long for IMG v2 (24 bytes including NUL): " + name + " (use --truncate-names)");
      }
      name.resize(de.name.size() - 1);
    }
    de.name.fill('\0');
    std::memcpy(de.name.data(), name.data(), name.size());
    dir.push_back(de);

    // Write bytes then pad to 2048.
    if (!decoded.empty()) {
      out.write(reinterpret_cast<const char*>(decoded.data()), static_cast<std::streamsize>(decoded.size()));
    }
    const std::uint32_t alignedSizeBytes = AlignUpU32(sizeBytes, kSectorSize);
    const std::uint32_t pad = alignedSizeBytes - sizeBytes;
    if (pad) {
      std::array<std::uint8_t, kSectorSize> zeros{};
      std::uint32_t left = pad;
      while (left) {
        const std::uint32_t chunk = std::min<std::uint32_t>(left, static_cast<std::uint32_t>(zeros.size()));
        out.write(reinterpret_cast<const char*>(zeros.data()), chunk);
        left -= chunk;
      }
    }

    curBlock += sizeBlocks;
  }

  // Backpatch directory entries into header area at offset 8.
  out.seekp(8, std::ios::beg);
  for (const ImgV2DirEntry& de : dir) {
    out.write(reinterpret_cast<const char*>(&de.positionBlocks), 4);
    out.write(reinterpret_cast<const char*>(&de.sizeBlocksLo), 2);
    out.write(reinterpret_cast<const char*>(&de.sizeBlocksHi), 2);
    out.write(reinterpret_cast<const char*>(de.name.data()), static_cast<std::streamsize>(de.name.size()));
  }

  out.flush();
  if (!out) throw std::runtime_error("Failed writing output archive: " + outImg.string());

  log.Info("Wrote decrypted IMG v2: " + outImg.string());
}

int main(int argc, char** argv) {
  using namespace imgd;

  Logger log;
  Options opt;
  int exitCode = 1;

  try {
    opt = ParseArgs(argc, argv);
    log.level = opt.verbose ? LogLevel::Debug : LogLevel::Info;

    KeySet keys;
    if (fs::exists(opt.keysPath)) {
      keys = LoadKeysJson(opt.keysPath, log);
    } else {
      log.Warn("keys.json not found: " + opt.keysPath.string());
      log.Warn("Create it from img-decryptor/keys.json.example (or pass --keys).");
    }

    FileReader r(opt.inputImg);
    log.Info("Input: " + opt.inputImg.string());
    log.Info("Size: " + std::to_string(r.size) + " bytes");

    std::optional<ImgArchive> arch;
    arch = TryParseFastman92V4(r, keys, log);
    if (!arch) arch = TryParseGTAIVV3(r, keys, log);
    if (!arch) throw std::runtime_error("Unsupported or unrecognized IMG format (v3/v4 only in this tool)");

    std::string kindStr = (arch->kind == ArchiveKind::Fastman92GTASA_V4) ? "fastman92_GTASA (v4)" : "GTAIV (v3)";
    log.Info("Detected: " + kindStr);
    log.Info("VersionId: " + std::to_string(arch->versionId));
    log.Info("Metadata encryptionType: " + std::to_string(arch->metadataEncryptionType));
    log.Info("Entries: " + std::to_string(arch->entries.size()));

    if (opt.makeDecryptedArchive) {
      // Write a standard GTA SA IMG v2 archive for maximum editor compatibility.
      WriteImgV2DecryptedArchive(log, opt, r, *arch, keys);
      exitCode = 0;
    } else {
      fs::path debugDir = opt.outDir / "_debug";
      EnsureDir(opt.outDir);

      std::size_t ok = 0;
      std::size_t decodeFailed = 0;
      std::size_t validationWarn = 0;
      std::size_t skippedExisting = 0;
      std::size_t skippedLogged = 0;
      std::size_t validatedOk = 0;
      int consecutiveRwValidationFailures = 0;

      for (std::size_t idx = 0; idx < arch->entries.size(); ++idx) {
        const ImgEntry& e = arch->entries[idx];
        if (!opt.onlyNameLower.empty() && ToLower(e.name) != opt.onlyNameLower) {
          continue;
        }
        try {
          std::string ext = GetExtLower(e.name);
          fs::path outPath = opt.outDir / SanitizeFilename(e.name);

          // Fast path: if output exists and we won't overwrite, skip all processing (decode/validate) for speed.
          if (!opt.probe && fs::exists(outPath) && !opt.overwrite) {
            ++skippedExisting;
            if (opt.verbose || skippedLogged < 10) {
              log.Warn("Skip existing (use --overwrite): " + outPath.string());
              ++skippedLogged;
            }
            continue;
          }

          std::vector<std::uint8_t> decoded = DecodeEntryPayload(r, *arch, e, keys, log, opt.debugDump, debugDir);

          std::string why;
          const bool isRwExt = (ext == ".dff" || ext == ".txd");
          bool rwValidated = false;
          if (!ValidateRenderWare(decoded, ext, why)) {
            bool recovered = false;
            if (isRwExt) {
              // Auto-recover common real-world issue: metadata says encType=X but payload is actually encType=Y.
              for (std::uint32_t encAlt : GetEncTypeCandidates(*arch, e.encryptionType)) {
                if (encAlt == e.encryptionType) continue;
                try {
                  ImgEntry alt = e;
                  alt.encryptionType = encAlt;
                  std::vector<std::uint8_t> decodedAlt = DecodeEntryPayload(r, *arch, alt, keys, log, opt.debugDump, debugDir);
                  std::string whyAlt;
                  if (ValidateRenderWare(decodedAlt, ext, whyAlt)) {
                    log.Warn("Recovered RW decode by overriding encType for " + e.name + ": " +
                             std::to_string(e.encryptionType) + " -> " + std::to_string(encAlt));
                    decoded = std::move(decodedAlt);
                    recovered = true;
                    break;
                  }
                  if (opt.verbose) {
                    log.Debug("RW recovery candidate failed for " + e.name + " encAlt=" + std::to_string(encAlt) + " (" + whyAlt + ")");
                  }
                } catch (const std::exception& ex) {
                  if (opt.verbose) {
                    log.Debug("RW recovery candidate threw for " + e.name + " encAlt=" + std::to_string(encAlt) + " (" + ex.what() + ")");
                  }
                } catch (...) {
                  // ignore and keep trying
                }
              }
            }

            if (recovered) {
              rwValidated = true;
            } else {
              log.Warn("Validation failed (exporting anyway): " + e.name + " (" + why + ") size=" + std::to_string(decoded.size()) +
                       " enc=" + std::to_string(e.encryptionType) +
                       " comp=" + std::to_string(e.compressionType) + " hexdump=" + HexDumpPrefix(decoded));
              if (opt.debugDump) {
                try {
                  WriteFileAtomic(debugDir / (SanitizeFilename(e.name) + ".invalid.bin"), decoded, true);
                } catch (...) {
                }
              }
              ++validationWarn;
              if (isRwExt) {
                ++consecutiveRwValidationFailures;
                if (validatedOk == 0 && consecutiveRwValidationFailures >= 3) {
                  throw std::runtime_error("Too many early RW validation failures; likely wrong key/mode");
                }
              }
            }
          } else if (isRwExt) {
            rwValidated = true;
          }

          SoftValidateNonRwByExt(log, decoded, ext, e.name);

          if (!opt.probe) {
            WriteFileAtomic(outPath, decoded, opt.overwrite);
          }

          ++ok;
          if (isRwExt && rwValidated) {
            ++validatedOk;
            consecutiveRwValidationFailures = 0;
          }
          if (opt.verbose) {
            log.Debug("OK: " + e.name + " (stored=" + std::to_string(e.storedSizeBytes) +
                      " decoded=" + std::to_string(decoded.size()) + " enc=" + std::to_string(e.encryptionType) +
                      " comp=" + std::to_string(e.compressionType) + ")");
          }
        } catch (const std::exception& ex) {
          ++decodeFailed;
          log.Error("Entry failed [" + std::to_string(idx) + "]: " + e.name + " (" + ex.what() + ")");
          const std::string ext2 = GetExtLower(e.name);
          if (ext2 == ".dff" || ext2 == ".txd") {
            ++consecutiveRwValidationFailures;
          }
          if (validatedOk == 0 && consecutiveRwValidationFailures >= 3) break; // likely wrong key/mode; stop early
          continue;
        }
      }

      if (!opt.verbose && skippedExisting > skippedLogged) {
        log.Info("Skipped existing files: " + std::to_string(skippedExisting) + " (use --overwrite)");
      }
      if (validationWarn) {
        log.Warn("Validation warnings: " + std::to_string(validationWarn) + " (use --debug-dump to inspect buffers)");
      }
      log.Info("Summary: ok=" + std::to_string(ok) + " decode_failed=" + std::to_string(decodeFailed));
      exitCode = (decodeFailed == 0) ? 0 : 2;
    }
  } catch (const std::exception& ex) {
    log.Error(ex.what());
    PrintUsage();
    exitCode = 1;
  }

  if (!opt.noPause) {
    std::cerr << "Press Enter to exit...";
    std::string line;
    std::getline(std::cin, line);
  }

  return exitCode;
}
