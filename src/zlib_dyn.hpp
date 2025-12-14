#pragma once

#include "log.hpp"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

#if defined(_WIN32)
#  include <windows.h>
#endif

namespace imgd {

#if defined(_WIN32)
struct ZlibDyn {
  using uLong = unsigned long;
  using uLongf = unsigned long;
  using Bytef = unsigned char;
  using uncompress_fn = int(__cdecl*)(Bytef* dest, uLongf* destLen, const Bytef* source, uLong sourceLen);

  HMODULE dll = nullptr;
  uncompress_fn uncompressPtr = nullptr;

  explicit ZlibDyn(const Logger& log) {
    dll = LoadLibraryA("zlib1.dll");
    if (!dll) {
      // Also try next to the executable (common for portable builds).
      wchar_t pathBuf[MAX_PATH]{};
      DWORD len = GetModuleFileNameW(nullptr, pathBuf, MAX_PATH);
      if (len && len < MAX_PATH) {
        std::filesystem::path exePath(pathBuf);
        std::filesystem::path candidate = exePath.parent_path() / L"zlib1.dll";
        dll = LoadLibraryW(candidate.c_str());
      }
    }
    if (!dll) {
      log.Warn("zlib1.dll not found; ZLIB decompression will fail if needed.");
      return;
    }
    uncompressPtr = reinterpret_cast<uncompress_fn>(GetProcAddress(dll, "uncompress"));
    if (!uncompressPtr) {
      FreeLibrary(dll);
      dll = nullptr;
      log.Warn("zlib1.dll loaded but uncompress not found");
    }
  }

  ZlibDyn(const ZlibDyn&) = delete;
  ZlibDyn& operator=(const ZlibDyn&) = delete;

  ~ZlibDyn() {
    if (dll) FreeLibrary(dll);
  }

  bool Available() const { return dll && uncompressPtr; }

  void Uncompress(std::vector<std::uint8_t>& dst, const std::vector<std::uint8_t>& src) const {
    if (!Available()) throw std::runtime_error("ZLIB not available (zlib1.dll missing)");
    if (dst.size() > std::numeric_limits<uLongf>::max() || src.size() > std::numeric_limits<uLong>::max()) {
      throw std::runtime_error("zlib buffer too large for uLong/uLongf");
    }
    uLongf destLen = static_cast<uLongf>(dst.size());
    int rc = uncompressPtr(reinterpret_cast<Bytef*>(dst.data()), &destLen,
                           reinterpret_cast<const Bytef*>(src.data()), static_cast<uLong>(src.size()));
    if (rc != 0) throw std::runtime_error("zlib uncompress failed (rc=" + std::to_string(rc) + ")");
    if (destLen != dst.size()) throw std::runtime_error("zlib uncompress produced unexpected size");
  }
};
#else
struct ZlibDyn {
  explicit ZlibDyn(const Logger&) {}
  bool Available() const { return false; }
  void Uncompress(std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&) const {
    throw std::runtime_error("ZLIB not available on this platform");
  }
};
#endif

} // namespace imgd
