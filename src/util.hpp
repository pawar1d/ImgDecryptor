#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace imgd {
namespace fs = std::filesystem;

inline std::string ToLower(std::string s) {
  for (char& c : s) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return s;
}

inline bool StartsWith(std::string_view s, std::string_view prefix) {
  return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

inline std::string HexDumpPrefix(const std::vector<std::uint8_t>& data, size_t maxBytes = 64) {
  std::ostringstream oss;
  oss << std::hex;
  size_t n = std::min(maxBytes, data.size());
  for (size_t i = 0; i < n; ++i) {
    if (i) oss << ' ';
    oss.width(2);
    oss.fill('0');
    oss << static_cast<unsigned int>(data[i]);
  }
  return oss.str();
}

inline std::string SanitizeFilename(std::string name) {
  // Prevent directory traversal and invalid Windows path chars.
  for (char& c : name) {
    if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
      c = '_';
    }
  }
  if (name.empty()) name = "unnamed.bin";
  return name;
}

inline std::string GetExtLower(const std::string& filename) {
  auto pos = filename.find_last_of('.');
  if (pos == std::string::npos) return {};
  return ToLower(filename.substr(pos));
}

struct FileReader {
  fs::path path;
  std::ifstream file;
  std::uint64_t size = 0;

  explicit FileReader(const fs::path& p) : path(p) {
    file.open(path, std::ios::binary);
    if (!file) {
      throw std::runtime_error("Failed to open: " + path.string());
    }
    file.seekg(0, std::ios::end);
    auto endPos = file.tellg();
    if (endPos < 0) {
      throw std::runtime_error("Failed to get file size: " + path.string());
    }
    size = static_cast<std::uint64_t>(endPos);
    file.seekg(0, std::ios::beg);
  }

  void ReadAt(std::uint64_t offset, void* out, size_t bytes) {
    if (offset + bytes > size) {
      throw std::runtime_error("Read out of range");
    }
    file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!file) throw std::runtime_error("seekg failed");
    file.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(bytes));
    if (file.gcount() != static_cast<std::streamsize>(bytes)) {
      throw std::runtime_error("read failed");
    }
  }

  std::vector<std::uint8_t> ReadVec(std::uint64_t offset, size_t bytes) {
    std::vector<std::uint8_t> buf(bytes);
    if (bytes) ReadAt(offset, buf.data(), bytes);
    return buf;
  }
};

inline void EnsureDir(const fs::path& dir) {
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) {
    throw std::runtime_error("Failed to create directory: " + dir.string() + " (" + ec.message() + ")");
  }
}

inline void WriteFileAtomic(const fs::path& path, const std::vector<std::uint8_t>& data, bool overwrite) {
  fs::path parent = path.parent_path();
  if (!parent.empty()) {
    EnsureDir(parent);
  }

  if (fs::exists(path) && !overwrite) {
    throw std::runtime_error("Output file exists (use --overwrite): " + path.string());
  }

  fs::path tmp = path;
  tmp += ".tmp";
  for (int i = 0; i < 100; ++i) {
    fs::path candidate = tmp;
    if (i) candidate += ("." + std::to_string(i));
    if (!fs::exists(candidate)) {
      tmp = candidate;
      break;
    }
  }

  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Failed to open for write: " + tmp.string());
    if (!data.empty()) {
      out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
      if (!out) throw std::runtime_error("Failed to write: " + tmp.string());
    }
  }

  if (fs::exists(path) && overwrite) {
    std::error_code ec;
    fs::remove(path, ec);
    if (ec) throw std::runtime_error("Failed to remove existing: " + path.string() + " (" + ec.message() + ")");
  }

  std::error_code ec;
  fs::rename(tmp, path, ec);
  if (!ec) return;

  // Fallback: copy then delete.
  fs::copy_file(tmp, path, fs::copy_options::overwrite_existing, ec);
  if (ec) throw std::runtime_error("Failed to move into place: " + path.string() + " (" + ec.message() + ")");
  fs::remove(tmp, ec);
}

inline std::string ReadTextFile(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) throw std::runtime_error("Failed to open: " + p.string());
  std::ostringstream oss;
  oss << in.rdbuf();
  return oss.str();
}

inline int HexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

inline std::vector<std::uint8_t> ParseHexBytes(std::string_view hex) {
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  int hi = -1;
  for (char c : hex) {
    if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
    int n = HexNibble(c);
    if (n < 0) throw std::runtime_error("Invalid hex digit in key");
    if (hi < 0) {
      hi = n;
    } else {
      out.push_back(static_cast<std::uint8_t>((hi << 4) | n));
      hi = -1;
    }
  }
  if (hi >= 0) throw std::runtime_error("Odd hex length in key");
  return out;
}

inline std::uint32_t ReadU32LE(const std::uint8_t* p) {
  return (static_cast<std::uint32_t>(p[0])      ) |
         (static_cast<std::uint32_t>(p[1]) <<  8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint16_t ReadU16LE(const std::uint8_t* p) {
  return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

inline std::string ReadNullTerminated(const char* buf, size_t maxLen) {
  size_t len = 0;
  while (len < maxLen && buf[len] != '\0') ++len;
  return std::string(buf, buf + len);
}

inline bool LooksAsciiFixedString(const char* buf, size_t maxLen) {
  bool sawNull = false;
  for (size_t i = 0; i < maxLen; ++i) {
    unsigned char c = static_cast<unsigned char>(buf[i]);
    if (c == 0) { sawNull = true; break; }
    if (c < 0x20 || c > 0x7E) return false;
  }
  return sawNull;
}

} // namespace imgd
