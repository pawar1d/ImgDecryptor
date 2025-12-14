#pragma once

#include "util.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

#if defined(_WIN32)
#  include <windows.h>
#endif

namespace imgd {

struct Options {
  fs::path inputImg;
  fs::path outDir;
  fs::path keysPath;
  std::string onlyNameLower;
  bool makeDecryptedArchive = false;
  bool truncateNames = false;
  bool noPause = false;
  bool verbose = false;
  bool probe = false;
  bool debugDump = false;
  bool overwrite = false;
};

inline void PrintUsage() {
  std::cerr
    << "Usage:\n"
    << "  img-decryptor.exe \"path\\\\archive.img\" [--out dir] [--keys keys.json] [--probe]\n"
    << "                    [--only filename.ext]\n"
    << "                    [--make-decrypted-archive] [--truncate-names]\n"
    << "                    [--verbose] [--debug-dump] [--overwrite] [--no-pause]\n";
}

inline fs::path GetExeDir() {
#if defined(_WIN32)
  wchar_t buf[MAX_PATH]{};
  DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
  if (!len || len >= MAX_PATH) return fs::current_path();
  fs::path p(buf);
  return p.parent_path();
#else
  return fs::current_path();
#endif
}

inline Options ParseArgs(int argc, char** argv) {
  Options opt;
  int i = 1;
  if (argc >= 2) {
    std::string first = argv[1];
    if (!first.empty() && first[0] != '-') {
      opt.inputImg = fs::path(argv[1]);
      i = 2;
    }
  }
  for (; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--out" && i + 1 < argc) {
      opt.outDir = fs::path(argv[++i]);
    } else if (a == "--keys" && i + 1 < argc) {
      opt.keysPath = fs::path(argv[++i]);
    } else if (a == "--only" && i + 1 < argc) {
      opt.onlyNameLower = ToLower(std::string(argv[++i]));
    } else if (a == "--no-pause") {
      opt.noPause = true;
    } else if (a == "--make-decrypted-archive") {
      opt.makeDecryptedArchive = true;
    } else if (a == "--truncate-names") {
      opt.truncateNames = true;
    } else if (a == "--verbose") {
      opt.verbose = true;
    } else if (a == "--probe") {
      opt.probe = true;
    } else if (a == "--debug-dump") {
      opt.debugDump = true;
    } else if (a == "--overwrite") {
      opt.overwrite = true;
    } else if (a == "--help" || a == "-h" || a == "/?") {
      PrintUsage();
      std::exit(0);
    } else {
      throw std::runtime_error("Unknown arg: " + a);
    }
  }

  if (opt.inputImg.empty()) {
    throw std::runtime_error("No input .img provided");
  }

  if (opt.outDir.empty()) {
    fs::path base = opt.inputImg.stem();
    opt.outDir = fs::path("out") / base;
  }

  if (opt.keysPath.empty()) {
    fs::path exeDir = GetExeDir();
    fs::path p1 = exeDir / "keys.json";
    fs::path p2 = fs::current_path() / "keys.json";
    if (fs::exists(p1)) opt.keysPath = p1;
    else if (fs::exists(p2)) opt.keysPath = p2;
    else opt.keysPath = p1; // default location used in error message
  }

  return opt;
}

} // namespace imgd
