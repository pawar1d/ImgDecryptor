#pragma once

#include <iostream>
#include <string>

namespace imgd {

enum class LogLevel {
  Debug = 0,
  Info = 1,
  Warn = 2,
  Error = 3,
};

struct Logger {
  LogLevel level = LogLevel::Info;

  void Log(LogLevel msgLevel, const std::string& msg) const {
    if (static_cast<int>(msgLevel) < static_cast<int>(level)) {
      return;
    }
    const char* tag = "INFO";
    switch (msgLevel) {
      case LogLevel::Debug: tag = "DEBUG"; break;
      case LogLevel::Info: tag = "INFO"; break;
      case LogLevel::Warn: tag = "WARN"; break;
      case LogLevel::Error: tag = "ERROR"; break;
    }
    std::cerr << "[" << tag << "] " << msg << "\n";
  }

  void Debug(const std::string& msg) const { Log(LogLevel::Debug, msg); }
  void Info(const std::string& msg) const { Log(LogLevel::Info, msg); }
  void Warn(const std::string& msg) const { Log(LogLevel::Warn, msg); }
  void Error(const std::string& msg) const { Log(LogLevel::Error, msg); }
};

} // namespace imgd

