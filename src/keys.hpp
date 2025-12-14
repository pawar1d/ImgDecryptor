#pragma once

#include "log.hpp"
#include "util.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace imgd {

struct JsonValue {
  enum class Type { Null, Number, String, Array, Object };
  Type type = Type::Null;
  std::int64_t number = 0;
  std::string str;
  std::vector<JsonValue> array;
  std::map<std::string, JsonValue> object;
};

struct JsonParser {
  std::string_view s;
  size_t i = 0;

  explicit JsonParser(std::string_view input) : s(input) {}

  void SkipWs() {
    while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) ++i;
  }

  [[noreturn]] void Fail(const char* what) const {
    throw std::runtime_error(std::string("JSON parse error: ") + what);
  }

  bool Consume(char c) {
    SkipWs();
    if (i < s.size() && s[i] == c) {
      ++i;
      return true;
    }
    return false;
  }

  void Expect(char c) {
    if (!Consume(c)) {
      std::string msg = "expected '";
      msg += c;
      msg += "'";
      Fail(msg.c_str());
    }
  }

  std::string ParseString() {
    SkipWs();
    Expect('"');
    std::string out;
    while (i < s.size()) {
      char c = s[i++];
      if (c == '"') break;
      if (c == '\\') {
        if (i >= s.size()) Fail("unterminated escape");
        char e = s[i++];
        switch (e) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          default: Fail("unsupported escape");
        }
        continue;
      }
      out.push_back(c);
    }
    return out;
  }

  std::int64_t ParseInt() {
    SkipWs();
    bool neg = false;
    if (i < s.size() && s[i] == '-') {
      neg = true;
      ++i;
    }
    if (i >= s.size() || !std::isdigit(static_cast<unsigned char>(s[i]))) Fail("expected digit");
    std::int64_t val = 0;
    while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
      int d = s[i++] - '0';
      if (val > (std::numeric_limits<std::int64_t>::max() - d) / 10) Fail("integer overflow");
      val = val * 10 + d;
    }
    return neg ? -val : val;
  }

  JsonValue ParseValue() {
    SkipWs();
    if (i >= s.size()) Fail("unexpected EOF");
    if (s[i] == '{') return ParseObject();
    if (s[i] == '[') return ParseArray();
    if (s[i] == '"') {
      JsonValue v;
      v.type = JsonValue::Type::String;
      v.str = ParseString();
      return v;
    }
    if (s[i] == '-' || std::isdigit(static_cast<unsigned char>(s[i]))) {
      JsonValue v;
      v.type = JsonValue::Type::Number;
      v.number = ParseInt();
      return v;
    }
    if (StartsWith(s.substr(i), "null")) {
      i += 4;
      return JsonValue{};
    }
    Fail("unexpected token");
    return JsonValue{};
  }

  JsonValue ParseArray() {
    JsonValue v;
    v.type = JsonValue::Type::Array;
    Expect('[');
    SkipWs();
    if (Consume(']')) return v;
    while (true) {
      v.array.push_back(ParseValue());
      SkipWs();
      if (Consume(']')) break;
      Expect(',');
    }
    return v;
  }

  JsonValue ParseObject() {
    JsonValue v;
    v.type = JsonValue::Type::Object;
    Expect('{');
    SkipWs();
    if (Consume('}')) return v;
    while (true) {
      std::string key = ParseString();
      SkipWs();
      Expect(':');
      JsonValue val = ParseValue();
      v.object.emplace(std::move(key), std::move(val));
      SkipWs();
      if (Consume('}')) break;
      Expect(',');
    }
    return v;
  }
};

struct KeySet {
  std::optional<std::array<std::uint8_t, 32>> imgv3_gtaiv_aes;
  std::optional<std::array<std::uint8_t, 32>> fastman92_gtasa_var1;
  std::optional<std::array<std::uint8_t, 32>> fastman92_gtasa_var2;
};

inline std::array<std::uint8_t, 32> RequireKey32(const std::vector<std::uint8_t>& v) {
  if (v.size() != 32) throw std::runtime_error("Key must be 32 bytes");
  std::array<std::uint8_t, 32> out{};
  std::copy(v.begin(), v.end(), out.begin());
  return out;
}

inline std::optional<std::array<std::uint8_t, 32>> ParseKey32(const JsonValue& v) {
  if (v.type == JsonValue::Type::String) {
    return RequireKey32(ParseHexBytes(v.str));
  }
  if (v.type == JsonValue::Type::Array) {
    std::vector<std::uint8_t> bytes;
    bytes.reserve(v.array.size());
    for (const JsonValue& e : v.array) {
      if (e.type != JsonValue::Type::Number) throw std::runtime_error("Key array must contain numbers");
      if (e.number < 0 || e.number > 255) throw std::runtime_error("Key byte out of range (0..255)");
      bytes.push_back(static_cast<std::uint8_t>(e.number));
    }
    return RequireKey32(bytes);
  }
  return std::nullopt;
}

inline KeySet LoadKeysJson(const fs::path& p, const Logger& log) {
  KeySet keys;
  std::string text = ReadTextFile(p);
  JsonParser parser(text);
  JsonValue root = parser.ParseValue();
  if (root.type != JsonValue::Type::Object) throw std::runtime_error("keys.json must be a JSON object");

  auto get = [&](const char* k) -> const JsonValue* {
    auto it = root.object.find(k);
    if (it == root.object.end()) return nullptr;
    return &it->second;
  };

  if (const JsonValue* v = get("imgv3_gtaiv_aes")) keys.imgv3_gtaiv_aes = ParseKey32(*v);
  if (const JsonValue* v = get("fastman92_gtasa_var1")) keys.fastman92_gtasa_var1 = ParseKey32(*v);
  if (const JsonValue* v = get("fastman92_gtasa_var2")) keys.fastman92_gtasa_var2 = ParseKey32(*v);

  log.Info("Loaded keys from: " + p.string());
  return keys;
}

} // namespace imgd

