#pragma once

#include "crypto.hpp"
#include "keys.hpp"

#include <cstdint>
#include <stdexcept>
#include <string>

namespace imgd {

inline CryptoTransform CryptoForFastman92(std::uint32_t encType, const KeySet& keys) {
  CryptoTransform tr;
  if (encType == 0) {
    tr.method = CryptoMethod::None;
    return tr;
  }
  if (encType == 1) {
    if (!keys.fastman92_gtasa_var1) throw std::runtime_error("Missing key: fastman92_gtasa_var1");
    tr.method = CryptoMethod::AesEcbOnce;
    tr.key = *keys.fastman92_gtasa_var1;
    return tr;
  }
  if (encType == 2) {
    if (!keys.fastman92_gtasa_var2) throw std::runtime_error("Missing key: fastman92_gtasa_var2");
    tr.method = CryptoMethod::AesEcbOnce;
    tr.key = *keys.fastman92_gtasa_var2;
    return tr;
  }
  throw std::runtime_error("Unsupported fastman92 encryptionType id: " + std::to_string(encType));
}

inline CryptoTransform CryptoForV3(std::uint32_t encType, const KeySet& keys) {
  CryptoTransform tr;
  if (encType == 0) {
    tr.method = CryptoMethod::None;
    return tr;
  }
  if (encType == 1) {
    if (!keys.imgv3_gtaiv_aes) throw std::runtime_error("Missing key: imgv3_gtaiv_aes");
    tr.method = CryptoMethod::AesEcbIter16;
    tr.key = *keys.imgv3_gtaiv_aes;
    return tr;
  }
  throw std::runtime_error("Unsupported v3 encryptionType id: " + std::to_string(encType));
}

} // namespace imgd

