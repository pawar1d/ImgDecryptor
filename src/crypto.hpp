#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

#if defined(_WIN32)
#  include <windows.h>
#  include <bcrypt.h>
#endif

namespace imgd {

enum class CryptoMethod {
  None,
  AesEcbOnce,
  AesEcbIter16,
};

struct CryptoTransform {
  CryptoMethod method = CryptoMethod::None;
  std::array<std::uint8_t, 32> key{};
};

#if defined(_WIN32)
struct BCryptAesEcb {
  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_KEY_HANDLE key = nullptr;
  std::vector<std::uint8_t> keyObject;

  explicit BCryptAesEcb(const std::array<std::uint8_t, 32>& keyBytes) {
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    if (st != 0) throw std::runtime_error("BCryptOpenAlgorithmProvider failed");

    st = BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    if (st != 0) throw std::runtime_error("BCryptSetProperty(CHAIN_MODE_ECB) failed");

    DWORD objLen = 0;
    DWORD cb = 0;
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0);
    if (st != 0 || cb != sizeof(objLen)) throw std::runtime_error("BCryptGetProperty(OBJECT_LENGTH) failed");
    keyObject.resize(objLen);

    st = BCryptGenerateSymmetricKey(alg, &key, keyObject.data(), static_cast<ULONG>(keyObject.size()),
                                    const_cast<PUCHAR>(keyBytes.data()), static_cast<ULONG>(keyBytes.size()), 0);
    if (st != 0) throw std::runtime_error("BCryptGenerateSymmetricKey failed");
  }

  BCryptAesEcb(const BCryptAesEcb&) = delete;
  BCryptAesEcb& operator=(const BCryptAesEcb&) = delete;

  ~BCryptAesEcb() {
    if (key) BCryptDestroyKey(key);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  }

  void DecryptBlocks(const std::uint8_t* src, std::uint8_t* dst, size_t bytes) {
    if (bytes % 16 != 0) throw std::runtime_error("AES ECB requires 16-byte blocks");
    ULONG outLen = 0;
    NTSTATUS st = BCryptDecrypt(key,
                               const_cast<PUCHAR>(src), static_cast<ULONG>(bytes),
                               nullptr,
                               nullptr, 0,
                               dst, static_cast<ULONG>(bytes),
                               &outLen, 0);
    if (st != 0 || outLen != bytes) throw std::runtime_error("BCryptDecrypt failed");
  }
};
#endif

inline void DecryptBuffer(const CryptoTransform& tr, const std::uint8_t* src, std::uint8_t* dst, size_t size) {
  if (tr.method == CryptoMethod::None) {
    std::memcpy(dst, src, size);
    return;
  }
#if !defined(_WIN32)
  (void)tr;
  (void)src;
  (void)dst;
  (void)size;
  throw std::runtime_error("AES modes require Windows build (BCrypt)");
#else
  const size_t blockSize = 16;
  const size_t n = (size / blockSize) * blockSize;

  BCryptAesEcb aes(tr.key);

  if (tr.method == CryptoMethod::AesEcbOnce) {
    if (n) aes.DecryptBlocks(src, dst, n);
  } else if (tr.method == CryptoMethod::AesEcbIter16) {
    if (n) {
      std::vector<std::uint8_t> tmp1(n), tmp2(n);
      const std::uint8_t* curSrc = src;
      std::uint8_t* curDst = tmp1.data();
      for (int round = 0; round < 16; ++round) {
        aes.DecryptBlocks(curSrc, curDst, n);
        // ping-pong buffers
        if (curSrc == src) {
          curSrc = tmp1.data();
          curDst = tmp2.data();
        } else if (curSrc == tmp1.data()) {
          curSrc = tmp2.data();
          curDst = tmp1.data();
        } else {
          curSrc = tmp1.data();
          curDst = tmp2.data();
        }
      }
      // After 16 rounds, output is in tmp2.
      std::memcpy(dst, tmp2.data(), n);
    }
  } else {
    throw std::runtime_error("Unsupported crypto method");
  }

  if (size > n) {
    std::memcpy(dst + n, src + n, size - n);
  }
#endif
}

} // namespace imgd

