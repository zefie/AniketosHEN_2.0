#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <sys/types.h>

namespace aniketos::cheats {

class IMemoryBackend {
public:
  virtual ~IMemoryBackend() = default;

  virtual int read(pid_t pid, uint64_t addr, void *buf, size_t len) = 0;
  virtual int write(pid_t pid, uint64_t addr, const void *buf, size_t len) = 0;
  virtual int mapCodeCave(pid_t pid, uint64_t addr, size_t len) = 0;

  // The range is known to be execute-only; read and write refuse it.
  virtual bool isProtected(pid_t, uint64_t, size_t) { return false; }
};

// From here on touching execute-only game code may stop the whole console.
constexpr uint32_t kExecuteOnlyFirmware = 0x1440;

class MemoryBackendFactory {
public:
  static std::unique_ptr<IMemoryBackend> create(uint32_t fw_major);
};

}
