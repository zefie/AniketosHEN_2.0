#include "cheats/i_memory_backend.hpp"

#include <sys/mman.h>

#include <aniketos/proc_dmap.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#include "pt.h"

namespace aniketos::cheats {
namespace {

constexpr uint64_t kPageSize = 0x4000ULL;
constexpr uint32_t kKdirectMinFirmware = 0x840;

uint64_t pageAlignDown(uint64_t value) {
  return value & ~(kPageSize - 1ULL);
}

uint64_t pageAlignUp(uint64_t value) {
  return (value + kPageSize - 1ULL) & ~(kPageSize - 1ULL);
}

int mapCodeCaveCommon(pid_t pid, uint64_t addr, size_t len) {
  if (len == 0) {
    return -1;
  }
  const uint64_t page_start = pageAlignDown(addr);
  const uint64_t page_end = pageAlignUp(addr + len);
  const size_t page_length = static_cast<size_t>(page_end - page_start);

  if (pt_attach_proc(pid) < 0) {
    return -1;
  }

  const intptr_t mapped =
      pt_mmap(pid, static_cast<intptr_t>(page_start), page_length,
              PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (mapped != static_cast<intptr_t>(page_start)) {
    if (mapped >= 0) {
      pt_munmap(pid, mapped, page_length);
    }
    pt_detach_proc(pid, 0);
    return -1;
  }

  if (kernel_mprotect(pid, page_start, page_length,
                      PROT_READ | PROT_WRITE | PROT_EXEC) < 0) {
    pt_munmap(pid, static_cast<intptr_t>(page_start), page_length);
    pt_detach_proc(pid, 0);
    return -1;
  }

  pt_detach_proc(pid, 0);
  return 0;
}

class MdbgBackend final : public IMemoryBackend {
public:
  int read(pid_t pid, uint64_t addr, void *buf, size_t len) override {
    return mdbg_copyout(pid, static_cast<intptr_t>(addr), buf, len);
  }

  int write(pid_t pid, uint64_t addr, const void *buf, size_t len) override {
    return mdbg_copyin(pid, buf, static_cast<intptr_t>(addr), len);
  }

  int mapCodeCave(pid_t pid, uint64_t addr, size_t len) override {
    return mapCodeCaveCommon(pid, addr, len);
  }
};

class KdirectBackend final : public IMemoryBackend {
public:
  explicit KdirectBackend(bool guarded) : guarded_(guarded) {}

  int read(pid_t pid, uint64_t addr, void *buf, size_t len) override {
    return mayTouch(pid, addr, len)
               ? aniketos_proc_copyout(pid, addr, buf, len)
               : -1;
  }

  int write(pid_t pid, uint64_t addr, const void *buf, size_t len) override {
    return mayTouch(pid, addr, len)
               ? aniketos_proc_copyin(pid, addr, buf, len)
               : -1;
  }

  int mapCodeCave(pid_t pid, uint64_t addr, size_t len) override {
    return mapCodeCaveCommon(pid, addr, len);
  }

  bool isProtected(pid_t pid, uint64_t addr, size_t len) override {
    return guarded_ && aniketos_proc_is_execute_only(pid, addr, len) == 1;
  }

private:
  // A page that is not loaded or cannot be judged counts as no.
  bool mayTouch(pid_t pid, uint64_t addr, size_t len) const {
    return !guarded_ || aniketos_proc_is_execute_only(pid, addr, len) == 0;
  }

  const bool guarded_;
};

}

std::unique_ptr<IMemoryBackend> MemoryBackendFactory::create(uint32_t fw_major) {
  if (fw_major >= kKdirectMinFirmware) {
    return std::make_unique<KdirectBackend>(fw_major >= kExecuteOnlyFirmware);
  }
  return std::make_unique<MdbgBackend>();
}

}
