#pragma once

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "cheats/cheat_applier.hpp"
#include "cheats/cheat_engine.h"
#include "cheats/cheat_repository.hpp"
#include "cheats/cheat_types.hpp"
#include "cheats/runtime.h"

namespace aniketos::cheats {

struct LoadedCheatFile {
  std::string path;
  FileSignature signature;
  aniketos_cheat_filename_t filename{};
  aniketos_cheat_file_t file{};

  LoadedCheatFile() { file.master_code_id = -1; }
  ~LoadedCheatFile() { aniketos_cheat_file_clear(&file); }
  LoadedCheatFile(const LoadedCheatFile &) = delete;
  LoadedCheatFile &operator=(const LoadedCheatFile &) = delete;
};

struct AutostartResult {
  std::vector<std::string> on;
  std::vector<std::string> failed;
  std::vector<std::string> blocked; // the game's code is execute-only

  bool empty() const { return on.empty() && failed.empty() && blocked.empty(); }
};

class CheatService {
public:
  static CheatService &instance();

  void ensureDir();
  int exportList(const CheatRequest &request, const std::string &out_path);
  int exportListJson(const CheatRequest &request, std::string &json);

  int toggle(const std::string &session_id, const std::string &cheat_key,
             bool enabled, std::string &status);

  // Works without the game running; it changes the next start, not this one.
  int setAutostart(const std::string &cheat_key, bool on, std::string &status);

  bool beginAutostart(const CheatRequest &request);
  // Switches on what is ready and returns how many cheats still wait. `last`
  // tries the waiting ones anyway, as a press on their switch would.
  size_t stepAutostart(const ProcessIdentity &process, bool last,
                       AutostartResult &result);

  CheatService(const CheatService &) = delete;
  CheatService &operator=(const CheatService &) = delete;

private:
  struct RuntimeState {
    GameKey game;
    ProcessIdentity process;
    std::string session_id;
    game_context_t context{};
    std::vector<std::unique_ptr<LoadedCheatFile>> files;
    CheatApplier applier;
    std::vector<std::pair<LoadedCheatFile *, size_t>> autostart;
  };

  CheatService();
  ~CheatService();

  int writeListJson(const CheatListMetadata &metadata,
                    const std::vector<std::unique_ptr<LoadedCheatFile>> &files,
                    std::string &body) const;
  int ensureRuntimeLocked(const CheatRequest &request);
  bool disableRuntimeLocked(const char *reason);
  void clearRuntimeLocked();

  mutable std::mutex mu_;
  std::unique_ptr<RuntimeState> runtime_;
  uint64_t next_session_id_ = 1;
};

}
