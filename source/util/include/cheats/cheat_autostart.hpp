#pragma once

#include <mutex>
#include <set>
#include <string>

#include "cheats/cheat_engine.h"

namespace aniketos::cheats {

// The cheats that switch themselves on when their game starts. Kept by file name,
// cheat name and its position among cheats of the same name, so that a reordered
// cheat file does not switch on another cheat.
class CheatAutostart {
public:
  static CheatAutostart &instance();

  static std::string id(const std::string &path,
                        const aniketos_cheat_file_t &file, size_t index);

  bool has(const std::string &id);
  bool any();
  bool hasFile(const std::string &path);
  bool set(const std::string &id, bool on);
  bool removeTitle(const std::string &title_id);

private:
  void loadLocked();
  bool saveLocked(const std::set<std::string> &ids) const;

  std::mutex mu_;
  std::set<std::string> ids_;
  bool loaded_ = false;
};

void start_cheat_autostart();

}
