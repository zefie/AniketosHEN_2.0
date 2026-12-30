#include "cheats/cheat_autostart.hpp"

#include <aniketos/fs.h>
#include <aniketos/notify.h>
#include <aniketos/proc_query.h>

#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <pthread.h>
#include <string>
#include <unistd.h>
#include <vector>

#include "cheats/cheat_service.hpp"
#include "cheats/i_memory_backend.hpp"
#include "cheats/runtime.h"
#include "connect/http.hpp"
#include "onion_cjson.hpp"
#include "util_platform.h"

extern "C" {
int sceKernelGetProcessName(int pid, char *name);
int sceKernelGetAppInfo(int pid, void *info);
int sceSystemServiceGetAppIdOfRunningBigApp(void);
int sceSystemServiceGetAppTitleId(int app_id, char *title_id);
}

namespace aniketos::cheats {
namespace {

constexpr const char *kPath = ANIKETOS_DATA_ROOT "/cheat_autostart.json";
constexpr const char *kMarkerPath = ANIKETOS_DATA_ROOT "/cheat_autostart.running";
constexpr useconds_t kIdlePollUs = 200 * 1000;
constexpr useconds_t kApplyPollUs = 50 * 1000;
constexpr auto kGiveUp = std::chrono::seconds(60);
// A new process carries another name until its own program is loaded, so a game
// without a match is looked at again for this long.
constexpr auto kSettle = std::chrono::seconds(15);

using Clock = std::chrono::steady_clock;

void flush(const char *path) {
  const int fd = open(path, O_RDONLY);
  if (fd < 0)
    return;
  (void)fsync(fd);
  close(fd);
}

std::string read_text(const char *path) {
  std::ifstream input(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(input)),
                     std::istreambuf_iterator<char>());
}

// Names the game on the disk while its memory is being touched. If the console
// stops there, the file is still present at the next start.
class RunMarker {
public:
  ~RunMarker() {
    if (!set_)
      return;
    unlink(kMarkerPath);
    flush(ANIKETOS_DATA_ROOT);
  }

  bool set(const std::string &title_id) {
    set_ = write_file_atomic(kMarkerPath, title_id.data(), title_id.size());
    if (set_) {
      flush(kMarkerPath);
      flush(ANIKETOS_DATA_ROOT);
    }
    return set_;
  }

private:
  bool set_ = false;
};

void recover_from_stop() {
  if (access(kMarkerPath, F_OK) != 0)
    return;
  const std::string title_id = read_text(kMarkerPath);
  if (!title_id.empty()) {
    if (!CheatAutostart::instance().removeTitle(title_id))
      return;
    aniketos_notify(true, "notify.cheats.autostart_stopped", title_id.c_str());
  }
  unlink(kMarkerPath);
  flush(ANIKETOS_DATA_ROOT);
}

std::string join(const std::vector<std::string> &names) {
  std::string text;
  for (const std::string &name : names)
    text += (text.empty() ? "" : ", ") + name;
  return text;
}

bool running_game(const aniketos_bigapp_process_t &process,
                  CheatRequest &request) {
  char title_id[32] = {};
  char version[32] = {};
  if (sceSystemServiceGetAppTitleId(process.appid, title_id) != 0)
    return false;
  title_id[sizeof(title_id) - 1] = '\0';
  if (!title_id[0] ||
      util_resolve_game_version(title_id, version, sizeof(version)) < 0)
    return false;
  request.mode = CheatViewMode::Runtime;
  request.game = {title_id, version};
  request.process = ProcessIdentity{process.pid, process.appid,
                                    process.process_name,
                                    process.session_generation};
  return true;
}

bool still_the_same(const ProcessIdentity &process) {
  char name[ANIKETOS_PROC_PROCESS_NAME_LEN] = {};
  if (sceKernelGetProcessName(process.pid, name) != 0)
    return false;
  name[sizeof(name) - 1] = '\0';
  return process.process_name == name;
}

// False: nothing was done and the game may be looked at again.
bool apply_to(const CheatRequest &request) {
  CheatService &service = CheatService::instance();
  const auto deadline = Clock::now() + kGiveUp;
  if (!service.beginAutostart(request))
    return false;
  RunMarker marker;
  if (util_system_fw_major() >= kExecuteOnlyFirmware &&
      !marker.set(request.game.title_id)) {
    aniketos_notify(true, "notify.cheats.autostart_failed",
                    request.game.title_id.c_str());
    return true;
  }
  AutostartResult result;
  while (aniketos_proc_is_alive(request.process->pid)) {
    if (result.empty() && !still_the_same(*request.process))
      return false;
    const bool last = Clock::now() >= deadline;
    if (service.stepAutostart(*request.process, last, result) == 0)
      break;
    usleep(kApplyPollUs);
  }
  if (!aniketos_proc_is_alive(request.process->pid))
    return true;
  if (!result.on.empty()) {
    web::sse_broadcast("changed", "{\"domain\":\"cheats\"}");
    aniketos_notify(true, "notify.cheats.autostart_on", join(result.on).c_str());
  }
  if (!result.failed.empty())
    aniketos_notify(true, "notify.cheats.autostart_failed",
                    join(result.failed).c_str());
  if (!result.blocked.empty())
    aniketos_notify(true, "notify.cheats.protected",
                    join(result.blocked).c_str());
  return true;
}

void *watch(void *) {
  recover_from_stop();
  pid_t seen_pid = 0;
  uint64_t seen_generation = 0;
  bool done = false;
  Clock::time_point first_seen{};
  for (;; usleep(kIdlePollUs)) {
    if (!CheatAutostart::instance().any())
      continue;
    aniketos_bigapp_process_t process{};
    const int found = aniketos_resolve_running_bigapp(&process);
    if ((found != 0 && found != -2) || process.pid <= 0 ||
        process.session_generation == 0 || !process.process_name[0])
      continue;
    if (process.pid != seen_pid ||
        process.session_generation != seen_generation) {
      seen_pid = process.pid;
      seen_generation = process.session_generation;
      first_seen = Clock::now();
      done = false;
    }
    if (done)
      continue;
    CheatRequest request;
    done = (running_game(process, request) && apply_to(request)) ||
           Clock::now() - first_seen >= kSettle;
  }
  return nullptr;
}

}

CheatAutostart &CheatAutostart::instance() {
  static CheatAutostart store;
  return store;
}

std::string CheatAutostart::id(const std::string &path,
                               const aniketos_cheat_file_t &file,
                               size_t index) {
  if (file.cheats == nullptr || index >= file.cheat_count)
    return {};
  const std::string name = file.cheats[index].name;
  size_t same = 0;
  for (size_t i = 0; i < index; ++i)
    same += name == file.cheats[i].name ? 1 : 0;
  const size_t slash = path.rfind('/');
  return (slash == std::string::npos ? path : path.substr(slash + 1)) + "|" +
         std::to_string(same) + "|" + name;
}

void CheatAutostart::loadLocked() {
  if (loaded_)
    return;
  loaded_ = true;
  const std::string text = read_text(kPath);
  if (text.empty())
    return;
  onion_cjson::Root root(text);
  const cJSON *list = root ? onion_cjson::item(root.get(), "cheats") : nullptr;
  if (!cJSON_IsArray(list))
    return;
  const cJSON *entry = nullptr;
  cJSON_ArrayForEach(entry, list) {
    if (cJSON_IsString(entry) && entry->valuestring[0])
      ids_.insert(entry->valuestring);
  }
}

bool CheatAutostart::saveLocked(const std::set<std::string> &ids) const {
  cJSON *root = cJSON_CreateObject();
  cJSON *list = cJSON_AddArrayToObject(root, "cheats");
  for (const std::string &id : ids)
    cJSON_AddItemToArray(list, cJSON_CreateString(id.c_str()));
  const std::string text = onion_cjson::print_owned(root);
  return !text.empty() && write_file_atomic(kPath, text.data(), text.size());
}

bool CheatAutostart::has(const std::string &id) {
  std::lock_guard<std::mutex> lock(mu_);
  loadLocked();
  return ids_.count(id) != 0;
}

bool CheatAutostart::any() {
  std::lock_guard<std::mutex> lock(mu_);
  loadLocked();
  return !ids_.empty();
}

bool CheatAutostart::hasFile(const std::string &path) {
  const size_t slash = path.rfind('/');
  const std::string prefix =
      (slash == std::string::npos ? path : path.substr(slash + 1)) + "|";
  std::lock_guard<std::mutex> lock(mu_);
  loadLocked();
  const auto found = ids_.lower_bound(prefix);
  return found != ids_.end() && found->starts_with(prefix);
}

bool CheatAutostart::set(const std::string &id, bool on) {
  if (id.empty())
    return false;
  std::lock_guard<std::mutex> lock(mu_);
  loadLocked();
  std::set<std::string> next = ids_;
  if (on)
    next.insert(id);
  else
    next.erase(id);
  if (next == ids_)
    return true;
  if (!saveLocked(next))
    return false;
  ids_ = std::move(next);
  return true;
}

bool CheatAutostart::removeTitle(const std::string &title_id) {
  std::lock_guard<std::mutex> lock(mu_);
  loadLocked();
  const size_t before = ids_.size();
  std::erase_if(ids_, [&](const std::string &id) {
    aniketos_cheat_filename_t parts{};
    return aniketos_cheat_parse_filename(id.substr(0, id.find('|')).c_str(),
                                         &parts) == 0 &&
           title_id == parts.title_id;
  });
  return ids_.size() == before || saveLocked(ids_);
}

void start_cheat_autostart() {
  aniketos_proc_set_sce_hooks(
      [](int pid, char *name) -> int {
        return sceKernelGetProcessName(pid, name);
      },
      [](pid_t pid, void *info) -> int {
        return sceKernelGetAppInfo(pid, info);
      },
      []() -> int { return sceSystemServiceGetAppIdOfRunningBigApp(); });
  pthread_t thread{};
  if (pthread_create(&thread, nullptr, watch, nullptr) == 0)
    pthread_detach(thread);
}

}
