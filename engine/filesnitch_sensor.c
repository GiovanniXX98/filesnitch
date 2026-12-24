#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_PENDING 64
#define MAX_PREFIXES 16
#define MAX_MOUNTS 16
#define PERM_TIMEOUT_SEC 15
#define DEDUP_SLOTS 128

typedef struct {
    bool active;
    uint64_t req_id;
    int fd;
    pid_t pid;
    time_t deadline;
} pending_req_t;

typedef struct {
    pid_t pid;
    uint64_t mask;
    char path[PATH_MAX];
    uint64_t ts_ms;
} dedup_entry_t;

static volatile sig_atomic_t keep_running = 1;

static pid_t self_pid = 0;
static pid_t daemon_pid = 0;
static pid_t ui_pid = 0;
static bool gatekeeper_enabled = false;
static int default_timeout_decision = FAN_ALLOW;

static char workspace_path[PATH_MAX] = "";
static size_t workspace_len = 0;

static char watched_prefixes[MAX_PREFIXES][PATH_MAX];
static size_t watched_prefix_lens[MAX_PREFIXES];
static int num_watched_prefixes = 0;

static pending_req_t pending[MAX_PENDING];
static uint64_t next_req_id = 1;
static dedup_entry_t dedup_cache[DEDUP_SLOTS];
static int dedup_idx = 0;

static void handle_sig(int sig) {
    (void)sig;
    keep_running = 0;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static void json_escape(const char *src, char *dst, size_t dst_size) {
    size_t j = 0;
    if (!src || dst_size == 0) {
        if (dst_size > 0) dst[0] = '\0';
        return;
    }
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 3 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 3 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 3 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static bool starts_with_dir(const char *path, const char *prefix, size_t plen) {
    if (plen == 0) return false;
    if (plen == 1 && prefix[0] == '/') return path[0] == '/';
    if (strncmp(path, prefix, plen) != 0) return false;
    return (path[plen] == '\0' || path[plen] == '/');
}

static void set_watched_prefixes(const char *spec) {
    num_watched_prefixes = 0;
    if (!spec || !spec[0]) return;
    char buf[4096];
    strncpy(buf, spec, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    char *saveptr = NULL;
    char *tok = strtok_r(buf, ":", &saveptr);
    while (tok && num_watched_prefixes < MAX_PREFIXES) {
        size_t len = strlen(tok);
        while (len > 1 && tok[len - 1] == '/') {
            tok[len - 1] = '\0';
            len--;
        }
        if (len > 0) {
            strncpy(watched_prefixes[num_watched_prefixes], tok, PATH_MAX - 1);
            watched_prefixes[num_watched_prefixes][PATH_MAX - 1] = '\0';
            watched_prefix_lens[num_watched_prefixes] = len;
            num_watched_prefixes++;
        }
        tok = strtok_r(NULL, ":", &saveptr);
    }
}

static void set_workspace(const char *ws) {
    if (!ws || !ws[0]) {
        workspace_path[0] = '\0';
        workspace_len = 0;
        return;
    }
    strncpy(workspace_path, ws, sizeof(workspace_path) - 1);
    workspace_path[sizeof(workspace_path) - 1] = '\0';
    size_t len = strlen(workspace_path);
    while (len > 1 && workspace_path[len - 1] == '/') {
        workspace_path[len - 1] = '\0';
        len--;
    }
    workspace_len = len;
}

static bool is_noisy_path(const char *path) {
    if (strstr(path, "/.cache/") != NULL) return true;
    if (strstr(path, "/.local/share/gvfs-metadata/") != NULL) return true;
    if (strstr(path, "/.local/share/Trash/") != NULL) return true;
    if (strstr(path, "/__pycache__/") != NULL) return true;
    if (strstr(path, "/.gemini/antigravity/brain/") != NULL && strstr(path, ".jsonl") != NULL) return true;
    return false;
}

static bool matches_watched_prefixes(const char *path) {
    if (is_noisy_path(path)) return false;
    if (num_watched_prefixes == 0) return true;
    for (int i = 0; i < num_watched_prefixes; i++) {
        if (starts_with_dir(path, watched_prefixes[i], watched_prefix_lens[i])) {
            return true;
        }
    }
    return false;
}

static bool is_standard_readonly_runtime_path(const char *path) {
    if (strncmp(path, "/usr/lib/", 9) == 0 || strcmp(path, "/usr/lib") == 0) return true;
    if (strncmp(path, "/usr/lib64/", 11) == 0) return true;
    if (strncmp(path, "/lib/", 5) == 0 || strncmp(path, "/lib64/", 7) == 0) return true;
    if (strncmp(path, "/usr/share/", 11) == 0) return true;
    if (strncmp(path, "/usr/include/", 13) == 0) return true;
    if (strncmp(path, "/usr/libexec/", 13) == 0) return true;
    if (strncmp(path, "/usr/bin/", 9) == 0 || strncmp(path, "/bin/", 5) == 0) return true;
    if (strcmp(path, "/etc/ld.so.cache") == 0 || strcmp(path, "/etc/ld.so.preload") == 0) return true;
    if (strncmp(path, "/etc/ld.so.conf", 15) == 0) return true;
    if (strcmp(path, "/etc/localtime") == 0 || strcmp(path, "/etc/nsswitch.conf") == 0) return true;
    if (strcmp(path, "/etc/resolv.conf") == 0 || strcmp(path, "/etc/hosts") == 0) return true;
    if (strcmp(path, "/etc/host.conf") == 0 || strcmp(path, "/etc/gai.conf") == 0) return true;
    if (strcmp(path, "/etc/passwd") == 0 || strcmp(path, "/etc/group") == 0) return true;
    if (strcmp(path, "/etc/locale.alias") == 0 || strncmp(path, "/etc/ssl/", 9) == 0) return true;
    if (strncmp(path, "/etc/ca-certificates/", 21) == 0 || strncmp(path, "/etc/pki/", 9) == 0) return true;
    if (strncmp(path, "/etc/fonts/", 11) == 0 || strncmp(path, "/etc/gtk-", 9) == 0) return true;
    if (strncmp(path, "/etc/python", 11) == 0 || strncmp(path, "/etc/alternatives/", 18) == 0) return true;
    return false;
}

static bool is_critical_desktop_comm(const char *comm) {
    static const char *exempt[] = {
        "gnome-shell", "Xorg", "Xwayland", "mutter", "kwin_wayland",
        "dbus-daemon", "dbus-broker", "pipewire", "wireplumber", "pulseaudio",
        "systemd", "systemd-journal", "systemd-udevd", "systemd-logind", "systemd-resolve",
        "polkitd", "gdm", "gdm3", "gdm-session-wor", "gdm-wayland-ses", "gvfsd",
        "gsd-color", "gsd-power", "gsd-xsettings", "gsd-media-keys", "gsd-keyboard",
        "xdg-desktop-por", "ibus-daemon", "ibus-x11", "at-spi2-registr", "at-spi-bus-laun",
        "antigravity-ide", "agy", "pyrefly", "notify-send", "gjs", NULL
    };
    for (int i = 0; exempt[i] != NULL; i++) {
        if (strcmp(comm, exempt[i]) == 0) return true;
    }
    if (strncmp(comm, "gsd-", 4) == 0 || strncmp(comm, "gvfs", 4) == 0 || strncmp(comm, "xdg-", 4) == 0) {
        return true;
    }
    return false;
}

typedef struct {
    pid_t ppid;
    uid_t uid;
    uid_t euid;
    char comm[64];
} proc_fast_info_t;

static bool read_proc_fast_info(pid_t pid, proc_fast_info_t *info) {
    char status_path[64];
    snprintf(status_path, sizeof(status_path), "/proc/%d/status", pid);
    int fd = open(status_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';

    info->ppid = 0;
    info->uid = (uid_t)-1;
    info->euid = (uid_t)-1;
    info->comm[0] = '\0';

    char *line = buf;
    int found = 0;
    while (line && *line && found < 3) {
        char *next = strchr(line, '\n');
        if (next) *next = '\0';

        if (strncmp(line, "Name:\t", 6) == 0) {
            strncpy(info->comm, line + 6, sizeof(info->comm) - 1);
            info->comm[sizeof(info->comm) - 1] = '\0';
            found++;
        } else if (strncmp(line, "PPid:\t", 6) == 0) {
            info->ppid = (pid_t)atoi(line + 6);
            found++;
        } else if (strncmp(line, "Uid:\t", 5) == 0) {
            unsigned int r = 0, e = 0;
            if (sscanf(line + 5, "%u %u", &r, &e) == 2) {
                info->uid = (uid_t)r;
                info->euid = (uid_t)e;
            }
            found++;
        }

        line = next ? (next + 1) : NULL;
    }
    return true;
}

static bool read_proc_link(pid_t pid, const char *entry, char *out, size_t out_size) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/%s", pid, entry);
    ssize_t len = readlink(p, out, out_size - 1);
    if (len < 0) {
        out[0] = '\0';
        return false;
    }
    out[len] = '\0';
    return true;
}

static bool pid_is_in_workspace(pid_t pid, char *cwd_out, size_t cwd_size) {
    if (workspace_len == 0) return false;
    pid_t cur = pid;
    for (int depth = 0; depth < 4 && cur > 1; depth++) {
        char tmp_cwd[PATH_MAX];
        if (read_proc_link(cur, "cwd", tmp_cwd, sizeof(tmp_cwd))) {
            if (depth == 0 && cwd_out && cwd_size > 0) {
                strncpy(cwd_out, tmp_cwd, cwd_size - 1);
                cwd_out[cwd_size - 1] = '\0';
            }
            if (starts_with_dir(tmp_cwd, workspace_path, workspace_len)) {
                return true;
            }
        }
        proc_fast_info_t pinfo;
        if (!read_proc_fast_info(cur, &pinfo) || pinfo.ppid <= 1 || pinfo.ppid == cur) {
            break;
        }
        cur = pinfo.ppid;
    }
    return false;
}

static void respond_perm(int fan_fd, int event_fd, uint32_t decision) {
    struct fanotify_response resp;
    resp.fd = event_fd;
    resp.response = decision;
    ssize_t r = write(fan_fd, &resp, sizeof(resp));
    (void)r;
    close(event_fd);
}

static void expire_pending(int fan_perm_fd) {
    time_t now = time(NULL);
    for (int i = 0; i < MAX_PENDING; i++) {
        if (pending[i].active && now >= pending[i].deadline) {
            respond_perm(fan_perm_fd, pending[i].fd, (uint32_t)default_timeout_decision);
            printf("{\"type\":\"perm_timeout\",\"req_id\":%llu,\"pid\":%d,\"decision\":\"%s\"}\n",
                   (unsigned long long)pending[i].req_id,
                   (int)pending[i].pid,
                   default_timeout_decision == FAN_ALLOW ? "ALLOW" : "DENY");
            fflush(stdout);
            pending[i].active = false;
        }
    }
}

static void resolve_pending(int fan_perm_fd, uint64_t req_id, uint32_t decision) {
    for (int i = 0; i < MAX_PENDING; i++) {
        if (pending[i].active && pending[i].req_id == req_id) {
            respond_perm(fan_perm_fd, pending[i].fd, decision);
            pending[i].active = false;
            return;
        }
    }
}

static bool is_duplicate_obs(pid_t pid, uint64_t mask, const char *path) {
    uint64_t t = now_ms();
    for (int i = 0; i < DEDUP_SLOTS; i++) {
        if (dedup_cache[i].pid == pid &&
            dedup_cache[i].mask == mask &&
            t - dedup_cache[i].ts_ms < 180 &&
            strncmp(dedup_cache[i].path, path, sizeof(dedup_cache[i].path) - 1) == 0) {
            return true;
        }
    }
    dedup_cache[dedup_idx].pid = pid;
    dedup_cache[dedup_idx].mask = mask;
    snprintf(dedup_cache[dedup_idx].path, sizeof(dedup_cache[dedup_idx].path), "%s", path);
    dedup_cache[dedup_idx].ts_ms = t;
    dedup_idx = (dedup_idx + 1) % DEDUP_SLOTS;
    return false;
}

static void format_ops(uint64_t mask, char *out, size_t out_size) {
    out[0] = '\0';
    if ((mask & FAN_OPEN_EXEC) || (mask & FAN_OPEN_EXEC_PERM)) {
        strncat(out, "EXEC|", out_size - strlen(out) - 1);
    }
    if (mask & FAN_CLOSE_WRITE) {
        strncat(out, "WRITE|", out_size - strlen(out) - 1);
    } else if (mask & FAN_MODIFY) {
        strncat(out, "MODIFY|", out_size - strlen(out) - 1);
    }
    if ((mask & FAN_OPEN) || (mask & FAN_OPEN_PERM)) {
        if (out[0] == '\0') strncat(out, "OPEN|", out_size - strlen(out) - 1);
    }
    size_t l = strlen(out);
    if (l > 0 && out[l - 1] == '|') out[l - 1] = '\0';
    if (out[0] == '\0') strncpy(out, "ACCESS", out_size - 1);
}

static void handle_notif_events(int fan_notif_fd) {
    struct fanotify_event_metadata buf[256];
    ssize_t len = read(fan_notif_fd, buf, sizeof(buf));
    if (len <= 0) return;

    struct fanotify_event_metadata *metadata = buf;
    while (FAN_EVENT_OK(metadata, len)) {
        if (metadata->vers != FANOTIFY_METADATA_VERSION) break;
        if (metadata->fd >= 0) {
            pid_t pid = metadata->pid;
            if (pid != self_pid && pid != daemon_pid && pid != ui_pid) {
                char fd_link[64];
                char target_path[PATH_MAX];
                snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", metadata->fd);
                ssize_t plen = readlink(fd_link, target_path, sizeof(target_path) - 1);
                if (plen > 0) {
                    target_path[plen] = '\0';
                    if (matches_watched_prefixes(target_path) &&
                        !is_duplicate_obs(pid, metadata->mask, target_path)) {
                        struct stat st;
                        bool is_dir = (fstat(metadata->fd, &st) == 0 && S_ISDIR(st.st_mode));
                        char ops[64];
                        format_ops(metadata->mask, ops, sizeof(ops));
                        char esc_path[PATH_MAX * 2];
                        json_escape(target_path, esc_path, sizeof(esc_path));
                        printf("{\"type\":\"obs\",\"pid\":%d,\"ops\":\"%s\",\"path\":\"%s\",\"is_dir\":%s}\n",
                               (int)pid, ops, esc_path, is_dir ? "true" : "false");
                    }
                }
            }
            close(metadata->fd);
        }
        metadata = FAN_EVENT_NEXT(metadata, len);
    }
    fflush(stdout);
}

static void handle_perm_events(int fan_perm_fd) {
    struct fanotify_event_metadata buf[128];
    ssize_t len = read(fan_perm_fd, buf, sizeof(buf));
    if (len <= 0) return;

    struct fanotify_event_metadata *metadata = buf;
    while (FAN_EVENT_OK(metadata, len)) {
        if (metadata->vers != FANOTIFY_METADATA_VERSION) break;
        if (metadata->fd >= 0) {
            pid_t pid = metadata->pid;

            /* Verify UI process is ACTUALLY alive in kernel right now; if gone, immediately disarm! */
            if (ui_pid > 0 && kill(ui_pid, 0) != 0) {
                ui_pid = 0;
                gatekeeper_enabled = false;
            }

            /* Fast-path 1: exempt self, daemon, and UI, or when Gatekeeper / UI is inactive */
            if (!gatekeeper_enabled || ui_pid <= 0 ||
                pid == self_pid || pid == daemon_pid || pid == ui_pid || pid <= 2) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }

            bool is_exec = (metadata->mask & FAN_OPEN_EXEC_PERM) != 0;
            char cwd[PATH_MAX] = "";
            bool in_ws = false;

            /* Fast-path 2: For non-EXEC file opens, ONLY inspect if process is inside active Workspace */
            if (!is_exec) {
                if (workspace_len == 0) {
                    respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                    metadata = FAN_EVENT_NEXT(metadata, len);
                    continue;
                }
                in_ws = pid_is_in_workspace(pid, cwd, sizeof(cwd));
                if (!in_ws) {
                    respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                    metadata = FAN_EVENT_NEXT(metadata, len);
                    continue;
                }
            }

            proc_fast_info_t pinfo;
            if (!read_proc_fast_info(pid, &pinfo)) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }

            if (pinfo.ppid == self_pid || pinfo.ppid == daemon_pid) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }

            char fd_link[64];
            char target_path[PATH_MAX];
            snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", metadata->fd);
            ssize_t plen = readlink(fd_link, target_path, sizeof(target_path) - 1);
            if (plen <= 0) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }
            target_path[plen] = '\0';

            /* Essential desktop compositor/audio/dbus processes allowed unless executing from /tmp or /home */
            if (is_critical_desktop_comm(pinfo.comm) &&
                strncmp(target_path, "/tmp/", 5) != 0 &&
                strncmp(target_path, "/home/", 6) != 0) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }

            /* Fast-path 3: Non-exec file open by a workspace process */
            if (!is_exec) {
                if (starts_with_dir(target_path, workspace_path, workspace_len) ||
                    is_standard_readonly_runtime_path(target_path) ||
                    is_noisy_path(target_path)) {
                    respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                    metadata = FAN_EVENT_NEXT(metadata, len);
                    continue;
                }
            } else {
                /* For EXEC, ignore shared libraries mapped with PROT_EXEC under /usr/lib or /lib */
                if (strncmp(target_path, "/usr/lib/", 9) == 0 ||
                    strncmp(target_path, "/usr/lib64/", 11) == 0 ||
                    strncmp(target_path, "/lib/", 5) == 0 ||
                    strncmp(target_path, "/lib64/", 7) == 0) {
                    if (strstr(target_path, ".so") != NULL) {
                        respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                        metadata = FAN_EVENT_NEXT(metadata, len);
                        continue;
                    }
                }
                if (cwd[0] == '\0') {
                    in_ws = pid_is_in_workspace(pid, cwd, sizeof(cwd));
                    if (!in_ws) {
                        read_proc_link(pid, "cwd", cwd, sizeof(cwd));
                    }
                }
            }

            struct stat st;
            bool is_suid_root = false;
            if (fstat(metadata->fd, &st) == 0) {
                if ((st.st_mode & S_ISUID) && st.st_uid == 0) {
                    is_suid_root = true;
                }
            }

            /* Allocate pending slot and ask Python policy engine */
            int slot = -1;
            for (int i = 0; i < MAX_PENDING; i++) {
                if (!pending[i].active) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) {
                respond_perm(fan_perm_fd, metadata->fd, FAN_ALLOW);
                metadata = FAN_EVENT_NEXT(metadata, len);
                continue;
            }

            uint64_t req_id = next_req_id++;
            pending[slot].active = true;
            pending[slot].req_id = req_id;
            pending[slot].fd = metadata->fd;
            pending[slot].pid = pid;
            pending[slot].deadline = time(NULL) + PERM_TIMEOUT_SEC;

            char exe_path[PATH_MAX] = "";
            read_proc_link(pid, "exe", exe_path, sizeof(exe_path));

            char ops[64];
            format_ops(metadata->mask, ops, sizeof(ops));

            char esc_path[PATH_MAX * 2];
            char esc_cwd[PATH_MAX * 2];
            char esc_exe[PATH_MAX * 2];
            char esc_comm[128];
            json_escape(target_path, esc_path, sizeof(esc_path));
            json_escape(cwd, esc_cwd, sizeof(esc_cwd));
            json_escape(exe_path, esc_exe, sizeof(esc_exe));
            json_escape(pinfo.comm, esc_comm, sizeof(esc_comm));

            printf("{\"type\":\"perm_req\",\"req_id\":%llu,\"pid\":%d,\"ppid\":%d,"
                   "\"uid\":%u,\"euid\":%u,\"comm\":\"%s\",\"ops\":\"%s\","
                   "\"path\":\"%s\",\"cwd\":\"%s\",\"exe\":\"%s\","
                   "\"in_workspace\":%s,\"suid_root\":%s}\n",
                   (unsigned long long)req_id, (int)pid, (int)pinfo.ppid,
                   (unsigned int)pinfo.uid, (unsigned int)pinfo.euid,
                   esc_comm, ops, esc_path, esc_cwd, esc_exe,
                   in_ws ? "true" : "false",
                   is_suid_root ? "true" : "false");
            fflush(stdout);
        }
        metadata = FAN_EVENT_NEXT(metadata, len);
    }
}

static void process_stdin_cmd(int fan_perm_fd, char *line) {
    size_t l = strlen(line);
    while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) {
        line[--l] = '\0';
    }
    if (strncmp(line, "DECIDE ", 7) == 0) {
        unsigned long long req_id = 0;
        char action[32] = "";
        if (sscanf(line + 7, "%llu %31s", &req_id, action) == 2) {
            uint32_t dec = (strcmp(action, "DENY") == 0) ? FAN_DENY : FAN_ALLOW;
            resolve_pending(fan_perm_fd, (uint64_t)req_id, dec);
        }
    } else if (strncmp(line, "SET_PIDS ", 9) == 0) {
        int dpid = 0, upid = 0;
        if (sscanf(line + 9, "%d %d", &dpid, &upid) >= 1) {
            daemon_pid = (pid_t)dpid;
            ui_pid = (pid_t)upid;
        }
    } else if (strncmp(line, "SET_WORKSPACE", 13) == 0) {
        const char *arg = line + 13;
        while (*arg == ' ') arg++;
        set_workspace(arg);
    } else if (strncmp(line, "SET_PATHS ", 10) == 0) {
        set_watched_prefixes(line + 10);
    } else if (strncmp(line, "SET_GATEKEEPER ", 15) == 0) {
        int en = atoi(line + 15);
        gatekeeper_enabled = (en != 0);
    } else if (strncmp(line, "SET_TIMEOUT_DEFAULT ", 20) == 0) {
        default_timeout_decision = (strncmp(line + 20, "ALLOW", 5) == 0) ? FAN_ALLOW : FAN_DENY;
    } else if (strcmp(line, "QUIT") == 0) {
        keep_running = 0;
    }
}

int main(int argc, char **argv) {
    signal(SIGINT, handle_sig);
    signal(SIGTERM, handle_sig);
    signal(SIGPIPE, SIG_IGN);

    self_pid = getpid();
    daemon_pid = getppid();
    set_watched_prefixes("/home:/etc:/root:/tmp:/usr/local");

    const char *mounts[MAX_MOUNTS];
    int num_mounts = 0;
    mounts[num_mounts++] = "/";
    mounts[num_mounts++] = "/tmp";
    for (int i = 1; i < argc && num_mounts < MAX_MOUNTS; i++) {
        mounts[num_mounts++] = argv[i];
    }

    int fan_notif_fd = fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK,
                                     O_RDONLY | O_LARGEFILE);
    if (fan_notif_fd < 0) {
        printf("{\"type\":\"error\",\"msg\":\"fanotify_init(NOTIF) failed: %s\"}\n", strerror(errno));
        fflush(stdout);
        return 1;
    }

    uint64_t notif_mask = FAN_OPEN | FAN_MODIFY | FAN_CLOSE_WRITE | FAN_OPEN_EXEC | FAN_EVENT_ON_CHILD;
    for (int i = 0; i < num_mounts; i++) {
        fanotify_mark(fan_notif_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, notif_mask, AT_FDCWD, mounts[i]);
    }

    bool perm_ok = true;
    int fan_perm_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK,
                                    O_RDONLY | O_LARGEFILE);
    if (fan_perm_fd < 0) {
        perm_ok = false;
    } else {
        /* ONLY intercept EXEC (FAN_OPEN_EXEC_PERM), NEVER normal file open() (FAN_OPEN_PERM),
         * so GUI apps, Wayland compositor, and IDE threads can NEVER freeze mid-open()! */
        uint64_t perm_mask = FAN_OPEN_EXEC_PERM;
        int marked = 0;
        for (int i = 0; i < num_mounts; i++) {
            if (fanotify_mark(fan_perm_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, perm_mask, AT_FDCWD, mounts[i]) == 0) {
                marked++;
            }
        }
        if (marked == 0) {
            close(fan_perm_fd);
            fan_perm_fd = -1;
            perm_ok = false;
        }
    }

    int flags = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (flags >= 0) fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);

    printf("{\"type\":\"status\",\"mode\":\"fanotify_kernel\",\"perm_enabled\":%s,\"sensor_pid\":%d}\n",
           perm_ok ? "true" : "false", (int)self_pid);
    fflush(stdout);

    char stdin_buf[4096];
    size_t stdin_len = 0;

    while (keep_running) {
        struct pollfd fds[3];
        int nfds = 0;

        fds[nfds].fd = STDIN_FILENO;
        fds[nfds].events = POLLIN;
        int idx_stdin = nfds++;

        fds[nfds].fd = fan_notif_fd;
        fds[nfds].events = POLLIN;
        int idx_notif = nfds++;

        int idx_perm = -1;
        if (fan_perm_fd >= 0) {
            fds[nfds].fd = fan_perm_fd;
            fds[nfds].events = POLLIN;
            idx_perm = nfds++;
        }

        int ret = poll(fds, (nfds_t)nfds, 500);
        if (fan_perm_fd >= 0) {
            expire_pending(fan_perm_fd);
        }
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ret == 0) continue;

        if (fds[idx_stdin].revents & (POLLIN | POLLHUP)) {
            ssize_t r = read(STDIN_FILENO, stdin_buf + stdin_len, sizeof(stdin_buf) - stdin_len - 1);
            if (r <= 0) {
                if (r == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                    keep_running = 0;
                    break;
                }
            } else {
                stdin_len += (size_t)r;
                stdin_buf[stdin_len] = '\0';
                char *start = stdin_buf;
                char *nl = NULL;
                while ((nl = strchr(start, '\n')) != NULL) {
                    *nl = '\0';
                    if (fan_perm_fd >= 0) {
                        process_stdin_cmd(fan_perm_fd, start);
                    } else {
                        process_stdin_cmd(-1, start);
                    }
                    start = nl + 1;
                }
                size_t rem = strlen(start);
                if (rem > 0 && start != stdin_buf) {
                    memmove(stdin_buf, start, rem);
                }
                stdin_len = rem;
                if (stdin_len >= sizeof(stdin_buf) - 2) {
                    stdin_len = 0;
                }
            }
        }

        if (idx_perm >= 0 && (fds[idx_perm].revents & POLLIN)) {
            handle_perm_events(fan_perm_fd);
        }

        if (fds[idx_notif].revents & POLLIN) {
            handle_notif_events(fan_notif_fd);
        }
    }

    if (fan_perm_fd >= 0) {
        for (int i = 0; i < MAX_PENDING; i++) {
            if (pending[i].active) {
                respond_perm(fan_perm_fd, pending[i].fd, FAN_ALLOW);
                pending[i].active = false;
            }
        }
        close(fan_perm_fd);
    }
    if (fan_notif_fd >= 0) close(fan_notif_fd);
    return 0;
}
