#include "anti_tamper.h"
#include "obf_str.h"
#include "raw_syscall.h"
#include <cstring>
#include <string>

namespace shield {

static std::string read_small_proc(const std::string& path, size_t max_bytes = 65536) {
    int fd = sys::open_ro(path.c_str());
    if (fd < 0) return {};
    std::string out;
    char buf[4096];
    while (out.size() < max_bytes) {
        ssize_t n = sys::read_fd(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    sys::close_fd(fd);
    return out;
}

static bool check_tracer_pid() {
    std::string st = read_small_proc(OBF("/proc/self/status"), 16384);
    if (st.empty()) return false;
    std::string key = OBF("TracerPid:");
    size_t pos = st.find(key);
    if (pos == std::string::npos) return false;
    pos += key.size();
    while (pos < st.size() && (st[pos] == ' ' || st[pos] == '\t')) ++pos;
    int pid = 0;
    while (pos < st.size() && st[pos] >= '0' && st[pos] <= '9') {
        pid = pid * 10 + (st[pos] - '0');
        ++pos;
    }
    return pid != 0;
}

static bool check_maps_hooks() {
    int fd = sys::open_ro(OBF("/proc/self/maps").c_str());
    if (fd < 0) return false;
    const std::string p1 = OBF("frida-agent");
    const std::string p2 = OBF("frida-gadget");
    const std::string p3 = OBF("gum-js-loop");
    const std::string p4 = OBF("re.frida.server");
    const std::string p5 = OBF("liblsposed");
    const std::string p6 = OBF("libxposed");

    std::string carry;
    char buf[4096];
    bool hit = false;
    while (!hit) {
        ssize_t n = sys::read_fd(fd, buf, sizeof(buf));
        if (n <= 0) break;
        carry.append(buf, static_cast<size_t>(n));
        if (carry.find(p1) != std::string::npos ||
            carry.find(p2) != std::string::npos ||
            carry.find(p3) != std::string::npos ||
            carry.find(p4) != std::string::npos ||
            carry.find(p5) != std::string::npos ||
            carry.find(p6) != std::string::npos) {
            hit = true;
            break;
        }
        if (carry.size() > 128) {
            carry.erase(0, carry.size() - 64);
        }
    }
    sys::close_fd(fd);
    return hit;
}

struct linux_dirent64_min {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[1];
};

static bool check_task_threads() {
    std::string task_dir = OBF("/proc/self/task");
    int dfd = sys::open_ro(task_dir.c_str());
    if (dfd < 0) return false;

    const std::string t1 = OBF("gum-js-loop");
    const std::string t2 = OBF("pool-frida");
    const std::string t3 = OBF("gmain");
    const std::string suffix = OBF("/comm");

    alignas(8) uint8_t dbuf[4096];
    bool hit = false;
    while (!hit) {
        long nread = sys::getdents64_fd(dfd, dbuf, sizeof(dbuf));
        if (nread <= 0) break;
        long pos = 0;
        while (pos < nread) {
            const auto* d = reinterpret_cast<const linux_dirent64_min*>(dbuf + pos);
            if (d->d_reclen == 0) break;
            const char* name = d->d_name;
            if (name[0] >= '0' && name[0] <= '9') {
                std::string cpath = task_dir + "/" + name + suffix;
                std::string comm = read_small_proc(cpath, 128);
                if (comm.find(t1) != std::string::npos ||
                    comm.find(t2) != std::string::npos ||
                    comm.find(t3) != std::string::npos) {
                    hit = true;
                    break;
                }
            }
            pos += d->d_reclen;
        }
    }
    sys::close_fd(dfd);
    return hit;
}

uint8_t probe_tamper_mask() {
    uint8_t m = 0;
    if (check_tracer_pid())   m |= 0x1Au;
    if (check_maps_hooks())   m |= 0x42u;
    if (check_task_threads()) m |= 0x84u;
    return m;
}

} // namespace shield
