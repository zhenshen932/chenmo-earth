#pragma once
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace shield {
namespace sys {

#if defined(__aarch64__)

inline long raw_syscall4(long num, long a0, long a1, long a2, long a3) {
    register long x8 asm("x8") = num;
    register long x0 asm("x0") = a0;
    register long x1 asm("x1") = a1;
    register long x2 asm("x2") = a2;
    register long x3 asm("x3") = a3;
    asm volatile("svc #0"
                 : "+r"(x0)
                 : "r"(x1), "r"(x2), "r"(x3), "r"(x8)
                 : "memory", "cc");
    return x0;
}

inline int open_ro(const char* path) {
    long r = raw_syscall4(__NR_openat, AT_FDCWD, reinterpret_cast<long>(path), O_RDONLY | O_CLOEXEC, 0);
    return (r < 0) ? -1 : static_cast<int>(r);
}

inline ssize_t read_fd(int fd, void* buf, size_t count) {
    long r = raw_syscall4(__NR_read, fd, reinterpret_cast<long>(buf), static_cast<long>(count), 0);
    return static_cast<ssize_t>(r);
}

inline ssize_t pread_fd(int fd, void* buf, size_t count, int64_t offset) {
    long r = raw_syscall4(__NR_pread64, fd, reinterpret_cast<long>(buf),
                          static_cast<long>(count), static_cast<long>(offset));
    return static_cast<ssize_t>(r);
}

inline int close_fd(int fd) {
    return static_cast<int>(raw_syscall4(__NR_close, fd, 0, 0, 0));
}

inline int fstat_fd(int fd, struct stat* st) {
    long r = raw_syscall4(__NR_fstat, fd, reinterpret_cast<long>(st), 0, 0);
    return (r < 0) ? -1 : 0;
}

inline long getdents64_fd(int fd, void* dirp, size_t count) {
    return raw_syscall4(__NR_getdents64, fd, reinterpret_cast<long>(dirp), static_cast<long>(count), 0);
}

#else

inline int open_ro(const char* path) {
    long r = ::syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    return (r < 0) ? -1 : static_cast<int>(r);
}

inline ssize_t read_fd(int fd, void* buf, size_t count) {
    return static_cast<ssize_t>(::syscall(SYS_read, fd, buf, count));
}

inline ssize_t pread_fd(int fd, void* buf, size_t count, int64_t offset) {
    return ::pread(fd, buf, count, static_cast<off_t>(offset));
}

inline int close_fd(int fd) {
    return static_cast<int>(::syscall(SYS_close, fd));
}

inline int fstat_fd(int fd, struct stat* st) {
    return ::fstat(fd, st);
}

inline long getdents64_fd(int fd, void* dirp, size_t count) {
    return ::syscall(SYS_getdents64, fd, dirp, count);
}

#endif

inline bool pread_exact(int fd, void* buf, size_t count, int64_t offset) {
    uint8_t* p = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < count) {
        ssize_t n = pread_fd(fd, p + done, count - done, offset + static_cast<int64_t>(done));
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

} // namespace sys
} // namespace shield
