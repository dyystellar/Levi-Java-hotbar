// Logging only: records which SurvivalMode functions the game calls.
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#ifdef __aarch64__
static FILE* gLog;
static uintptr_t gOrig[21];
static std::atomic<int> gCount[21];

extern "C" __attribute__((visibility("hidden"), used)) uintptr_t probe_hit(uint64_t i) {
    if (gLog && gCount[i]++ < 60) {
        timespec t{};
        clock_gettime(CLOCK_MONOTONIC, &t);
        fprintf(gLog, "%ld.%03ld slot %d\n", (long)t.tv_sec, t.tv_nsec / 1000000, (int)i);
        fflush(gLog);
    }
    return gOrig[i];
}

asm(R"(
.text
.altmacro
.macro STUB n
.balign 16
probe_stub_\n:
  hint #34
  mov x16, #\n
  b probe_common
.endm
.balign 16
probe_stubs:
.set i, 0
.rept 21
  STUB %i
  .set i, i+1
.endr
probe_common:
  stp x29, x30, [sp, #-224]!
  stp x0, x1, [sp, #16]
  stp x2, x3, [sp, #32]
  stp x4, x5, [sp, #48]
  stp x6, x7, [sp, #64]
  str x8, [sp, #80]
  stp q0, q1, [sp, #96]
  stp q2, q3, [sp, #128]
  stp q4, q5, [sp, #160]
  stp q6, q7, [sp, #192]
  mov x0, x16
  bl probe_hit
  mov x16, x0
  ldp q6, q7, [sp, #192]
  ldp q4, q5, [sp, #160]
  ldp q2, q3, [sp, #128]
  ldp q0, q1, [sp, #96]
  ldr x8, [sp, #80]
  ldp x6, x7, [sp, #64]
  ldp x4, x5, [sp, #48]
  ldp x2, x3, [sp, #32]
  ldp x0, x1, [sp, #16]
  ldp x29, x30, [sp], #224
  br x16
.noaltmacro
)");
extern "C" __attribute__((visibility("hidden"))) char probe_stubs[];

static int probeScan(dl_phdr_info* info, size_t, void*) {
    if (!info->dlpi_name || !strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
    uintptr_t base = info->dlpi_addr;
    for (int s = 0; s < info->dlpi_phnum; s++) {
        const auto& ph = info->dlpi_phdr[s];
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_W)) continue;
        auto* p   = (uintptr_t*)(base + ph.p_vaddr);
        auto* end = (uintptr_t*)(base + ph.p_vaddr + ph.p_memsz) - 21;
        for (; p < end; p++) {
            if (p[0] != base + 0x100a2f9c || p[1] != base + 0x100a3038 || p[2] != base + 0x100a1230) continue;
            uintptr_t page = sysconf(_SC_PAGESIZE);
            uintptr_t from = (uintptr_t)p & ~(page - 1);
            size_t len     = (uintptr_t)(p + 21) - from;
            if (mprotect((void*)from, len, PROT_READ | PROT_WRITE)) return 1;
            for (int i = 0; i < 21; i++) {
                gOrig[i] = p[i];
                p[i]     = (uintptr_t)probe_stubs + i * 16;
            }
            mprotect((void*)from, len, PROT_READ);
            if (gLog) { fprintf(gLog, "hooked\n"); fflush(gLog); }
            return 1;
        }
    }
    return 1;
}
#endif

static void probeStart(const std::filesystem::path& dir) {
#ifdef __aarch64__
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    gLog = fopen((dir / "probe.txt").c_str(), "w");
    if (gLog) { fprintf(gLog, "loaded\n"); fflush(gLog); }
    dl_iterate_phdr(probeScan, nullptr);
#endif
}
