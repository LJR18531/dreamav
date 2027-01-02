// DreamAV Native API Hook - minimal x64 inline hook engine.
//
// Design goals: no third-party hook library, conservative relocation, and
// fail-closed installation (if an instruction cannot be relocated the hook is
// skipped instead of corrupting the process).
#include "hook_engine.h"

#include <tlhelp32.h>

#include <cstring>
#include <new>
#include <vector>

namespace {

constexpr size_t kJumpStubSize = 12;
constexpr size_t kMaxStolen = 32;

struct DecodedInsn {
    int len = 0;
    int rip_disp_offset = -1; // offset of disp32 inside instruction, if RIP-relative
    bool relative_branch = false;
};

bool ParseModRM(const uint8_t* code, int& index, int max, bool rex_w,
                bool& rip_relative, int& rip_offset) {
    (void)rex_w;
    if (index >= max) {
        return false;
    }
    const uint8_t modrm = code[index++];
    const int mod = modrm >> 6;
    const int rm = modrm & 0x07;
    if (mod == 3) {
        return true;
    }
    if (rm == 4) { // SIB
        if (index >= max) {
            return false;
        }
        const uint8_t sib = code[index++];
        const int base = sib & 0x07;
        if (mod == 0 && base == 5) {
            if (index + 4 > max) {
                return false;
            }
            index += 4;
        } else if (mod == 1) {
            if (index + 1 > max) {
                return false;
            }
            index += 1;
        } else if (mod == 2) {
            if (index + 4 > max) {
                return false;
            }
            index += 4;
        }
    } else if (mod == 0 && rm == 5) { // RIP-relative disp32
        if (index + 4 > max) {
            return false;
        }
        rip_relative = true;
        rip_offset = index;
        index += 4;
    } else if (mod == 1) {
        if (index + 1 > max) {
            return false;
        }
        index += 1;
    } else if (mod == 2) {
        if (index + 4 > max) {
            return false;
        }
        index += 4;
    }
    return index <= max;
}

bool DecodeInsn(const uint8_t* code, int max, DecodedInsn& out) {
    int i = 0;
    bool operand16 = false;
    bool rex_w = false;
    bool saw_rex = false;
    while (i < max) {
        const uint8_t b = code[i];
        if (b == 0x66) {
            operand16 = true;
            ++i;
        } else if (b == 0x67) {
            return false; // 32-bit addressing override: too rare for prologues, reject
        } else if (b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36
                   || b == 0x3E || b == 0x26 || b == 0x64 || b == 0x65) {
            ++i;
        } else {
            break;
        }
    }
    if (i < max && (code[i] & 0xF0) == 0x40) {
        const uint8_t rex = code[i++];
        rex_w = (rex & 0x08) != 0;
        saw_rex = true;
    }
    if (i >= max) {
        return false;
    }
    const uint8_t op = code[i++];
    bool rip_relative = false;
    int rip_offset = -1;
    auto modrm = [&]() -> bool {
        return ParseModRM(code, i, max, rex_w, rip_relative, rip_offset);
    };
    auto imm = [&](int size) -> bool {
        if (i + size > max) {
            return false;
        }
        i += size;
        return true;
    };
    auto set = [&]() -> bool {
        if (i > max) {
            return false;
        }
        out.len = i;
        out.rip_disp_offset = rip_offset;
        out.relative_branch = false;
        return out.len > 0;
    };

    // One-byte stack/register/control instructions.
    if ((op >= 0x50 && op <= 0x5F) || (op >= 0x90 && op <= 0x99)
        || op == 0x9B || op == 0x9C || op == 0x9D || op == 0x9E || op == 0x9F
        || op == 0xC3 || op == 0xCB || op == 0xCC || op == 0xF4
        || op == 0xF5 || op == 0xF8 || op == 0xF9 || op == 0xFA || op == 0xFB
        || op == 0xFC || op == 0xFD) {
        return set();
    }
    if (op == 0x68) {
        return imm(4) && set();
    }
    if (op == 0x6A) {
        return imm(1) && set();
    }
    if (op >= 0xB0 && op <= 0xB7) {
        return imm(1) && set();
    }
    if (op >= 0xB8 && op <= 0xBF) {
        return imm((saw_rex && rex_w) ? 8 : 4) && set();
    }
    if (op == 0xA8) {
        return imm(1) && set();
    }
    if (op == 0xA9) {
        return imm(operand16 ? 2 : 4) && set();
    }
    if (op == 0x04 || op == 0x0C || op == 0x14 || op == 0x1C || op == 0x24
        || op == 0x2C || op == 0x34 || op == 0x3C) {
        return imm(1) && set();
    }
    if (op == 0x05 || op == 0x0D || op == 0x15 || op == 0x1D || op == 0x25
        || op == 0x2D || op == 0x35 || op == 0x3D) {
        return imm(operand16 ? 2 : 4) && set();
    }

    if (op == 0x0F) {
        if (i >= max) {
            return false;
        }
        const uint8_t op2 = code[i++];
        if (op2 == 0x05 || op2 == 0x0B || op2 == 0x30 || op2 == 0x31
            || op2 == 0x32 || op2 == 0x33 || op2 == 0x34 || op2 == 0x77
            || op2 == 0xA2) {
            return set();
        }
        if (op2 >= 0x80 && op2 <= 0x8F) {
            const int disp_at = i;
            if (!imm(4)) {
                return false;
            }
            out.len = i;
            out.rip_disp_offset = disp_at;
            out.relative_branch = true;
            return true;
        }
        if (op2 == 0xBA) {
            return modrm() && imm(1) && set();
        }
        // Common SSE/MMX register-to-register and memory instructions used
        // by Windows CRT/API prologues (for example xorps in RegDeleteKeyA).
        // All of these carry a ModRM operand and no immediate.
        if ((op2 >= 0x10 && op2 <= 0x17) || (op2 >= 0x28 && op2 <= 0x2F)
            || (op2 >= 0x50 && op2 <= 0x6F) || (op2 >= 0x74 && op2 <= 0x76)
            || op2 == 0x7E || op2 == 0x7F || (op2 >= 0xD0 && op2 <= 0xDF)
            || op2 == 0xEF) {
            return modrm() && set();
        }
        if (op2 == 0x1F || (op2 >= 0x40 && op2 <= 0x4F) || op2 == 0x1E
            || op2 == 0xA3 || op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAB
            || op2 == 0xAC || op2 == 0xAD || op2 == 0xAE || op2 == 0xAF
            || op2 == 0xB0 || op2 == 0xB1 || op2 == 0xB6 || op2 == 0xB7
            || op2 == 0xBB || op2 == 0xBC || op2 == 0xBD || op2 == 0xBE
            || op2 == 0xBF || op2 == 0xC0 || op2 == 0xC1) {
            return modrm() && set();
        }
        return false;
    }

    // Relative rel32 branches/calls are relocated like RIP-relative operands.
    // Short rel8 branches are rejected because the trampoline can be far away.
    if (op == 0xE8 || op == 0xE9) {
        const int disp_at = i;
        if (!imm(4)) {
            return false;
        }
        out.len = i;
        out.rip_disp_offset = disp_at;
        out.relative_branch = true;
        return true;
    }
    if (op == 0xEB || (op >= 0x70 && op <= 0x7F) || (op >= 0xE0 && op <= 0xE3)) {
        if (!imm(1)) {
            return false;
        }
        out.len = i;
        out.rip_disp_offset = -1;
        out.relative_branch = true;
        return true;
    }

    // ModRM + optional immediate groups.
    if (op == 0x69) {
        return modrm() && imm(operand16 ? 2 : 4) && set();
    }
    if (op == 0x6B) {
        return modrm() && imm(1) && set();
    }
    if (op == 0x80 || op == 0x82 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6) {
        return modrm() && imm(1) && set();
    }
    if (op == 0x81 || op == 0xC7) {
        return modrm() && imm(operand16 ? 2 : 4) && set();
    }
    if (op == 0xF6 || op == 0xF7) {
        const int modrm_index = i;
        if (!modrm()) {
            return false;
        }
        const int reg = (code[modrm_index] >> 3) & 0x07;
        if (reg <= 1) {
            if (!imm(op == 0xF6 ? 1 : (operand16 ? 2 : 4))) {
                return false;
            }
        }
        return set();
    }
    if (op == 0xFE) {
        return modrm() && set();
    }
    if (op == 0xFF) {
        const int modrm_index = i;
        if (!modrm()) {
            return false;
        }
        const int reg = (code[modrm_index] >> 3) & 0x07;
        if (reg == 3 || reg == 5) {
            return false; // far call/jmp: cannot copy safely into a trampoline
        }
        return set();
    }
    if (op == 0x8D || op == 0x8B || op == 0x89 || op == 0x88 || op == 0x8A
        || op == 0x85 || op == 0x84 || op == 0x86 || op == 0x87 || op == 0x33
        || op == 0x31 || op == 0x3B || op == 0x39 || op == 0x2B || op == 0x29
        || op == 0x23 || op == 0x21 || op == 0x0B || op == 0x09 || op == 0x03
        || op == 0x01 || op == 0x13 || op == 0x11 || op == 0x1B || op == 0x19
        || op == 0x2D || op == 0x25 || op == 0x3D || op == 0x35 || op == 0x8F
        || op == 0x8E || op == 0x8C || op == 0x63 || op == 0xAE
        || op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3
        || (op >= 0xD8 && op <= 0xDF)) {
        return modrm() && set();
    }
    // x87 escape with no modrm in this subset: not needed.
    return false;
}

void* AllocateNear(void* target, size_t size) {
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const uintptr_t granularity = info.dwAllocationGranularity ? info.dwAllocationGranularity : 0x10000;
    const uintptr_t base = reinterpret_cast<uintptr_t>(target) & ~(granularity - 1);
    const uintptr_t max_delta = 0x70000000ULL;
    for (uintptr_t delta = granularity; delta < max_delta; delta += granularity) {
        for (int direction = 0; direction < 2; ++direction) {
            uintptr_t candidate = direction == 0 ? base + delta : base - delta;
            if (direction == 1 && base <= delta) {
                continue;
            }
            void* memory = VirtualAlloc(reinterpret_cast<void*>(candidate), size,
                                        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (memory != nullptr) {
                return memory;
            }
        }
    }
    return VirtualAlloc(nullptr, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}

using FnNtThreadControl = LONG(NTAPI*)(HANDLE, unsigned long*);

void ResolveNtThreadControl(FnNtThreadControl* suspend, FnNtThreadControl* resume) {
    if (*suspend != nullptr && *resume != nullptr) {
        return;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return;
    }
    *suspend = reinterpret_cast<FnNtThreadControl>(GetProcAddress(ntdll, "NtSuspendThread"));
    *resume = reinterpret_cast<FnNtThreadControl>(GetProcAddress(ntdll, "NtResumeThread"));
}

struct ThreadFreezer {
    std::vector<HANDLE> threads;
    FnNtThreadControl suspend_fn = nullptr;
    FnNtThreadControl resume_fn = nullptr;
    explicit ThreadFreezer(bool enabled) {
        if (!enabled) {
            return;
        }
        // Use ntdll primitives directly so thread freezing never re-enters the
        // Win32 hooks this module installs (including while ResumeThread itself
        // is being patched and its trampoline pointer is not published yet).
        ResolveNtThreadControl(&suspend_fn, &resume_fn);
        if (suspend_fn == nullptr || resume_fn == nullptr) {
            suspend_fn = nullptr;
            resume_fn = nullptr;
            return;
        }
        // Reserve before suspending any thread. Allocating from the CRT heap
        // while another thread is frozen mid-allocation can corrupt or deadlock
        // the process heap; push_back below must never grow the vector after
        // the first thread has been suspended (max 512 entries enforced).
        threads.reserve(512);
        const DWORD process_id = GetCurrentProcessId();
        const DWORD current_thread = GetCurrentThreadId();
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            return;
        }
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        if (Thread32First(snapshot, &entry)) {
            do {
                if (entry.th32OwnerProcessID != process_id || entry.th32ThreadID == current_thread) {
                    continue;
                }
                if (threads.size() >= 512) {
                    break;
                }
                HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME, FALSE, entry.th32ThreadID);
                if (thread == nullptr) {
                    continue;
                }
                unsigned long previous = 0;
                if (suspend_fn(thread, &previous) >= 0) {
                    threads.push_back(thread);
                } else {
                    CloseHandle(thread);
                }
            } while (Thread32Next(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    ~ThreadFreezer() {
        for (HANDLE thread : threads) {
            if (resume_fn != nullptr) {
                unsigned long previous = 0;
                resume_fn(thread, &previous);
            } else {
                ResumeThread(thread);
            }
            CloseHandle(thread);
        }
    }
};

} // namespace

struct HookFreezeState {
    ThreadFreezer freezer;
    HookFreezeState() : freezer(true) {}
};

HookFreezeState* HookFreezeBegin() {
    return new (std::nothrow) HookFreezeState();
}

void HookFreezeEnd(HookFreezeState* state) {
    delete state;
}

void* HookResolveTarget(void* address) {
    void* current = address;
    for (int depth = 0; depth < 4 && current != nullptr; ++depth) {
        const uintptr_t value = reinterpret_cast<uintptr_t>(current);
        if ((value & 0xFF00000000000000ULL) != 0) {
            break; // not a valid user-mode address
        }
        const auto* bytes = reinterpret_cast<const uint8_t*>(current);
        __try {
            if (bytes[0] == 0xE9) {
                int32_t rel = 0;
                std::memcpy(&rel, bytes + 1, sizeof(rel));
                void* next = reinterpret_cast<void*>(value + 5 + static_cast<intptr_t>(rel));
                if (next == current) {
                    break;
                }
                current = next;
                continue;
            }
            if (bytes[0] == 0x48 && bytes[1] == 0xFF && bytes[2] == 0x25) {
                int32_t rel = 0;
                std::memcpy(&rel, bytes + 3, sizeof(rel));
                void** slot = reinterpret_cast<void**>(value + 7 + static_cast<intptr_t>(rel));
                if (slot == nullptr || *slot == nullptr || *slot == current) {
                    break;
                }
                current = *slot;
                continue;
            }
            if (bytes[0] == 0xFF && bytes[1] == 0x25) {
                int32_t rel = 0;
                std::memcpy(&rel, bytes + 2, sizeof(rel));
                void** slot = reinterpret_cast<void**>(value + 6 + static_cast<intptr_t>(rel));
                if (slot == nullptr || *slot == nullptr || *slot == current) {
                    break;
                }
                current = *slot;
                continue;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            break;
        }
        break;
    }
    return current;
}

bool HookInstall(HookEntry& hook, void** original_slot, HookFreezeState* frozen) {
    if (hook.installed || hook.target == nullptr || hook.detour == nullptr) {
        return false;
    }
    hook.target = HookResolveTarget(hook.target);
    auto* target_code = reinterpret_cast<uint8_t*>(hook.target);
    DecodedInsn decoded[8]{};
    int count = 0;
    size_t total = 0;
    int offset = 0;
    while (total < kJumpStubSize && count < 8) {
        DecodedInsn insn;
        if (!DecodeInsn(target_code + offset, 32, insn)
            || (insn.relative_branch && insn.rip_disp_offset < 0)) {
            return false;
        }
        decoded[count++] = insn;
        offset += insn.len;
        total = static_cast<size_t>(offset);
    }
    if (total < kJumpStubSize || total > kMaxStolen) {
        return false;
    }
    auto* trampoline = static_cast<uint8_t*>(AllocateNear(hook.target, 256));
    if (trampoline == nullptr) {
        return false;
    }
    std::memcpy(hook.original, target_code, total);
    std::memcpy(trampoline, target_code, total);
    // Relocate RIP-relative displacements relative to the trampoline address.
    int instruction_offset = 0;
    for (int i = 0; i < count; ++i) {
        const DecodedInsn& insn = decoded[i];
        if (insn.rip_disp_offset >= 0) {
            int32_t old_disp = 0;
            std::memcpy(&old_disp, target_code + instruction_offset + insn.rip_disp_offset,
                        sizeof(old_disp));
            const intptr_t old_next = reinterpret_cast<intptr_t>(target_code + instruction_offset + insn.len);
            const intptr_t new_next = reinterpret_cast<intptr_t>(trampoline + instruction_offset + insn.len);
            const intptr_t delta = old_next - new_next;
            const int64_t adjusted = static_cast<int64_t>(old_disp) + delta;
            if (adjusted < INT32_MIN || adjusted > INT32_MAX) {
                VirtualFree(trampoline, 0, MEM_RELEASE);
                return false;
            }
            const int32_t new_disp = static_cast<int32_t>(adjusted);
            std::memcpy(trampoline + instruction_offset + insn.rip_disp_offset, &new_disp,
                        sizeof(new_disp));
        }
        instruction_offset += insn.len;
    }
    // Absolute jump back to target + stolen_len. Use an indirect RIP-relative
    // jump so no general-purpose register (e.g. RAX computed by the prologue)
    // is clobbered before the rest of the original function runs.
    const uintptr_t resume = reinterpret_cast<uintptr_t>(target_code) + total;
    trampoline[total] = 0xFF;
    trampoline[total + 1] = 0x25;
    const int32_t zero_disp = 0;
    std::memcpy(trampoline + total + 2, &zero_disp, sizeof(zero_disp));
    std::memcpy(trampoline + total + 6, &resume, sizeof(resume));
    FlushInstructionCache(GetCurrentProcess(), trampoline, total + 14);

    // Build 12-byte absolute jump to detour.
    uint8_t patch[kJumpStubSize]{};
    patch[0] = 0x48;
    patch[1] = 0xB8;
    const uintptr_t detour = reinterpret_cast<uintptr_t>(hook.detour);
    std::memcpy(patch + 2, &detour, sizeof(detour));
    patch[10] = 0xFF;
    patch[11] = 0xE0;

    DWORD old_protect = 0;
    if (!VirtualProtect(target_code, total, PAGE_EXECUTE_READWRITE, &old_protect)) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
        return false;
    }
    // Publish the trampoline before freezing/patching: ThreadFreezer itself
    // calls ntdll NtResumeThread, which may be the very function being hooked
    // here. The detour can then safely forward through the trampoline while
    // t_in_hook > 0.
    hook.trampoline = trampoline;
    if (original_slot != nullptr) {
        *original_slot = trampoline;
    }
    if (frozen == nullptr) {
        ThreadFreezer freezer(true);
        std::memcpy(target_code, patch, kJumpStubSize);
    } else {
        std::memcpy(target_code, patch, kJumpStubSize);
    }
    FlushInstructionCache(GetCurrentProcess(), target_code, total);
    DWORD restored = 0;
    VirtualProtect(target_code, total, old_protect, &restored);
    hook.stolen_len = total;
    hook.installed = true;
    return true;
}

void HookUninstall(HookEntry& hook, bool suspend_threads) {
    if (!hook.installed || hook.target == nullptr || hook.stolen_len == 0) {
        return;
    }
    auto* target_code = reinterpret_cast<uint8_t*>(hook.target);
    DWORD old_protect = 0;
    if (VirtualProtect(target_code, hook.stolen_len, PAGE_EXECUTE_READWRITE, &old_protect)) {
        {
            ThreadFreezer freezer(suspend_threads);
            std::memcpy(target_code, hook.original, hook.stolen_len);
        }
        FlushInstructionCache(GetCurrentProcess(), target_code, hook.stolen_len);
        DWORD restored = 0;
        VirtualProtect(target_code, hook.stolen_len, old_protect, &restored);
    }
    hook.installed = false;
    hook.trampoline = nullptr;
}