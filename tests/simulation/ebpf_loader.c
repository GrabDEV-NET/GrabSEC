// SPDX-License-Identifier: MIT
// Copyright (c) GrabDEV.NET
//
// eBPF rootkit simulation for GrabSEC's integration tests: loads (but never
// attaches) a kprobe program that calls bpf_probe_write_user, the helper
// eBPF rootkits use to rewrite syscall results in user memory. The program
// stays loaded while this process holds its file descriptor, then the
// kernel frees it. It never runs, so it changes nothing.
//
// Build: cc -O2 -o ebpf_loader ebpf_loader.c      Run as root, disposable VM only.

#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define INSN(c, d, s, o, i) ((struct bpf_insn){.code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i)})

int main(void) {
    struct bpf_insn prog[] = {
        INSN(BPF_ST | BPF_MEM | BPF_DW, 10, 0, -8, 0),          // *(u64 *)(r10 - 8) = 0
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 1, 0, 0, 0),          // r1 = 0 (destination)
        INSN(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),         // r2 = r10
        INSN(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -8),         // r2 -= 8 (source)
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 3, 0, 0, 8),          // r3 = 8 (length)
        INSN(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_probe_write_user),
        INSN(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),          // r0 = 0
        INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    };
    static char log[65536];
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.prog_type = BPF_PROG_TYPE_KPROBE;
    a.insns = (uint64_t)(uintptr_t)prog;
    a.insn_cnt = sizeof prog / sizeof prog[0];
    a.license = (uint64_t)(uintptr_t) "GPL";
    a.log_buf = (uint64_t)(uintptr_t)log;
    a.log_size = sizeof log;
    a.log_level = 1;
    memcpy(a.prog_name, "grabsec_sim_pwu", sizeof "grabsec_sim_pwu"); // 15 chars + NUL fit BPF_OBJ_NAME_LEN

    int fd = (int)syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof a);
    if (fd < 0) {
        fprintf(stderr, "BPF_PROG_LOAD failed: %s\n%s\n", strerror(errno), log);
        return 1;
    }
    printf("loaded fd=%d\n", fd);
    fflush(stdout);
    sleep(600);
    return 0;
}
