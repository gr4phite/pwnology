.section .rodata
banner:
    .ascii "SROP input:"
.equ banner_len, . - banner
ready_banner:
    .ascii "SROP ready:"
.equ ready_banner_len, . - ready_banner
.global srop_ok
srop_ok:
    .ascii "SROP_OK\n"

.section .text
.global _start
_start:
    and $-16, %rsp
    mov $1, %rax
    mov $1, %rdi
    lea banner(%rip), %rsi
    mov $banner_len, %rdx
    syscall
    call vuln
    mov $60, %rax
    xor %rdi, %rdi
    syscall

vuln:
    sub $0x80, %rsp
    xor %rax, %rax
    xor %rdi, %rdi
    mov %rsp, %rsi
    mov $0x400, %rdx
    syscall
    add $0x80, %rsp
    ret

# Announce that the overflowing read returned, retaining its arguments for
# the next read. R8 and R9 survive the write syscall on x86-64 Linux.
.global stage_ready
stage_ready:
    mov %rsi, %r8
    mov %rdx, %r9
    mov $1, %rax
    mov $1, %rdi
    lea ready_banner(%rip), %rsi
    mov $ready_banner_len, %rdx
    syscall
    mov %r8, %rsi
    mov %r9, %rdx
    xor %rdi, %rdi
    ret

.global pop_rax_ret
pop_rax_ret:
    pop %rax
    ret

.global syscall_ret
syscall_ret:
    syscall
    ret

# Enter with the sigreturn frame's write arguments. Successful sigreturn is
# proven by the target's marker, after which no stack or shell stage is needed.
.global syscall_write_exit
syscall_write_exit:
    syscall
    mov $60, %rax
    xor %rdi, %rdi
    syscall

.section .note.GNU-stack,"",@progbits
