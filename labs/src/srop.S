.section .rodata
banner:
    .asciz "SROP input:"
.global binsh
binsh:
    .asciz "/bin/sh"

.section .text
.global _start
_start:
    and $-16, %rsp
    mov $1, %rax
    mov $1, %rdi
    lea banner(%rip), %rsi
    mov $12, %rdx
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

.global pop_rax_ret
pop_rax_ret:
    pop %rax
    ret

.global syscall_ret
syscall_ret:
    syscall
    ret

.section .note.GNU-stack,"",@progbits
