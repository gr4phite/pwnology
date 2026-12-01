/* Supplied gadgets for the ret2libc lesson on compilers without CSU gadgets. */
.section .text
.global pop_rdi_ret
pop_rdi_ret:
    pop %rdi
    ret

.section .note.GNU-stack,"",@progbits
