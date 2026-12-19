.section .text
.global _start
.type _start, @function

_start:
    xor %ebp, %ebp
    mov %rsp, %rdi       # Pass the stack pointer to __mlibc_entry
    and $~15, %rsp
    call __mlibc_entry
    ud2

.section .note.GNU-stack,"",%progbits

# Runtime identifier consumed by the launch service, independent of PT_INTERP.
.section .note.vespertine.runtime,"aR",@note
.balign 4
.long 11, 5, 1
.asciz "Vespertine"
.balign 4
.ascii "mlibc"
.balign 4
