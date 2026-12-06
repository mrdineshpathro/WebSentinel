; banner.asm — NASM x86-64 Linux stub that prints the WebSentinel banner
; with raw syscalls (write=1, exit=60). No libc required.
;
; Build:  nasm -f elf64 banner.asm -o banner.o && ld banner.o -o banner
; Run:    ./banner

section .data
banner: db "WEBSENTINEL", 10
        db "Website Security Configuration Auditor", 10, 10
        db "GitHub:           https://github.com/mrdineshpathro", 10
        db "Instagram:        https://www.instagram.com/mr_dineshpatro", 10
        db "Buy Me a Coffee:  https://buymeacoffee.com/mrdineshpathro", 10, 10
        db "Passive auditor - authorised targets only.", 10
banner_len equ $ - banner

section .text
global _start

_start:
    mov rax, 1              ; syscall: write
    mov rdi, 1              ; fd: stdout
    lea rsi, [rel banner]   ; buffer
    mov rdx, banner_len     ; byte count
    syscall

    mov rax, 60             ; syscall: exit
    xor rdi, rdi            ; status 0
    syscall
