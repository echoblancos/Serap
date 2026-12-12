
bits 64
default rel

section .data
align 16

global ssn_cookie
ssn_cookie: dd 0x00000000

global tramp_slot
tramp_slot: dq 0

section .text
