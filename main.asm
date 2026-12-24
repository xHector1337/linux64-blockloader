; Author: Muzaffer Umut ŞAHİN <mailatmayinlutfen@gmail.com>
; Function definition: void* BlockLoader(char* libName, uint32_t hashOfFunc)
; Return value: On success, BlockLoader returns a pointer to the function from the library. On error, it returns NULL.
; Description: BlockLoader searches for the library by name in /proc/self/maps
; Then it gets the libraries starting address and tries finding the function name which matches with the given ror13 hash.
; If it can find it, returns the address of the function. Else returns NULL.

global BlockLoader

BlockLoader:
 push rdi
 push rsi
 sub rsp, 64
 
 xor eax,eax
 mov qword [rsp],rax
 mov qword [rsp+8], rax

 call open_and_read_file
 db "/proc/self/maps",0
open_and_read_file:
 pop rdi
 xor esi,esi
 push 2
 pop rax
 syscall
 cmp rax,-1
 je exit_fail
 
 mov qword [rsp], rax ; fd
 
 mov ecx, 4096 ; hopefully will be big enough
 mov qword [rsp+8], rcx ; size counter

read_whole_file_loop:
 mov rsi, qword [rsp+8]
 xor edi,edi
 push 3
 push 0x22
 push rdi
 push rdi
 push 9
 pop rax
 pop r9
 pop r8
 pop r10
 pop rdx

 syscall
 test rax,rax
 jz exit_fail
 mov qword [rsp+16], rax ; addr

 mov rsi,rax
 mov rdi, qword [rsp]
 mov rdx, qword [rsp+8]
 xor r10d,r10d
 push 17
 pop rax
 syscall
 cmp rax, -1
 je exit_fail

 cmp rax, qword [rsp+8]
 jl continue

 mov rcx, qword [rsp+8]
 push 2
 pop rax
 imul rcx,rax
 mov qword [rsp+8],rcx

 push 11
 pop rax
 mov rdi, qword [rsp+16]
 mov rsi, qword [rsp+8]
 syscall
 xor eax,eax
 mov qword [rsp+16], rax
 jmp read_whole_file_loop

continue:
 mov rcx, qword [rsp+8]
 mov rdx, qword [rsp+16]
 xor al,al
 dec rcx
 mov byte [rdx+rcx], al
 xchg rdx, rdi
 mov rsi, qword [rsp+72]
 call strstr
 test rax,rax
 jz exit_fail
 jmp find_the_new_line

strcmp:
 push 1
 pop rax
 test rdi,rdi
 jz strcmp_fail_exit
 test rsi,rsi
 jz strcmp_fail_exit
strcmp_loop:
 mov dl, byte [rdi]
 test dl,byte [rsi]
 jz strcmp_exit ; loop reached to \0
 cmp dl, byte [rsi]
 jne strcmp_fail_exit
 inc rdi
 inc rsi
 jmp strcmp_loop
strcmp_fail_exit:
 xor eax,eax 
strcmp_exit:
 ret 

strstr:
 xor eax,eax
 test rdi,rdi
 jz strstr_exit
 test rsi,rsi
 jz strstr_exit
strstr_loop:
 mov dl, byte [rsi]
 mov dh, byte [rdi]
 test dh,dh
 jz strstr_exit
 cmp dl, dh
 jne continue_loop
 
 push rdi
 push rsi
 call strcmp
 pop rsi
 pop rdi
 
 test eax,eax
 jz continue_loop
 xchg rdi,rax
 jmp strstr_exit
continue_loop:
 inc rdi
 jmp strstr_loop
strstr_exit:
 ret

find_the_new_line:
 cmp byte [rax], 0x0a
 je found_the_new_line
 dec rax
 jmp find_the_new_line
found_the_new_line: 
 inc rax ; now we have the address of the library as string
 xchg rdi,rax

htoi:
 xor eax,eax
 xor ecx,ecx
 test rdi,rdi
 jz htoi_exit

while_loop:
 mov cl, byte [rdi]
 test cl,cl
 jz htoi_exit
 cmp cl, 45 ; address ranges are demonstrated with '-' in /proc/pid/maps
 jz htoi_exit

first_if: 
 cmp cl, 48
 jge second_part_of_first_if

second_if:
 cmp cl, 97
 jge second_part_of_second_if

third_if:
 cmp cl, 65
 jge second_part_of_third_if
 jmp end_of_while_loop

second_part_of_first_if:
 cmp cl, 57
 jnle second_if
 sub cl, 48
 jmp end_of_while_loop

second_part_of_second_if:
 cmp cl, 102
 jnle third_if
 sub cl, 97
 add cl, 10
 jmp end_of_while_loop

second_part_of_third_if:
 cmp cl, 70
 jnle end_of_while_loop
 sub cl, 65
 add cl, 10

end_of_while_loop:
 shl rax, 4
 and cl, 0xff
 or rax, rcx
 inc rdi
 jmp while_loop
htoi_exit:
 test eax,eax
 jz exit_fail

 mov [rsp+24], rax ; the base address
 mov rdi, rax
 add rdi, qword [rax+0x20] ; phdrs
 movzx ecx, word [rax+0x38]

find_pt_dynamic:
 test cx,cx
 jz exit_fail
 push rcx
 push rcx
 pop r8
 pop rsi
 shl r8, 3
 sub r8, rcx
 shl r8, 3
 xchg rsi, r8
 mov r8, rdi
 add r8, rsi ; I used some compiler magic here :D Because multiplying was kinda pain in my ass. Thanks to gcc, I used its compiled code.
 mov qword [rsp+32], r8 ; found phdrs
 
 mov esi, dword [r8]
 cmp sil, 2
 je found_the_pt_dynamic
 dec cx
 jmp find_pt_dynamic

found_the_pt_dynamic:
 mov rdi, qword [rsp+32]
 mov rsi, qword [rdi+0x10]
 add rsi, rax
 mov qword  [rsp+32], rsi ; pt_dynamic_segment
 push 24
 pop rdx
 mov qword [rsp+40], rdx ; default syment value aka sizeof(Elf64_Sym)
 push 16
 pop r8

find_dynamic_entries:
 mov rdx, qword [rsi] ; pt_dynamic_segment->d_tag
 test rdx,rdx
 jz finish_finding_dynamic_entries
 
 cmp dl, 6
 je found_the_symtab
 
 cmp dl, 5
 je found_the_strtab

 cmp dl, 11
 je found_the_syment
 jmp move_to_next_entry

found_the_symtab:
 mov rdi, qword [rsi+8]
 cmp rdi, rax
 jg found_the_symtab_continue
 add rdi, rax ; This is not required for an already initialized library. Because they hold the real address instead of the offset here. Which is probably the case.
found_the_symtab_continue:
 mov qword [rsp+48], rdi ; symtab
 jmp move_to_next_entry

found_the_strtab:
 mov rdi, qword [rsi+8]
 cmp rdi,rax
 jg found_the_strtab_continue
 add rdi, rax ; This is not required for an already initialized library. Because they hold the real address instead of the offset here. Which is probably the case.
found_the_strtab_continue:
 mov qword [rsp+56], rdi ; strtab
 jmp move_to_next_entry

found_the_syment:
 mov rdi, qword [rsi+8]
 mov qword [rsp+40], rdi
 jmp move_to_next_entry 

move_to_next_entry:
 add rsi,r8
 jmp find_dynamic_entries

finish_finding_dynamic_entries:
 mov rdx, qword [rsp+48]
 test rdx,rdx
 jz exit_fail
 mov rdx, qword [rsp+56]
 test rdx,rdx
 jz exit_fail

 mov rax, qword [rsp+56]
 sub rax, qword [rsp+48]
 xor edx,edx
 div qword [rsp+40]
 xchg rax,rcx ; rcx holds the symbol count
 dec rcx

find_the_symbol:
 test rcx,rcx
 jz exit_fail

 mov rax, qword [rsp+40]
 mov rdi, qword [rsp+48]
 imul rax,rcx
 add rdi, rax ; rdi holds the current symbol
 
 mov edx, dword [rdi] ; edx holds symbol->st_name
 test edx,edx
 jz move_to_next_symbol
 mov rsi, [rdi+8] ; rsi holds symbol->st_value
 test rsi,rsi
 jz move_to_next_symbol

 mov r8, qword [rsp+56]
 add r8, rdx

calculate_ror13_hash:
 xor eax,eax
 xor r9d,r9d
calculate_ror13_hash_loop:
 mov r9b, byte [r8]
 test r9b, r9b
 jz check_if_we_have_found_the_function
 ror eax, 0xd
 add eax, r9d
 inc r8
 jmp calculate_ror13_hash_loop
check_if_we_have_found_the_function:
 cmp eax, dword [rsp+64]
 je calculate_the_address_of_symbol

move_to_next_symbol:
 dec rcx
 jmp find_the_symbol

calculate_the_address_of_symbol:
 mov rax, qword [rsp+24]
 add rax, rsi
 jmp exit_munmap

exit_fail:
 xor eax,eax
exit_munmap:
 mov qword [rsp+24], rax
 xor rdx,rdx
 push 11
 pop rax
 mov rdi, qword [rsp+16]
 test rdi,rdi
 jz exit_close_fd
 mov rsi, qword [rsp+8]
 cmp rsi,rdx
 jle exit_close_fd
 syscall

exit_close_fd:
 xor rdx,rdx
 push 3
 pop rax
 mov rdi, qword [rsp]
 cmp rdi,rdx
 jle exit
 syscall

exit:
 mov rax, qword [rsp+24]
 add rsp,80
 ret