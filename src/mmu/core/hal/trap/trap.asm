.code
extern m_is_hooked_called:dq
extern get_exception_context:PROC
extern exception_handler:PROC
extern get_exception_record:PROC
extern ke_bug_check:PROC
extern kd_trap_org:dq

halp_tsc_query_counter_ordered PROC

	rdtscp
	shl      rdx, 20h
	or       rax, rdx
	ret
halp_tsc_query_counter_ordered ENDP;

;r13 = exception context
kd_trap_hk PROC

	push rcx
	push rdx
    sub rsp,0E8h  

    lea rax, m_is_hooked_called
    lock inc qword ptr [rax]
       
	call get_exception_context
	cmp rax,1
	jne filt
    
    ;to do clear KiFreezeFlag
    ;fix: not neccessary to clear since no other function use it

    ;is an exception
	call get_exception_record
    cmp rax,0
    je dbgbreak

	mov rcx, rax
	mov rdx, r13
	call exception_handler
    
    ; still here so it's a debug break or something

dbgbreak:
    xor rcx, rcx
    call ke_bug_check

filt:
    add rsp, 0E8h  
	pop rdx
	pop rcx
	;jmp halp_tsc_query_counter_ordered

    jmp [kd_trap_org]

kd_trap_hk ENDP

restore_context proc
    ;push stack segment selector
    mov eax, ss
    push rax

    ;push stack pointer
    mov rax, [rcx + 0]
    push rax

    ;push arithmetic/system flags   rflags
    mov rax, [rcx + 78h]    
    ;xor rax, 200h ; enable interrupts
    push rax

    ;push code segment selector
    mov eax, cs
    push rax

    ;push instruction pointer
    mov rax, [rcx + 8]
    push rax

    ;set arguments

    mov rdx, [rcx + 18h]
    mov r8,  [rcx + 20h]
    mov r9,  [rcx + 28h]
    mov rax, [rcx + 30h]

    mov r12, [rcx + 38h]
    mov r13, [rcx + 40h]
    mov r14, [rcx + 48h]
    mov r15, [rcx + 50h]
    mov rdi, [rcx + 58h]
    mov rsi, [rcx + 60h]
    mov rbx, [rcx + 68h]
    mov rbp, [rcx + 70h]

    mov rcx, [rcx + 10h]

    ;clear trace
    xor rax, rax

    ;goto code
    iretq
restore_context endp

get_r12 proc
    mov rax,r12
    ret
get_r12 endp

set_r12 proc
    mov r12,rcx
    ret
set_r12 endp

get_r13 proc
    mov rax,r13
    ret
get_r13 endp

set_r13 proc
    mov r13,rcx
    ret
set_r13 endp
end