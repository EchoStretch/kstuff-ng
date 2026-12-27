BITS 64

%ifndef KSTUFF_OBS
%define KSTUFF_OBS 0
%endif

; Relocatable SceShellCore wrappers for the four game-package APIs.
; The blob is installed in a private RX mapping and the corresponding PLT GOT
; slots are redirected to its entry points.  Keep this file freestanding: it
; must not contain relocations or external data.

%define FPKG_CONTROL_SYSCALL              0x700000027
%define FPKG_CONTROL_MAGIC                0x505052504C41494E
%define FPKG_CONTROL_VERSION              9
%define FPKG_CONTROL_CLEAR                0
%define FPKG_CONTROL_BEGIN                1
%define FPKG_CONTROL_WRITE                2
%define FPKG_CONTROL_CHECK                3
%define FPKG_CONTROL_ARM                  9
%define FPKG_CONTROL_TRACE                10
%define FPKG_CONTROL_SCOPE_ENTER          11
%define FPKG_CONTROL_SCOPE_LEAVE          12

%define FPKG_SCOPE_GAME_MOUNT            1
%define FPKG_SCOPE_GAME_UNMOUNT          2
%define FPKG_SCOPE_FPKG_MOUNT             3
%define FPKG_SCOPE_FPKG_UNMOUNT           4
%define FPKG_HOOK_SCOPE_BIT               0x100
%define FPKG_HOOK_PLAINTEXT_BIT           0x200
; Encrypted package whose passcode CHECK has not confirmed yet.  While set,
; every failure takes the stock path; without it, a claimed package fails.
%define FPKG_HOOK_UNPROVEN_SHIFT          10
%define FPKG_HOOK_UNPROVEN_BIT            (1 << FPKG_HOOK_UNPROVEN_SHIFT)

%define FPKG_FIH_SIZE                     0x1000
%define FPKG_SUPERBLOCK_SIZE              0x5A0
%define FPKG_CONTENT_ID_SIZE              0x30
%define FPKG_VERIFIER_SIZE                0x20
; Stack buffer in the order of struct kstuff_fpkg_plaintext_staging, then the
; hook's own CNT scratch and three locals.
%define FPKG_CONTENT_ID                   (FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SIZE)
%define FPKG_VERIFIER                     (FPKG_CONTENT_ID + FPKG_CONTENT_ID_SIZE)
%define FPKG_STAGING_SIZE                 (FPKG_VERIFIER + FPKG_VERIFIER_SIZE)
%define FPKG_CNT_BUFFER                   FPKG_STAGING_SIZE
%define FPKG_CNT_HEADER_SIZE              0x70
%define FPKG_CNT_POSITION                 (FPKG_CNT_BUFFER + FPKG_CNT_HEADER_SIZE)
%define FPKG_ENTRY_POSITION               (FPKG_CNT_POSITION + 8)
%define FPKG_ENTRIES_LEFT                 (FPKG_ENTRY_POSITION + 8)
%define FPKG_STACK_SIZE                   (FPKG_ENTRIES_LEFT + 8)

%define FPKG_FIH_SIGNED_OFFSET            0x05
%define FPKG_FIH_CNT_OFFSET               0x58
; The CNT is big endian.
%define FPKG_CNT_ENTRY_COUNT              0x10
%define FPKG_CNT_ENTRY_TABLE              0x18
%define FPKG_CNT_CONTENT_ID               0x40
%define FPKG_CNT_ENTRY_SIZE               0x20
%define FPKG_CNT_ENTRY_KEYS_BE            0x10000000
; Bounds the reads a malformed table can cause; ENTRY_KEYS comes second.
%define FPKG_CNT_MAX_ENTRIES              0x400
%define FPKG_ENTRY_KEYS_VERIFIER          0x40

%define FPKG_OPT_STAGE1_IMAGE             0x00
%define FPKG_OPT_STAGE1_SUPERBLOCK_OFFSET 0x20

%define FPKG_SUPERBLOCK_MODE_OFFSET       0x1C
%define FPKG_SUPERBLOCK_SEED_OFFSET       0x370
%define FPKG_MODE_NATIVE_ENCRYPTED        0x000D

%define FPKG_SYSCALL_TARGET_PLACEHOLDER   0x4C43535953525050
%define FPKG_CLOSE_TARGET_PLACEHOLDER     0x3145534F4C435250
%define FPKG_OPEN_TARGET_PLACEHOLDER      0x314E45504F525050
%define FPKG_PREAD_TARGET_PLACEHOLDER     0x3144414552525050
%define FPKG_MOUNT_TARGET_PLACEHOLDER     0x31544E554D525050
%define GAME_MOUNT_TARGET_PLACEHOLDER    0x31544E554D454D47
%define GAME_UNMOUNT_TARGET_PLACEHOLDER  0x31544D55454D4147
%define FPKG_UNMOUNT_TARGET_PLACEHOLDER   0x31544D5552505050

%define GAME_MOUNT_ENTRY_MARKER          0x314D47454B504746
%define GAME_UNMOUNT_ENTRY_MARKER        0x315547454B504746
%define FPKG_UNMOUNT_ENTRY_MARKER         0x315550504B504746

%macro CALL_ABS_PLACEHOLDER 1
    mov r11, %1
    call r11
%endmacro

fpkg_mount_hook:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, FPKG_STACK_SIZE

    mov r12, rdi                    ; SceFsMountPprPkgOpt *
    mov r13, rsi                    ; stage-1 unit output
    mov r14, rdx                    ; stage-2 unit output
    xor r15d, r15d                  ; 0=none, 1=BEGIN, 2=ARMED

    ; The scope is active for the complete public API call, including native
    ; mounts.  If ENTER fails, the stock call still runs but kstuff will not
    ; arm any nmount traps (fail closed for fake/plaintext handling).
    mov esi, FPKG_CONTROL_SCOPE_ENTER
    mov edx, FPKG_CONTROL_VERSION
    mov r8d, FPKG_SCOPE_FPKG_MOUNT
    xor r9d, r9d
    call fpkg_control
    test rax, rax
    jnz .scope_entered
    or r15d, FPKG_HOOK_SCOPE_BIT
.scope_entered:

    test r12, r12
    jz .call_original
    mov rdi, [r12 + FPKG_OPT_STAGE1_IMAGE]
    test rdi, rdi
    jz .call_original

    mov edx, 1                     ; entered the patched call site
    call fpkg_trace
    mov rdi, [r12 + FPKG_OPT_STAGE1_IMAGE]

    xor esi, esi                    ; O_RDONLY
    xor edx, edx
    CALL_ABS_PLACEHOLDER FPKG_OPEN_TARGET_PLACEHOLDER
    test eax, eax
    js .call_original
    mov ebx, eax                    ; fd

    mov edx, 2                     ; package file opened
    call fpkg_trace

    mov edi, ebx
    mov rsi, rsp
    mov edx, FPKG_FIH_SIZE
    xor ecx, ecx
    call .pread_exact
    test eax, eax
    jnz .close_and_call_original

    mov edx, 3                     ; FIH snapshot read
    call fpkg_trace

    mov edi, ebx
    lea rsi, [rsp + FPKG_FIH_SIZE]
    mov edx, FPKG_SUPERBLOCK_SIZE
    ; ShellCore stores the package-absolute outer superblock offset here.
    ; libSceFsInternalForVsh later subtracts opt+0x18 only when it creates
    ; the kernel-relative mount option; pread itself uses opt+0x20 verbatim.
    mov rcx, [r12 + FPKG_OPT_STAGE1_SUPERBLOCK_OFFSET]
    call .pread_exact
    test eax, eax
    jnz .close_and_call_original

    ; TRACE stage 4 carries the first half of the marker actually read from
    ; disk.  This distinguishes an old-layout superblock offset from a failed
    ; control syscall without dereferencing ShellCore memory in the kernel.
    mov r8, [rsp + FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SEED_OFFSET]
    mov edx, 4                     ; outer superblock snapshot read
    call fpkg_trace

    ; Avoid invoking the comparatively expensive control protocol for native
    ; packages. Full structural validation is performed again by kstuff CHECK.
    cmp dword [rsp], 0x4849467F     ; "\x7fFIH"
    jne .close_and_call_original
    cmp word [rsp + FPKG_FIH_SIZE + FPKG_SUPERBLOCK_MODE_OFFSET], FPKG_MODE_NATIVE_ENCRYPTED
    jne .close_and_call_original
    mov rax, 0x4E49414C50525050     ; "PPRPLAIN" in memory byte order
    cmp [rsp + FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SEED_OFFSET], rax
    jne .encrypted
    mov rax, 0x21485455414F4E2D     ; "-NOAUTH!" in memory byte order
    cmp [rsp + FPKG_FIH_SIZE + FPKG_SUPERBLOCK_SEED_OFFSET + 8], rax
    jne .encrypted

    call fpkg_close
    mov edx, 5                     ; plaintext/no-auth marker accepted
    call fpkg_trace
    or r15d, FPKG_HOOK_PLAINTEXT_BIT
    jmp .begin

.encrypted:
    ; PSN packages have 0x80 here and always keep the stock path.
    cmp byte [rsp + FPKG_FIH_SIGNED_OFFSET], 0
    jne .close_and_call_original
    or r15d, FPKG_HOOK_UNPROVEN_BIT

    ; BEGIN(version, keyed).  For an encrypted package it comes before the CNT
    ; reads, so a console without the A53 key hook does nothing extra.
.begin:
    mov esi, FPKG_CONTROL_BEGIN
    mov edx, FPKG_CONTROL_VERSION
    xor r10d, r10d
    mov r8d, r15d
    shr r8d, FPKG_HOOK_UNPROVEN_SHIFT
    xor r9d, r9d
    call fpkg_control
    jc .retry_begin
    test rax, rax
    jz .begin_ready

.retry_begin:
    ; Recover a partial same-thread BEGIN/ARM left by an interrupted call.
    ; CLEAR cannot steal staging owned by a different thread.
    xor r8d, r8d
    call fpkg_clear
    mov esi, FPKG_CONTROL_BEGIN
    mov edx, FPKG_CONTROL_VERSION
    xor r10d, r10d
    mov r8d, r15d
    shr r8d, FPKG_HOOK_UNPROVEN_SHIFT
    xor r9d, r9d
    call fpkg_control
    jc .begin_failed
    test rax, rax
    jz .begin_ready
.begin_failed:
    test r15d, FPKG_HOOK_UNPROVEN_BIT
    jz .fail_claimed
    jmp .close_and_call_original

.begin_ready:
    or r15d, 1
    mov edx, 6                     ; staging ownership acquired
    call fpkg_trace

    ; A plaintext package sends no key fields.
    lea rdi, [rsp + FPKG_CONTENT_ID]
    mov ecx, (FPKG_CONTENT_ID_SIZE + FPKG_VERIFIER_SIZE) / 8
    xor eax, eax
    rep stosq
    test r15d, FPKG_HOOK_UNPROVEN_BIT
    jz .write_staging

    ; Content id and passcode verifier from the CNT.  Its offset is held below
    ; 2^40, so adding 32-bit fields from the file cannot wrap or go negative.
    mov rcx, [rsp + FPKG_FIH_CNT_OFFSET]
    mov [rsp + FPKG_CNT_POSITION], rcx
    mov rax, rcx
    shr rax, 40
    jnz .key_fields_failed
    mov edi, ebx
    lea rsi, [rsp + FPKG_CNT_BUFFER]
    mov edx, FPKG_CNT_HEADER_SIZE
    call .pread_exact
    test eax, eax
    jnz .key_fields_failed
    cmp dword [rsp + FPKG_CNT_BUFFER], 0x544E437F ; "\x7fCNT"
    jne .key_fields_failed
    lea rsi, [rsp + FPKG_CNT_BUFFER + FPKG_CNT_CONTENT_ID]
    lea rdi, [rsp + FPKG_CONTENT_ID]
    mov ecx, FPKG_CONTENT_ID_SIZE / 8
    rep movsq
    mov eax, [rsp + FPKG_CNT_BUFFER + FPKG_CNT_ENTRY_COUNT]
    bswap eax
    mov [rsp + FPKG_ENTRIES_LEFT], eax
    dec eax                         ; an empty table wraps and fails too
    cmp eax, FPKG_CNT_MAX_ENTRIES
    jae .key_fields_failed
    mov eax, [rsp + FPKG_CNT_BUFFER + FPKG_CNT_ENTRY_TABLE]
    bswap eax
    add rax, [rsp + FPKG_CNT_POSITION]
    mov [rsp + FPKG_ENTRY_POSITION], rax

.find_entry_keys:
    mov edi, ebx
    lea rsi, [rsp + FPKG_CNT_BUFFER]
    mov edx, FPKG_CNT_ENTRY_SIZE
    mov rcx, [rsp + FPKG_ENTRY_POSITION]
    call .pread_exact
    test eax, eax
    jnz .key_fields_failed
    cmp dword [rsp + FPKG_CNT_BUFFER], FPKG_CNT_ENTRY_KEYS_BE
    je .entry_keys_found
    add qword [rsp + FPKG_ENTRY_POSITION], FPKG_CNT_ENTRY_SIZE
    dec dword [rsp + FPKG_ENTRIES_LEFT]
    jnz .find_entry_keys
    jmp .key_fields_failed

.entry_keys_found:
    mov eax, [rsp + FPKG_CNT_BUFFER + 0x14] ; entry size
    bswap eax
    cmp eax, FPKG_ENTRY_KEYS_VERIFIER + FPKG_VERIFIER_SIZE
    jb .key_fields_failed
    mov ecx, [rsp + FPKG_CNT_BUFFER + 0x10] ; entry offset
    bswap ecx
    add rcx, [rsp + FPKG_CNT_POSITION]
    add rcx, FPKG_ENTRY_KEYS_VERIFIER
    mov edi, ebx
    lea rsi, [rsp + FPKG_VERIFIER]
    mov edx, FPKG_VERIFIER_SIZE
    call .pread_exact
    test eax, eax
    jnz .key_fields_failed
    call fpkg_close
    mov edx, 10                    ; content id and verifier read
    call fpkg_trace

.write_staging:
    ; WRITE(offset, 0, word0, word1), 16 bytes per request.
    xor ebx, ebx
.write_loop:
    mov esi, FPKG_CONTROL_WRITE
    mov edx, ebx
    xor r10d, r10d
    mov r8, [rsp + rbx]
    mov r9, [rsp + rbx + 8]
    call fpkg_control
    jc .abort_protocol
    test rax, rax
    jnz .abort_protocol
    add ebx, 16
    cmp ebx, FPKG_STAGING_SIZE
    jb .write_loop

    mov edx, 7                     ; complete snapshot transferred
    call fpkg_trace

    ; CHECK must return a zero validation mask.
    mov esi, FPKG_CONTROL_CHECK
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call fpkg_control
    jc .abort_protocol
    test rax, rax
    jnz .abort_protocol
    and r15d, ~FPKG_HOOK_UNPROVEN_BIT

    mov edx, 8                     ; kernel-side validation passed
    call fpkg_trace

    ; ARM the one-shot same-thread session.
    mov esi, FPKG_CONTROL_ARM
    mov edx, FPKG_CONTROL_VERSION
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    call fpkg_control
    jc .abort_protocol
    test rax, rax
    jnz .abort_protocol
    and r15d, FPKG_HOOK_SCOPE_BIT
    or r15d, 2
    mov edx, 9                     ; one-shot mount latch armed
    call fpkg_trace
    jmp .call_original

.close_and_call_original:
    call fpkg_close
    jmp .call_original

.key_fields_failed:
    call fpkg_close

.abort_protocol:
    xor r8d, r8d                   ; protocol abort, no mount result
    call fpkg_clear
    test r15d, FPKG_HOOK_UNPROVEN_BIT
    jz .abort_claimed
    and r15d, FPKG_HOOK_SCOPE_BIT
    jmp .call_original
.abort_claimed:
    and r15d, (FPKG_HOOK_SCOPE_BIT | FPKG_HOOK_PLAINTEXT_BIT)

.fail_claimed:
    ; Once the explicit on-disk marker or the default passcode has been
    ; accepted, never fall back to native verifyImage.  For plaintext, that
    ; would turn a recoverable protocol error into an IOC wait with plaintext
    ; bytes interpreted as authenticated data.
    mov ebx, 0x80020016            ; SCE kernel EINVAL
    jmp .leave_scope

.call_original:
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    CALL_ABS_PLACEHOLDER FPKG_MOUNT_TARGET_PLACEHOLDER
    mov ebx, eax

    mov eax, r15d
    and eax, 3
    cmp eax, 2
    jne .leave_scope
    mov r8d, ebx                   ; complete lifecycle on mount failure
    call fpkg_clear

.leave_scope:
    test r15d, FPKG_HOOK_SCOPE_BIT
    jz .return_result
    mov esi, FPKG_CONTROL_SCOPE_LEAVE
    mov edx, FPKG_CONTROL_VERSION
    mov r8d, FPKG_SCOPE_FPKG_MOUNT
    mov r9d, ebx
    call fpkg_control

.return_result:
    mov eax, ebx
    add rsp, FPKG_STACK_SIZE
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

; rdi=fd, rsi=buffer, rdx=size, rcx=file offset
; Returns zero only after the complete range has been read.
.pread_exact:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov ebx, edi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
.pread_loop:
    mov edi, ebx
    mov rsi, r12
    mov rdx, r13
    mov rcx, r14
    CALL_ABS_PLACEHOLDER FPKG_PREAD_TARGET_PLACEHOLDER
    test rax, rax
    jle .pread_failed
    add r12, rax
    add r14, rax
    sub r13, rax
    jne .pread_loop
    xor eax, eax
    jmp .pread_return
.pread_failed:
    mov eax, -1
.pread_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ebx=fd.  The only close site, because core checks how often each placeholder
; occurs.
fpkg_close:
    sub rsp, 8
    mov edi, ebx
    CALL_ABS_PLACEHOLDER FPKG_CLOSE_TARGET_PLACEHOLDER
    add rsp, 8
    ret

; Inputs follow the registers captured by kekcall:
; RSI=operation, RDX=arg0, R8=arg2, R9=arg3. R10/arg1 is not captured.
fpkg_control:
    ; SysV requires a 16-byte aligned RSP at a nested call site. All wrapper
    ; callers enter here with RSP mod 16 = 8 after their CALL instruction.
    sub rsp, 8
    xor ecx, ecx                    ; getpid+7 moves RCX to syscall R10
    mov rdi, FPKG_CONTROL_MAGIC
    mov rax, FPKG_CONTROL_SYSCALL
    ; Early kernels reject syscall instructions outside libkernel. Keep the
    ; validated getpid+7 trampoline address in this freestanding blob.
    mov r11, FPKG_SYSCALL_TARGET_PLACEHOLDER
    call r11
    lea rsp, [rsp + 8]                ; preserve syscall carry flag
    ret

; EDX is the last successfully completed hook stage.  The trace is advisory:
; failure to record it must never change the stock mount path.
fpkg_trace:
%if KSTUFF_OBS
    push rbx
    mov ebx, edx
    mov esi, FPKG_CONTROL_TRACE
    xor r10d, r10d
    xor r9d, r9d
    call fpkg_control
    mov edx, ebx
    pop rbx
%endif
    ret

fpkg_clear:
    push rbx
    mov rbx, r8
    mov esi, FPKG_CONTROL_CLEAR
    mov edx, FPKG_CONTROL_VERSION
    xor r10d, r10d
    xor r9d, r9d
    call fpkg_control
    test rax, rax
    jz .fpkg_clear_done
    mov r8, rbx
    mov esi, FPKG_CONTROL_CLEAR
    mov edx, FPKG_CONTROL_VERSION
    xor r10d, r10d
    xor r9d, r9d
    call fpkg_control
.fpkg_clear_done:
    pop rbx
    ret

; The three simple wrappers share one body.  Their public APIs may evolve,
; so preserve all six integer argument registers rather than relying on a
; firmware-specific prototype.  R10 carries the scope id and R11 the original
; resolved import target.
fpkg_scope_wrapper:
    push r11
    push r10
    push r9
    push r8
    push rcx
    push rdx
    push rsi
    push rdi
    sub rsp, 24

    mov byte [rsp + 8], 0
    mov esi, FPKG_CONTROL_SCOPE_ENTER
    mov edx, FPKG_CONTROL_VERSION
    mov r8, [rsp + 72]
    xor r9d, r9d
    call fpkg_control
    test rax, rax
    setz byte [rsp + 8]

    mov rdi, [rsp + 24]
    mov rsi, [rsp + 32]
    mov rdx, [rsp + 40]
    mov rcx, [rsp + 48]
    mov r8,  [rsp + 56]
    mov r9,  [rsp + 64]
    call qword [rsp + 80]
    mov [rsp], eax

    cmp byte [rsp + 8], 0
    je .return
    mov esi, FPKG_CONTROL_SCOPE_LEAVE
    mov edx, FPKG_CONTROL_VERSION
    mov r8, [rsp + 72]
    mov r9d, [rsp]
    call fpkg_control

.return:
    mov eax, [rsp]
    add rsp, 24
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop r8
    pop r9
    pop r10
    pop r11
    ret

    dq GAME_MOUNT_ENTRY_MARKER
game_mount_hook:
    mov r10d, FPKG_SCOPE_GAME_MOUNT
    mov r11, GAME_MOUNT_TARGET_PLACEHOLDER
    jmp fpkg_scope_wrapper

    dq GAME_UNMOUNT_ENTRY_MARKER
game_unmount_hook:
    mov r10d, FPKG_SCOPE_GAME_UNMOUNT
    mov r11, GAME_UNMOUNT_TARGET_PLACEHOLDER
    jmp fpkg_scope_wrapper

    dq FPKG_UNMOUNT_ENTRY_MARKER
fpkg_unmount_hook:
    mov r10d, FPKG_SCOPE_FPKG_UNMOUNT
    mov r11, FPKG_UNMOUNT_TARGET_PLACEHOLDER
    jmp fpkg_scope_wrapper
