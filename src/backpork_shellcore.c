#include "backpork_shellcore.h"

#include "backpork.h"
#include "backpork_shellcore_protocol_defs.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>

#define BACKPORK_SHELLCORE_AUTHID UINT64_C(0x4800000000010003)
#define BACKPORK_SHELLCORE_PROLOGUE_SIZE 12u
#define BACKPORK_SHELLCORE_SIGNATURE_SIZE 64u

typedef struct backpork_shellcore_request {
    uint32_t magic;
    uint16_t version;
    uint16_t operation;
    char title_id[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];
} backpork_shellcore_request_t;

typedef struct backpork_shellcore_response {
    int32_t status;
} backpork_shellcore_response_t;

typedef struct backpork_shellcore_offsets {
    uint16_t firmware;
    uint8_t kit;
    const char *name;
    uintptr_t bridge_cave_offset;
    size_t bridge_cave_size;
    uintptr_t sandbox_call_target_offset;
    uintptr_t launch_app_offset;
    size_t launch_app_patch_size;
    uintptr_t sandbox_ready_call_offset;
} backpork_shellcore_offsets_t;

enum {
    BACKPORK_SHELLCORE_KIT_RETAIL = 0,
    BACKPORK_SHELLCORE_KIT_TESTKIT = 1,
    BACKPORK_SHELLCORE_KIT_DEVKIT = 2,
};

static const backpork_shellcore_offsets_t g_shellcore_offsets[] = {
#include "backpork_shellcore_offsets.inc"
};

typedef struct backpork_shellcore_import {
    const uint8_t *slot;
    const char *name;
} backpork_shellcore_import_t;

extern const uint8_t sm_shellcore_bridge_blob_start[];
extern const uint8_t sm_shellcore_bridge_base_end[];
extern const uint8_t sm_shellcore_bridge_launch_hook[];
extern const uint8_t sm_shellcore_bridge_sandbox_hook[];
extern const uint8_t sm_shellcore_bridge_sandbox_original[];
extern const uint8_t sm_shellcore_bridge_launch_trampoline[];
extern const uint8_t sm_shellcore_bridge_socket[];
extern const uint8_t sm_shellcore_bridge_setsockopt[];
extern const uint8_t sm_shellcore_bridge_connect[];
extern const uint8_t sm_shellcore_bridge_read[];
extern const uint8_t sm_shellcore_bridge_write[];
extern const uint8_t sm_shellcore_bridge_close[];

static const backpork_shellcore_import_t g_bridge_imports[] = {
    {sm_shellcore_bridge_socket, "socket"},
    {sm_shellcore_bridge_setsockopt, "setsockopt"},
    {sm_shellcore_bridge_connect, "connect"},
    {sm_shellcore_bridge_read, "read"},
    {sm_shellcore_bridge_write, "write"},
    {sm_shellcore_bridge_close, "close"},
};

static pthread_mutex_t g_service_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_pending_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_service_thread;
static int g_service_started;
static int g_listen_fd = -1;
static char g_pending_title_id[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];

_Static_assert(sizeof(backpork_shellcore_request_t) ==
                   SM_SHELLCORE_REQUEST_SIZE,
               "unexpected BackPork ShellCore request size");
_Static_assert(sizeof(backpork_shellcore_response_t) ==
                   SM_SHELLCORE_RESPONSE_SIZE,
               "unexpected BackPork ShellCore response size");
_Static_assert(sizeof(SM_SHELLCORE_SOCKET_PATH) + 2 ==
                   SM_SHELLCORE_BRIDGE_SOCKADDR_SIZE,
               "BackPork ShellCore socket path encoding mismatch");
_Static_assert(BACKPORK_SHELLCORE_PROLOGUE_SIZE +
                   SM_SHELLCORE_BRIDGE_RELATIVE_JUMP_SIZE <=
                   SM_SHELLCORE_BRIDGE_TRAMPOLINE_SIZE,
               "BackPork trampoline does not fit in its bridge slot");
_Static_assert(SM_SHELLCORE_BRIDGE_SO_NOSIGPIPE == SO_NOSIGPIPE,
               "BackPork ShellCore SO_NOSIGPIPE mismatch");

extern int sceKernelIsDevKit(void);
extern int sceKernelIsTestKit(void);

static uint8_t shellcore_current_kit(void)
{
    if(sceKernelIsDevKit())
        return BACKPORK_SHELLCORE_KIT_DEVKIT;
    if(sceKernelIsTestKit())
        return BACKPORK_SHELLCORE_KIT_TESTKIT;
    return BACKPORK_SHELLCORE_KIT_RETAIL;
}

static const backpork_shellcore_offsets_t *shellcore_offsets_for_firmware(
    uint32_t raw_firmware, uint8_t kit)
{
    uint16_t firmware = (uint16_t)((raw_firmware >> 16) & 0xffffu);
    for(size_t i = 0; i < sizeof(g_shellcore_offsets) /
                            sizeof(g_shellcore_offsets[0]); ++i)
    {
        if(g_shellcore_offsets[i].firmware == firmware &&
           g_shellcore_offsets[i].kit == kit)
            return &g_shellcore_offsets[i];
    }
    return NULL;
}

static pid_t find_process_pid(const char *name)
{
    int mib[4] = {1, 14, 8, 0};
    pid_t mypid = getpid();
    size_t buf_size = 0;
    if(sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0 || buf_size == 0)
        return -1;

    uint8_t *buf = malloc(buf_size);
    if(!buf)
        return -1;
    if(sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0)
    {
        free(buf);
        return -1;
    }

    pid_t found = -1;
    size_t wanted_name_size = strlen(name);
    for(size_t offset = 0; offset + sizeof(int) <= buf_size;)
    {
        int entry_size = 0;
        memcpy(&entry_size, buf + offset, sizeof(entry_size));
        if(entry_size < 447 + 2 || (size_t)entry_size > buf_size - offset)
            break;

        pid_t pid = -1;
        memcpy(&pid, buf + offset + 72, sizeof(pid));
        const char *proc_name = (const char *)(buf + offset + 447);
        size_t available_name_size = (size_t)entry_size - 447u;
        if(available_name_size > 32u)
            available_name_size = 32u;
        if(pid != mypid &&
           strnlen(proc_name, available_name_size) == wanted_name_size &&
           wanted_name_size <= available_name_size &&
           memcmp(proc_name, name, wanted_name_size) == 0)
            found = pid;
        offset += (size_t)entry_size;
    }
    free(buf);
    return found;
}

static pid_t find_shellcore_pid(void)
{
    pid_t pid = find_process_pid("SceShellCore");
    if(pid <= 0)
        pid = find_process_pid("SceShellCore.elf");
    return pid;
}

static int privileged_ptrace(int request, pid_t pid, void *address, int data)
{
    static const uint8_t privileged_caps[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    pid_t self = getpid();
    uint8_t saved_caps[sizeof(privileged_caps)];
    uint64_t saved_authid = kernel_get_ucred_authid(self);
    if(!saved_authid || kernel_get_ucred_caps(self, saved_caps) != 0)
        return -1;

    if(kernel_set_ucred_authid(self, BACKPORK_SHELLCORE_AUTHID) != 0 ||
       kernel_set_ucred_caps(self, privileged_caps) != 0)
    {
        (void)kernel_set_ucred_authid(self, saved_authid);
        (void)kernel_set_ucred_caps(self, saved_caps);
        return -1;
    }

    int result = ptrace(request, pid, (caddr_t)address, data);
    int saved_errno = errno;
    int auth_restored = kernel_set_ucred_authid(self, saved_authid) == 0;
    int caps_restored = kernel_set_ucred_caps(self, saved_caps) == 0;
    if(!auth_restored || !caps_restored)
    {
        errno = EPERM;
        return -1;
    }
    errno = saved_errno;
    return result;
}

static int attach_shellcore(pid_t pid)
{
    if(privileged_ptrace(PT_ATTACH, pid, NULL, 0) != 0)
        return -1;
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while(waited < 0 && errno == EINTR);
    if(waited == pid && WIFSTOPPED(status))
        return 0;
    (void)privileged_ptrace(PT_DETACH, pid, NULL, 0);
    return -1;
}

static int read_remote(pid_t pid, uintptr_t address, void *data, size_t size)
{
    return mdbg_copyout(pid, (intptr_t)address, data, size) == 0;
}

static int write_remote(pid_t pid, uintptr_t address, const void *data,
                        size_t size)
{
    if(mdbg_copyin(pid, data, (intptr_t)address, size) != 0)
        return 0;
    uint8_t verify[256];
    const uint8_t *expected = data;
    while(size)
    {
        size_t chunk = size < sizeof(verify) ? size : sizeof(verify);
        if(!read_remote(pid, address, verify, chunk) ||
           memcmp(verify, expected, chunk) != 0)
            return 0;
        address += chunk;
        expected += chunk;
        size -= chunk;
    }
    return 1;
}

static int remote_bytes_zero(pid_t pid, uintptr_t address, size_t size)
{
    uint8_t data[256];
    while(size)
    {
        size_t chunk = size < sizeof(data) ? size : sizeof(data);
        if(!read_remote(pid, address, data, chunk))
            return 0;
        for(size_t i = 0; i < chunk; ++i)
            if(data[i] != 0)
                return 0;
        address += chunk;
        size -= chunk;
    }
    return 1;
}

static int symbol_offset(const uint8_t *symbol, size_t size,
                         size_t blob_size, size_t *offset_out)
{
    uintptr_t start = (uintptr_t)sm_shellcore_bridge_blob_start;
    uintptr_t address = (uintptr_t)symbol;
    if(address < start || address - start > blob_size ||
       size > blob_size - (size_t)(address - start))
        return 0;
    *offset_out = (size_t)(address - start);
    return 1;
}

static int set_bridge_pointer(uint8_t *bridge, size_t blob_size,
                              const uint8_t *symbol, uintptr_t value)
{
    size_t offset;
    if(!symbol_offset(symbol, sizeof(value), blob_size, &offset))
        return 0;
    memcpy(bridge + offset, &value, sizeof(value));
    return 1;
}

static int resolve_bridge_imports(pid_t pid, uint8_t *bridge,
                                  size_t blob_size)
{
    uint32_t handle = UINT32_MAX;
    if(kernel_dynlib_handle(pid, "libkernel_sys.sprx", &handle) != 0)
        return 0;

    for(size_t i = 0; i < sizeof(g_bridge_imports) /
                            sizeof(g_bridge_imports[0]); ++i)
    {
        uintptr_t address = (uintptr_t)kernel_dynlib_dlsym(
            pid, handle, g_bridge_imports[i].name);
        if(address == 0 ||
           !set_bridge_pointer(bridge, blob_size,
                               g_bridge_imports[i].slot, address))
            return 0;
    }
    return 1;
}

static int build_relative_branch(uint8_t branch[5], uintptr_t source,
                                 uintptr_t destination, uint8_t opcode)
{
    int64_t wide = (int64_t)destination - (int64_t)(source + 5u);
    int32_t displacement = (int32_t)wide;
    if((int64_t)displacement != wide)
        return 0;
    branch[0] = opcode;
    memcpy(branch + 1, &displacement, sizeof(displacement));
    return 1;
}

static int install_shellcore_hooks(pid_t pid)
{
    uint32_t raw_firmware = kernel_get_fw_version();
    uint8_t kit = shellcore_current_kit();
    const backpork_shellcore_offsets_t *offsets =
        shellcore_offsets_for_firmware(raw_firmware, kit);
    if(!offsets)
    {
        klog_printf("kstuff-ng: backpork: no ShellCore profile for fw=%04x kit=%u\n",
                    (unsigned)((raw_firmware >> 16) & 0xffffu), kit);
        return -1;
    }

    size_t blob_size = (size_t)(sm_shellcore_bridge_base_end -
                                sm_shellcore_bridge_blob_start);
    if(blob_size < BACKPORK_SHELLCORE_SIGNATURE_SIZE ||
       blob_size > SM_SHELLCORE_BRIDGE_MAX_BLOB_SIZE ||
       blob_size > offsets->bridge_cave_size ||
       offsets->launch_app_patch_size != BACKPORK_SHELLCORE_PROLOGUE_SIZE)
    {
        klog_printf("kstuff-ng: backpork: invalid ShellCore bridge layout size=%zu\n",
                    blob_size);
        return -1;
    }

    if(attach_shellcore(pid) != 0)
    {
        klog_printf("kstuff-ng: backpork: cannot attach to SceShellCore pid=%d: %s\n",
                    pid, strerror(errno));
        return -1;
    }

    int result = -1;
    int launch_patched = 0;
    int sandbox_patched = 0;
    uintptr_t image_base = (uintptr_t)kernel_dynlib_mapbase_addr(pid, 0);
    if(!image_base || offsets->bridge_cave_offset > UINTPTR_MAX - image_base ||
       offsets->launch_app_offset > UINTPTR_MAX - image_base ||
       offsets->sandbox_ready_call_offset > UINTPTR_MAX - image_base)
        goto done;

    uintptr_t bridge_address = image_base + offsets->bridge_cave_offset;
    uintptr_t launch_address = image_base + offsets->launch_app_offset;
    uintptr_t sandbox_call_address =
        image_base + offsets->sandbox_ready_call_offset;
    uint8_t original_launch[BACKPORK_SHELLCORE_PROLOGUE_SIZE];
    uint8_t original_call[SM_SHELLCORE_BRIDGE_RELATIVE_JUMP_SIZE];
    const uint8_t expected_prologue[4] = {0x55, 0x48, 0x89, 0xe5};
    if(!read_remote(pid, launch_address, original_launch,
                    sizeof(original_launch)) ||
       memcmp(original_launch, expected_prologue,
              sizeof(expected_prologue)) != 0 ||
       !read_remote(pid, sandbox_call_address, original_call,
                    sizeof(original_call)))
    {
        klog_printf("kstuff-ng: backpork: ShellCore target bytes do not match fw=%s\n",
                    offsets->name);
        goto done;
    }

    int32_t original_displacement;
    memcpy(&original_displacement, original_call + 1,
           sizeof(original_displacement));
    uintptr_t original_target = (uintptr_t)((intptr_t)sandbox_call_address + 5 +
                                            original_displacement);
    if(original_call[0] != 0xe8 ||
       original_target != image_base + offsets->sandbox_call_target_offset)
    {
        klog_printf("kstuff-ng: backpork: sandbox call target mismatch fw=%s\n",
                    offsets->name);
        goto done;
    }

    if(!remote_bytes_zero(pid, bridge_address, blob_size))
    {
        klog_printf("kstuff-ng: backpork: ShellCore bridge cave occupied at 0x%lx\n",
                    (unsigned long)bridge_address);
        goto done;
    }

    uint8_t bridge[SM_SHELLCORE_BRIDGE_MAX_BLOB_SIZE] = {0};
    memcpy(bridge, sm_shellcore_bridge_blob_start, blob_size);
    size_t trampoline_offset;
    if(!symbol_offset(sm_shellcore_bridge_launch_trampoline,
                      BACKPORK_SHELLCORE_PROLOGUE_SIZE + 5u,
                      blob_size, &trampoline_offset))
        goto done;
    memcpy(bridge + trampoline_offset, original_launch,
           sizeof(original_launch));
    if(!build_relative_branch(bridge + trampoline_offset +
                                  sizeof(original_launch),
                              bridge_address + trampoline_offset +
                                  sizeof(original_launch),
                              launch_address + sizeof(original_launch), 0xe9) ||
       !set_bridge_pointer(bridge, blob_size,
                           sm_shellcore_bridge_sandbox_original,
                           image_base + offsets->sandbox_call_target_offset) ||
       !resolve_bridge_imports(pid, bridge, blob_size))
        goto done;

    if(!write_remote(pid, bridge_address, bridge, blob_size))
    {
        klog_printf("kstuff-ng: backpork: failed to write ShellCore bridge\n");
        goto done;
    }

    uint8_t launch_patch[BACKPORK_SHELLCORE_PROLOGUE_SIZE];
    launch_patch[0] = 0x48;
    launch_patch[1] = 0xb8;
    uintptr_t launch_hook = bridge_address +
        (uintptr_t)(sm_shellcore_bridge_launch_hook -
                    sm_shellcore_bridge_blob_start);
    memcpy(launch_patch + 2, &launch_hook, sizeof(launch_hook));
    launch_patch[10] = 0xff;
    launch_patch[11] = 0xe0;
    launch_patched = 1;
    if(!write_remote(pid, launch_address, launch_patch,
                     sizeof(launch_patch)))
        goto rollback;

    uint8_t sandbox_patch[SM_SHELLCORE_BRIDGE_RELATIVE_JUMP_SIZE];
    uintptr_t sandbox_hook = bridge_address +
        (uintptr_t)(sm_shellcore_bridge_sandbox_hook -
                    sm_shellcore_bridge_blob_start);
    sandbox_patched = 1;
    if(!build_relative_branch(sandbox_patch, sandbox_call_address,
                              sandbox_hook, 0xe8) ||
       !write_remote(pid, sandbox_call_address, sandbox_patch,
                     sizeof(sandbox_patch)))
        goto rollback;

    result = 0;
    klog_printf("kstuff-ng: backpork: ShellCore launch/sandbox hooks installed fw=%s pid=%d\n",
                offsets->name, pid);
    goto done;

rollback:
    if(sandbox_patched &&
       !write_remote(pid, sandbox_call_address, original_call,
                     sizeof(original_call)))
        klog_printf("kstuff-ng: backpork: failed to restore sandbox callsite\n");
    if(launch_patched &&
       !write_remote(pid, launch_address, original_launch,
                     sizeof(original_launch)))
        klog_printf("kstuff-ng: backpork: failed to restore launchApp prologue\n");

done:
    if(privileged_ptrace(PT_DETACH, pid, NULL, 0) != 0)
    {
        klog_printf("kstuff-ng: backpork: failed to detach SceShellCore pid=%d: %s\n",
                    pid, strerror(errno));
        return -1;
    }
    return result;
}

static int title_id_is_game(const char *title_id)
{
    if(!title_id || strnlen(title_id, SM_SHELLCORE_REQUEST_TITLE_ID_SIZE) >=
                        SM_SHELLCORE_REQUEST_TITLE_ID_SIZE)
        return 0;
    return strncmp(title_id, "PPSA", 4) == 0 ||
           strncmp(title_id, "CUSA", 4) == 0;
}

static int read_full(int fd, void *buffer, size_t size)
{
    uint8_t *out = buffer;
    while(size)
    {
        ssize_t count = read(fd, out, size);
        if(count > 0)
        {
            out += count;
            size -= (size_t)count;
        }
        else if(count < 0 && errno == EINTR)
            continue;
        else
            return 0;
    }
    return 1;
}

static int write_full(int fd, const void *buffer, size_t size)
{
    const uint8_t *in = buffer;
    while(size)
    {
        ssize_t count = write(fd, in, size);
        if(count > 0)
        {
            in += count;
            size -= (size_t)count;
        }
        else if(count < 0 && errno == EINTR)
            continue;
        else
            return 0;
    }
    return 1;
}

static int handle_request(const backpork_shellcore_request_t *request)
{
    if(request->magic != SM_SHELLCORE_PROTOCOL_MAGIC ||
       request->version != SM_SHELLCORE_PROTOCOL_VERSION ||
       strnlen(request->title_id, sizeof(request->title_id)) ==
           sizeof(request->title_id))
        return EPROTO;

    switch(request->operation)
    {
        case SM_SHELLCORE_REQUEST_LAUNCH_VALUE:
            pthread_mutex_lock(&g_pending_mutex);
            if(title_id_is_game(request->title_id))
                snprintf(g_pending_title_id, sizeof(g_pending_title_id),
                         "%s", request->title_id);
            else
                g_pending_title_id[0] = '\0';
            pthread_mutex_unlock(&g_pending_mutex);
            return 0;

        case SM_SHELLCORE_REQUEST_LAUNCH_FAILED_VALUE:
            if(title_id_is_game(request->title_id))
                backpork_unmount_title(request->title_id);
            pthread_mutex_lock(&g_pending_mutex);
            if(strcmp(g_pending_title_id, request->title_id) == 0)
                g_pending_title_id[0] = '\0';
            pthread_mutex_unlock(&g_pending_mutex);
            return 0;

        case SM_SHELLCORE_REQUEST_SANDBOX_READY_VALUE:
        {
            char title_id[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];
            pthread_mutex_lock(&g_pending_mutex);
            memcpy(title_id, g_pending_title_id, sizeof(title_id));
            pthread_mutex_unlock(&g_pending_mutex);
            if(!title_id_is_game(title_id))
                return 0;
            int status = backpork_mount_title(title_id);
            if(status != 0)
                klog_printf("kstuff-ng: backpork: sandbox fakelib unavailable for %s status=%d\n",
                            title_id, status);
            return status;
        }

        default:
            return ENOTSUP;
    }
}

static int open_listener(void)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if(fd < 0)
        return -1;

    struct sockaddr_un address;
    memset(&address, 0, sizeof(address));
    address.sun_len = sizeof(address.sun_len) + sizeof(address.sun_family) +
                      sizeof(SM_SHELLCORE_SOCKET_PATH);
    address.sun_family = AF_UNIX;
    if(sizeof(SM_SHELLCORE_SOCKET_PATH) > sizeof(address.sun_path))
    {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(address.sun_path, SM_SHELLCORE_SOCKET_PATH,
           sizeof(SM_SHELLCORE_SOCKET_PATH));
    (void)unlink(SM_SHELLCORE_SOCKET_PATH);
    if(bind(fd, (struct sockaddr *)&address, address.sun_len) != 0 ||
       listen(fd, 4) != 0)
    {
        int saved_errno = errno;
        close(fd);
        (void)unlink(SM_SHELLCORE_SOCKET_PATH);
        errno = saved_errno;
        return -1;
    }
    return fd;
}

static void *service_thread_main(void *arg)
{
    (void)arg;
    for(;;)
    {
        int client = accept(g_listen_fd, NULL, NULL);
        if(client < 0)
        {
            if(errno == EINTR)
                continue;
            sleep(1);
            continue;
        }
        struct timeval timeout = {15, 0};
        int no_sigpipe = 1;
        (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                         sizeof(timeout));
        (void)setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout,
                         sizeof(timeout));
        (void)setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe,
                         sizeof(no_sigpipe));

        backpork_shellcore_request_t request;
        backpork_shellcore_response_t response;
        response.status = read_full(client, &request, sizeof(request))
                              ? handle_request(&request) : EIO;
        (void)write_full(client, &response, sizeof(response));
        close(client);
    }
    return NULL;
}

int backpork_shellcore_start(void)
{
    pthread_mutex_lock(&g_service_mutex);
    if(g_service_started)
    {
        pthread_mutex_unlock(&g_service_mutex);
        return 0;
    }

    g_listen_fd = open_listener();
    if(g_listen_fd < 0)
    {
        int saved_errno = errno;
        pthread_mutex_unlock(&g_service_mutex);
        klog_printf("kstuff-ng: backpork: ShellCore service socket failed: %s\n",
                    strerror(saved_errno));
        return -1;
    }

    int rc = pthread_create(&g_service_thread, NULL, service_thread_main, NULL);
    if(rc != 0)
    {
        close(g_listen_fd);
        g_listen_fd = -1;
        (void)unlink(SM_SHELLCORE_SOCKET_PATH);
        pthread_mutex_unlock(&g_service_mutex);
        klog_printf("kstuff-ng: backpork: cannot start ShellCore service: %s\n",
                    strerror(rc));
        return -1;
    }
    pthread_detach(g_service_thread);
    g_service_started = 1;
    pthread_mutex_unlock(&g_service_mutex);

    pid_t shellcore_pid = -1;
    for(int attempt = 0; attempt < 10 && shellcore_pid <= 0; ++attempt)
    {
        shellcore_pid = find_shellcore_pid();
        if(shellcore_pid <= 0)
            sleep(1);
    }
    if(shellcore_pid <= 0)
    {
        klog_printf("kstuff-ng: backpork: SceShellCore process not found\n");
        return -1;
    }

    return install_shellcore_hooks(shellcore_pid);
}

int backpork_shellcore_pending_title(char *title_id, size_t title_id_size)
{
    if(!title_id || title_id_size == 0)
        return 0;
    title_id[0] = '\0';
    pthread_mutex_lock(&g_pending_mutex);
    size_t pending_size = strnlen(g_pending_title_id,
                                  sizeof(g_pending_title_id));
    int available = pending_size > 0 && pending_size < title_id_size;
    if(available)
        memcpy(title_id, g_pending_title_id, pending_size + 1);
    pthread_mutex_unlock(&g_pending_mutex);
    return available;
}

void backpork_shellcore_clear_pending_title(const char *title_id)
{
    if(!title_id)
        return;
    pthread_mutex_lock(&g_pending_mutex);
    if(strcmp(g_pending_title_id, title_id) == 0)
        g_pending_title_id[0] = '\0';
    pthread_mutex_unlock(&g_pending_mutex);
}
