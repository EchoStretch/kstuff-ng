/* Host test: how the GET_MSGBUF backend maps each way a worker run can end,
 * with the A53 transport replaced by scripted results.
 * Run: make test-fpkg-install */
#include "../fpkg_msgbuf_backend.c"
#include "../fpkg_msgbuf_profile.c"

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, __func__,  \
                    #condition);                                              \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

/* The worker image, which this test only passes on. */
__asm__(".section .rodata\n"
        ".global fpkg_msgbuf_blob_common_start, fpkg_msgbuf_blob_common_end\n"
        ".global fpkg_alias_blob_common_start, fpkg_alias_blob_common_end\n"
        "fpkg_msgbuf_blob_common_start: .fill 0x390, 1, 0x5a\n"
        "fpkg_msgbuf_blob_common_end:\n"
        "fpkg_alias_blob_common_start: fpkg_alias_blob_common_end:\n"
        ".text\n");

enum { COUNT = FPKG_BOOTSTRAP_COUNT, FIRMWARE = 0x14000000 };

static struct {
    int quiet, window, upload[4], publish, invoke[4]; /* Results per cycle. */
    struct fpkg_bootstrap_worker_result reply;
    int critical;
} g_script;
static unsigned g_quiets, g_uploads, g_publishes, g_invokes, g_notified;
static struct fpkg_bootstrap_record g_records[COUNT];
static const struct fpkg_msgbuf_address_profile *g_profile;

uint64_t sceKernelReadTsc(void) { return 1234; }
int klog_printf(const char *format, ...) { (void)format; return 0; }
void notify(const char *format, ...) { (void)format; g_notified++; }
void load_stamp(const char *phase) { (void)phase; }
unsigned int sleep(unsigned int seconds) { (void)seconds; return 0; }
int fpkg_has_critical_notification(void) { return g_script.critical; }

int a53_transport_msgbuf_wait_quiet(void)
{
    g_quiets++;
    return g_script.quiet;
}

int a53_transport_msgbuf_read_window(uint32_t firmware, uint64_t address,
                                     void *out, uint32_t size)
{
    CHECK(firmware == FIRMWARE && size == MSGBUF_NEW_TABLE_SNAPSHOT_SIZE);
    (void)address;
    memset(out, 0, size);
    /* The three stock handlers and the end of the A53's dispatch table. */
    const struct { size_t offset; uint64_t type, handler; } entries[] = {
        {0x48, 0x01040021, g_profile->read_memory_handler_va},
        {0x88, 0x01050030, g_profile->handler_va},
        {0xa8, 0x01190201, g_profile->msgbuf_handler_va},
    };
    for (unsigned i = 0; i < 3; i++) {
        const uint64_t entry[3] = {entries[i].type, 0x28, entries[i].handler};
        memcpy((uint8_t *)out + entries[i].offset + 8, entry, sizeof(entry));
    }
    const uint32_t terminator = 0x01ffffff;
    memcpy((uint8_t *)out + 0xf0, &terminator, sizeof(terminator));
    return g_script.window;
}

int a53_transport_msgbuf_far_write(uint32_t firmware, uint64_t target,
                                   const void *data, uint32_t size,
                                   uint32_t landing_span)
{
    (void)target; (void)landing_span;
    CHECK(firmware == FIRMWARE && size == FPKG_BOOTSTRAP_WORKER_SIZE);
    CHECK(((const uint8_t *)data)[0] == 0x5a);
    return g_script.upload[g_uploads++];
}

int a53_transport_msgbuf_publish_data(uint32_t firmware, uint64_t data_pa,
                                      const void *data, uint32_t size)
{
    (void)data_pa; (void)data; (void)size;
    CHECK(firmware == FIRMWARE);
    g_publishes++;
    return g_script.publish;
}

int a53_transport_msgbuf_invoke_backtrace(
        uint32_t firmware, const void *plan, uint32_t plan_size, uint64_t nonce,
        struct fpkg_bootstrap_worker_result *out, enum a53_core_lane *lane)
{
    const struct fpkg_bootstrap_deci_plan *sent = plan;
    CHECK(firmware == FIRMWARE && plan_size > sizeof(*sent));
    CHECK(sent->nonce == nonce && sent->count == COUNT &&
          !memcmp(sent->records, g_records, sizeof(g_records)));
    *lane = A53_CORE_LANE1;
    *out = g_script.reply;
    return g_script.invoke[g_invokes++];
}

/* The other firmware's path is not entered here. */
#define UNUSED_ALIAS(name, ...) \
    int name(__VA_ARGS__) { CHECK(!#name); return -1; }
UNUSED_ALIAS(a53_transport_alias_dma_read_1423, uint32_t a, void *b, uint32_t c)
UNUSED_ALIAS(a53_transport_alias_dma_write_1423, uint32_t a, const void *b, uint32_t c)
UNUSED_ALIAS(a53_transport_alias_read_1423, uint64_t a, uint64_t b, void *c, uint32_t d)
UNUSED_ALIAS(a53_transport_alias_race_1423, uint64_t a, uint32_t b)
UNUSED_ALIAS(a53_transport_alias_invoke_worker_1423,
             const void *a, uint32_t b, const void *c, uint32_t d, uint64_t e,
             struct fpkg_bootstrap_worker_result *f)

/* The worker's answer after it ran to the end. */
static void script_success(void)
{
    memset(&g_script, 0, sizeof(g_script));
    g_script.reply = (struct fpkg_bootstrap_worker_result) {
        .marker = FPKG_BOOTSTRAP_RESULT_RESTORED, .index = COUNT,
        .verified = COUNT, .publications = 4,
    };
}

/* `wanted` is the result for both callbacks. Only the plain one may tell the
 * user, and only the other one says where the worker stopped. */
static void expect(int wanted, unsigned cycles, int stops)
{
    struct fpkg_patch_transport transport = {0};
    struct fpkg_bootstrap_result stopped = {0}, empty = {0};
    CHECK(!fpkg_msgbuf_enable(&transport, FIRMWARE, FPKG_TARGET_RETAIL));
    g_quiets = g_uploads = g_publishes = g_invokes = g_notified = 0;
    CHECK(transport.run_bootstrap(transport.context, g_records, COUNT,
                                  &stopped) == wanted);
    CHECK(g_uploads == cycles && !g_notified);
    if (stops)
        CHECK(stopped.status == g_script.reply.status &&
              stopped.index == g_script.reply.index &&
              stopped.verified == g_script.reply.verified &&
              stopped.publications == g_script.reply.publications &&
              stopped.restored == (g_script.reply.marker ==
                                   FPKG_BOOTSTRAP_RESULT_RESTORED));
    else
        CHECK(!memcmp(&stopped, &empty, sizeof(empty)));
    if (g_script.critical)
        return;
    g_quiets = g_uploads = g_publishes = g_invokes = 0;
    CHECK(transport.install_bootstrap(transport.context, g_records, COUNT) ==
          wanted);
    CHECK(g_uploads == cycles && g_notified == (unsigned)(stops != 0));
}

int main(void)
{
    g_profile = fpkg_msgbuf_address_profile_for(FIRMWARE, FPKG_TARGET_RETAIL);
    CHECK(g_profile);
    for (uint32_t i = 0; i < COUNT; i++)
        g_records[i] = (struct fpkg_bootstrap_record) {
            0x04e5dd08 + i * 4, i, ~i,
        };

    script_success();
    expect(FPKG_PATCH_SUCCESS, 1, 0);
    CHECK(g_quiets == 1 && g_publishes == 1 && g_invokes == 1);

    /* Nothing was written to the A53 yet. */
    script_success();
    g_script.quiet = -1;
    expect(FPKG_PATCH_FAILURE, 0, 0);
    script_success();
    g_script.window = -1;
    expect(FPKG_PATCH_FAILURE, 0, 0);
    script_success();
    g_script.upload[0] = -2;
    expect(FPKG_PATCH_FAILURE, 1, 0);
    CHECK(!g_publishes && !g_invokes);
    script_success();
    g_records[COUNT - 1].address = 0x05000000;
    expect(FPKG_PATCH_FAILURE, 0, 0);
    CHECK(!g_quiets);
    g_records[COUNT - 1].address = 0x04e5dd08;

    /* From the first upload on, any lost step is uncertain. */
    script_success();
    g_script.upload[0] = -1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 0);
    script_success();
    g_script.publish = -1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 0);
    CHECK(!g_invokes);
    script_success();
    g_script.invoke[0] = -1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 0);

    /* The stock handler answered: the worker did not run, so send it again. */
    script_success();
    g_script.invoke[0] = g_script.invoke[1] = 1;
    expect(FPKG_PATCH_SUCCESS, 3, 0);
    CHECK(g_publishes == 3 && g_quiets == 3);
    g_script.invoke[2] = 1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 3, 0);
    script_success();
    g_script.invoke[0] = 1;
    g_script.upload[1] = -2;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 2, 0);

    /* The worker ran and stopped, or did not restore its dispatch entry. */
    script_success();
    g_script.reply.status = FPKG_BOOTSTRAP_STATUS_MISMATCH;
    g_script.reply.index = 1;
    g_script.reply.verified = 0;
    g_script.reply.publications = 1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 1);
    script_success();
    g_script.reply.status = 5;
    g_script.reply.marker = FPKG_BOOTSTRAP_RESULT_MARKER;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 1);
    script_success();
    g_script.reply.publications = 3;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 1);

    /* After a critical notification no failure counts as harmless. */
    script_success();
    g_script.critical = 1;
    g_script.window = -1;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 0, 0);
    script_success();
    g_script.critical = 1;
    g_script.reply.status = FPKG_BOOTSTRAP_STATUS_MISMATCH;
    expect(FPKG_PATCH_REBOOT_REQUIRED, 1, 0);

    puts("msgbuf_test: passed");
    return 0;
}
