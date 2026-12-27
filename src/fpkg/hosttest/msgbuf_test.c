/* Host test: how the GET_MSGBUF backend maps each way a worker run can end,
 * with the A53 transport replaced by scripted results. Then all of
 * install_test.c again, with the real backend between the installer and a model
 * of the A53 for both install routes.
 * The model has no caches and no TLB, and a race is simply won or lost.
 * Run: make test-fpkg-install */
#define main install_test_main
#include "install_test.c"
#undef main
#include "../fpkg_msgbuf_backend.c"
#include "../fpkg_msgbuf_profile.c"

/* The worker images, which this test only passes on. */
__asm__(".section .rodata\n"
        ".global fpkg_msgbuf_blob_common_start, fpkg_msgbuf_blob_common_end\n"
        ".global fpkg_alias_blob_common_start, fpkg_alias_blob_common_end\n"
        "fpkg_msgbuf_blob_common_start: .fill 0x390, 1, 0x5a\n"
        "fpkg_msgbuf_blob_common_end:\n"
        "fpkg_alias_blob_common_start: .fill 0x3b8, 1, 0xa5\n"
        "fpkg_alias_blob_common_end:\n"
        ".text\n");

/* The installation that is running. NULL while the results are scripted. */
static struct sim *g_sim;

static int faulty(enum fault fault)
{
    if (!g_sim || g_sim->runs != g_sim->fault_run || g_sim->fault != fault)
        return 0;
    g_sim->fault_hit = 1;
    return 1;
}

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

/* Runs the simulated worker. False if no answer comes back. */
static int run_worker(const struct fpkg_bootstrap_record *records, uint64_t nonce,
                      struct fpkg_bootstrap_worker_result *out)
{
    struct fpkg_bootstrap_result result;
    if (faulty(LOST_REQUEST))
        return 0;
    sim_worker(g_sim, records, &result);
    if (g_sim->runs == g_sim->foreign_run)
        put(g_sim, g_sim->foreign_va, g_sim->foreign_value);
    *out = (struct fpkg_bootstrap_worker_result) {
        .nonce = nonce, .marker = FPKG_BOOTSTRAP_RESULT_RESTORED,
        .status = result.status, .index = result.index,
        .verified = result.verified, .publications = result.publications,
    };
    if (faulty(NOT_RESTORED)) {
        out->marker = FPKG_BOOTSTRAP_RESULT_MARKER;
        out->status = 5;
    } else {
        g_sim->loader.ready = 1;
    }
    if (!out->status && faulty(BAD_COUNTS))
        out->publications--;
    return !faulty(LOST_REPLY);
}

int a53_transport_msgbuf_wait_quiet(void)
{
    g_quiets++;
    if (faulty(NOT_STARTED))
        return -1;
    return g_script.quiet;
}

int a53_transport_msgbuf_read_window(uint32_t firmware, uint64_t address,
                                     void *out, uint32_t size)
{
    CHECK(firmware == g_firmware && size == MSGBUF_NEW_TABLE_SNAPSHOT_SIZE);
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
    CHECK(firmware == g_firmware && size == FPKG_BOOTSTRAP_WORKER_SIZE);
    CHECK(((const uint8_t *)data)[0] == 0x5a);
    if (g_sim)
        return 0;
    return g_script.upload[g_uploads++];
}

int a53_transport_msgbuf_publish_data(uint32_t firmware, uint64_t data_pa,
                                      const void *data, uint32_t size)
{
    (void)data_pa; (void)data; (void)size;
    CHECK(firmware == g_firmware);
    g_publishes++;
    return g_script.publish;
}

int a53_transport_msgbuf_invoke_backtrace(
        uint32_t firmware, const void *plan, uint32_t plan_size, uint64_t nonce,
        struct fpkg_bootstrap_worker_result *out, enum a53_core_lane *lane)
{
    const struct fpkg_bootstrap_deci_plan *sent = plan;
    CHECK(firmware == g_firmware && plan_size > sizeof(*sent));
    CHECK(sent->nonce == nonce && sent->count == COUNT);
    *lane = A53_CORE_LANE1;
    if (g_sim)
        return run_worker(sent->records, nonce, out) ? 0 : -1;
    CHECK(!memcmp(sent->records, g_records, sizeof(g_records)));
    *out = g_script.reply;
    return g_script.invoke[g_invokes++];
}

/* The alias route. The A53 state it changes is in g_sim->loader; the DMA buffer
 * belongs to the x86 side. */
enum { TABLE_VA = 0x11f1d0, GATE_VA = 0x11f2a0, L2_VA = 0x102e00 };
static uint8_t g_dma[0x1000];
static uint8_t g_cached_worker[ALIAS_1423_BLOB_SIZE];
static struct {
    unsigned races, reads;                 /* Since the install began. */
    unsigned lose_first, lose_last;        /* These races change nothing. */
    unsigned race_error, read_error;       /* This one gets no answer. */
    unsigned critical_read;                /* This read cannot be undone. */
    unsigned silent;                       /* No reply to this request. */
    unsigned requests;                     /* Reads, races, worker starts. */
    uint64_t targets[16];
} g_alias;

/* A clock that only requests to the A53 move, and when ShellCore gives up. */
static unsigned g_now_ms, g_limit_ms;

/* False if the A53 does not answer this request. Then closing it and answering
 * ShellCore take up to 3 s more. */
static int request(unsigned usual_ms, unsigned limit_ms)
{
    const int answered = ++g_alias.requests != g_alias.silent;
    g_now_ms += answered ? usual_ms : limit_ms + 3000;
    return answered;
}

static int test_has_time(uint32_t ms)
{
    return !g_limit_ms || g_now_ms + ms <= g_limit_ms;
}

static void stock_loader(struct loader *loader)
{
    const struct { size_t offset; uint64_t words[3]; } entries[] = {
        {0x11f258 + 8 - TABLE_VA, {0x01050030, 0x28, 0x111698}},
        {GATE_VA - TABLE_VA, {0x01200021, 0x30, 0x111908}},
    };
    memset(loader, 0, sizeof(*loader));
    for (unsigned i = 0; i < sizeof(loader->table); i++)
        loader->table[i] = (uint8_t)(i * 7);
    for (unsigned i = 0; i < 2; i++)
        memcpy(loader->table + entries[i].offset, entries[i].words, 24);
    for (unsigned i = 0; i < 16; i++)
        loader->l2[i] = 0x0040000000000741ULL + 0x78000000U + i * 0x200000ULL;
}

/* An A53 that still has the normal patch was not reset since that install, so
 * the L2 entries are still those the install left. */
static struct loader *loader(void)
{
    struct loader *a53 = &g_sim->loader;
    if (!a53->l2[0]) {
        stock_loader(a53);
        if (g_sim->start != FRESH) {
            a53->l2[8] = 0x02050030;
            a53->l2[9] = ALIAS_1423_EXEC_DESC;
            a53->l2[12] = ALIAS_1423_L2_DISP_DESC;
            g_alias_worker_mapped = 1;
        }
    }
    return a53;
}

int a53_transport_alias_dma_read_1423(uint32_t offset, void *out, uint32_t size)
{
    CHECK(offset + size <= sizeof(g_dma));
    memcpy(out, g_dma + offset, size);
    return 0;
}

int a53_transport_alias_dma_write_1423(uint32_t offset, const void *data,
                                       uint32_t size)
{
    CHECK(offset + size <= sizeof(g_dma));
    memcpy(g_dma + offset, data, size);
    return 0;
}

int a53_transport_alias_read_1423(uint64_t address, uint64_t landing, void *out,
                                  uint32_t size)
{
    struct loader *a53 = loader();
    const uint64_t l1 = 0x88002003;
    const void *from = NULL;
    CHECK(landing > address && landing - address >= size &&
          landing - address <= 0x1b0000);
    g_alias.reads++;
    if (!request(1000, A53_ALIAS_REPLY_LIMIT_MS))
        return A53_ALIAS_NO_REPLY;
    if (g_alias.reads == g_alias.critical_read)
        g_script.critical = 1;
    if (g_alias.reads == g_alias.read_error ||
        g_alias.reads == g_alias.critical_read || faulty(NOT_STARTED))
        return -1;
    if (address == ALIAS_1423_L1_ENTRY_VA && size == 8)
        from = &l1;
    else if (address >= L2_VA && address + size <= L2_VA + sizeof(a53->l2))
        from = (const uint8_t *)a53->l2 + (address - L2_VA);
    else if (address >= TABLE_VA &&
             address + size <= TABLE_VA + sizeof(a53->table))
        from = a53->table + (address - TABLE_VA);
    else if (address == ALIAS_1423_TEST_VA && a53->l2[8] == ALIAS_1423_TEST_DESC)
        from = g_dma + ALIAS_1423_BLOB_OFF;
    CHECK(from);
    memcpy(out, from, size);
    return 0;
}

int a53_transport_alias_race_1423(uint64_t target, uint32_t command)
{
    /* What the A53 writes: a response header with the raced command number. */
    const uint32_t header[6] = {0x28, 0x28, 0x02050030, 0, command, 0};
    struct loader *a53 = loader();
    CHECK(g_alias.races < 16);
    g_alias.targets[g_alias.races++] = target;
    if (!request(3500, A53_ALIAS_RACE_LIMIT_MS + A53_ALIAS_REPLY_LIMIT_MS))
        return A53_ALIAS_NO_REPLY;
    if (g_alias.races == g_alias.race_error)
        return -1;
    if (g_alias.races >= g_alias.lose_first && g_alias.races <= g_alias.lose_last)
        return 0;
    if (target == ALIAS_1423_T_GATE) {
        CHECK(a53->l2[12] == ALIAS_1423_L2_DISP_DESC);
        memcpy(a53->table + GATE_VA - TABLE_VA, header, sizeof(header));
        return 0;
    }
    CHECK(target >= 0x88002e00 && target + 24 <= 0x88002e80);
    memcpy((uint8_t *)a53->l2 + (target - 0x88002e00), header, sizeof(header));
    if (target == ALIAS_1423_T_EXEC)
        memcpy(g_cached_worker, g_dma + ALIAS_1423_BLOB_OFF, sizeof(g_cached_worker));
    return 0;
}

int a53_transport_alias_invoke_worker_1423(
        const void *records, uint32_t count, const void *snapshot, uint32_t size,
        uint64_t nonce, struct fpkg_bootstrap_worker_result *out)
{
    struct loader *a53 = loader();
    struct loader stock;
    const uint32_t gate[6] = {0x28, 0x28, 0x02050030, 0, ALIAS_1423_EXEC_VA, 0};
    stock_loader(&stock);
    CHECK(count == COUNT && size == sizeof(stock.table) &&
          !memcmp(snapshot, stock.table, size));
    CHECK(!memcmp(a53->table + GATE_VA - TABLE_VA, gate, sizeof(gate)));
    CHECK(a53->l2[9] == ALIAS_1423_EXEC_DESC);
    /* The A53 may run an old copy from its caches, so nothing may change. */
    CHECK(!memcmp(g_cached_worker, g_dma + ALIAS_1423_BLOB_OFF,
                  sizeof(g_cached_worker)));
    CHECK(g_cached_worker[0] == 0xa5);
    if (!request(1500, A53_ALIAS_REPLY_LIMIT_MS))
        return A53_ALIAS_NO_REPLY;
    a53->ready = 0;
    const int answered = run_worker(records, nonce, out);
    if (a53->ready)
        memcpy(a53->table, snapshot, size);
    return answered ? 0 : -1;
}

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
    CHECK(!fpkg_msgbuf_enable(&transport, g_firmware, FPKG_TARGET_RETAIL));
    g_quiets = g_uploads = g_publishes = g_invokes = g_notified = 0;
    CHECK(transport.run_bootstrap(transport.context, g_records, COUNT,
                                  &stopped, NULL) == wanted);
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

/* The installer's transport callback: one run through the real backend. */
static int backend_run(void *context, const struct fpkg_bootstrap_record *records,
                       uint32_t count, struct fpkg_bootstrap_result *stopped,
                       int (*has_time)(uint32_t ms))
{
    struct sim *sim = context;
    struct fpkg_patch_transport transport = {0};
    check_plan(sim, records, count, stopped);
    if (sim->runs == 1)
        g_alias.races = g_alias.reads = g_alias.requests = g_now_ms = 0;
    CHECK(!fpkg_msgbuf_enable(&transport, g_firmware, FPKG_TARGET_RETAIL));
    g_profile = transport.context;
    g_sim = sim;
    const int result =
        transport.run_bootstrap(transport.context, records, count, stopped,
                                has_time);
    g_sim = NULL;
    return result;
}

static int install_alias(struct sim *sim)
{
    g_script.critical = 0;
    return install(sim);
}

static void check_stock_table(struct sim *sim)
{
    struct loader stock;
    stock_loader(&stock);
    CHECK(!memcmp(sim->loader.table, stock.table, sizeof(stock.table)));
}

/* Runs in one boot, without an A53 reset between them. */
static void test_alias_repeats(uint32_t firmware)
{
    static const uint64_t first[] = {
        ALIAS_1423_T_TEST, ALIAS_1423_T_EXEC, ALIAS_1423_T_L2_DISP,
        ALIAS_1423_T_GATE, ALIAS_1423_T_GATE,
    };
    struct sim sim;
    use_firmware(firmware);
    snprintf(g_case, sizeof(g_case), "alias %08x", firmware);
    memset(&g_alias, 0, sizeof(g_alias));

    /* The key hook run and later installs race only the gate. */
    g_alias_worker_mapped = 0;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    CHECK(g_alias.races == 5 && !memcmp(g_alias.targets, first, sizeof(first)));
    check_keyed(&sim);
    check_stock_table(&sim);
    memset(g_dma, 0xcc, sizeof(g_dma)); /* The next session's own dump. */
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    CHECK(sim.runs == 3 && sim.writes == 0 && g_alias.races == 3);
    for (unsigned i = 0; i < 3; i++)
        CHECK(g_alias.targets[i] == ALIAS_1423_T_GATE);
    check_keyed(&sim);
    check_stock_table(&sim);
    /* A wake that reset the A53 starts over. */
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED && g_alias.races == 5);

    /* Lost races. Race 5 is the first of the key hook run. */
    for (unsigned lost = 1; lost <= 3; lost++) {
        start_sim(&sim, FRESH);
        g_alias.lose_first = 5;
        g_alias.lose_last = 4 + lost;
        const int result = install_alias(&sim);
        CHECK(g_alias.races == (lost < 3 ? 5 + lost : 7));
        CHECK(result == (lost < 3 ? FPKG_PATCH_SUCCESS_KEYED : FPKG_PATCH_SUCCESS));
        CHECK(!sim.criticals && sim.soft_lines == (lost == 3));
        check_stock_table(&sim);
        if (lost < 3)
            continue;
        check_plain(&sim);
        g_alias.lose_first = g_alias.lose_last = 0;
        CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED && g_alias.races == 2);
        /* The same in the first run over a hook in place: try again later. */
        g_alias.lose_first = 1;
        g_alias.lose_last = 3;
        CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
        CHECK(sim.writes == 0 && !sim.criticals);
        check_keyed(&sim);
    }
    /* In the first install the L2 table has changed by then, or may have. */
    for (unsigned race = 1; race <= 4; race++) {
        start_sim(&sim, FRESH);
        g_alias.lose_first = race;
        g_alias.lose_last = race + 2;
        CHECK(install_alias(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
        CHECK(sim.writes == 0 && g_alias.races == race + 2);
    }
    g_alias.lose_first = g_alias.lose_last = 0;

    /* No answer to a request of the key hook run. */
    start_sim(&sim, FRESH);
    g_alias.race_error = 5;
    CHECK(install_alias(&sim) == FPKG_PATCH_REBOOT_REQUIRED && sim.criticals == 1);
    g_alias.race_error = 0;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    const unsigned reads = g_alias.reads;
    /* The last of them is the gate readback, after the race. */
    for (unsigned read = reads - 6; read <= reads; read++) {
        start_sim(&sim, FRESH);
        g_alias.read_error = read;
        CHECK(install_alias(&sim) == (read < reads ? FPKG_PATCH_SUCCESS
                                                   : FPKG_PATCH_REBOOT_REQUIRED));
        CHECK(sim.runs == 2 && sim.run_writes[2] == 0);
        check_plain(&sim);
        /* As when the log ring could not be restored. */
        g_alias.read_error = 0;
        start_sim(&sim, FRESH);
        g_alias.critical_read = read;
        CHECK(install_alias(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
        CHECK(sim.criticals == 1);
        g_alias.critical_read = 0;
    }
    /* A lost race, then no readback: the gate may have changed after all. */
    start_sim(&sim, FRESH);
    g_alias.lose_first = g_alias.lose_last = 5;
    g_alias.read_error = reads + 1;
    CHECK(install_alias(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
    memset(&g_alias, 0, sizeof(g_alias));

    /* Aliases that this process did not make may lead to another worker. */
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    g_alias_worker_mapped = 0;
    CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
    CHECK(g_alias.races == 0 && !sim.writes);
    g_alias_worker_mapped = 1;
    /* A gate or an alias that is neither stock nor ours. */
    for (unsigned i = 0; i < 4; i++) {
        start_sim(&sim, FRESH);
        CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
        if (i == 3)
            sim.loader.table[GATE_VA - TABLE_VA] ^= 1;
        else
            sim.loader.l2[(const uint8_t[]) {0, 9, 12}[i]] ^= 0x10;
        CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
        CHECK(g_alias.races == 0 && !sim.writes);
    }
}

static int no_time(uint32_t ms) { (void)ms; return 0; }

/* The key hook run while ShellCore waits. Requests take their longest usual
 * time here. */
static void test_alias_time(uint32_t firmware)
{
    struct sim sim;
    use_firmware(firmware);
    snprintf(g_case, sizeof(g_case), "alias time %08x", firmware);
    memset(&g_alias, 0, sizeof(g_alias));
    g_has_time = g_has_time_present = test_has_time;

    /* Nobody waits: nothing is skipped, however long it took. */
    g_limit_ms = 0;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    const unsigned total = g_alias.requests, whole = g_now_ms;
    /* The normal install takes ten reads, four races and the worker start. */
    const unsigned normal = 10 * 1000 + 4 * 3500 + 1500, first = 16;
    CHECK(total == first - 1 + 9);

    /* Just enough time, then 1 ms too little. */
    g_limit_ms = normal + ALIAS_1423_RUN_BUDGET_MS;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED && g_now_ms == whole);
    g_limit_ms--;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS);
    CHECK(g_now_ms == normal && sim.runs == 2 && !sim.run_writes[2]);
    CHECK(sim.soft_lines == 1 && !sim.criticals);
    check_plain(&sim);
    /* The next install has the time and finishes the job. */
    g_limit_ms = 0;
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    check_keyed(&sim);

    /* A lost race is repeated only if there is still time for no reply. */
    g_alias.lose_first = g_alias.lose_last = 5;
    g_limit_ms = normal + ALIAS_1423_RUN_BUDGET_MS;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS && g_alias.races == 5);
    check_plain(&sim);
    check_stock_table(&sim);
    g_limit_ms += 3500 + 1000;
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED && g_alias.races == 6);
    g_alias.lose_first = g_alias.lose_last = 0;

    /* Any time left, any one request without a reply, any number of lost
     * races: a run that is not skipped still ends in time. */
    for (unsigned left = 0; left <= 60000; left += 500)
        for (unsigned lost = 0; lost <= 3; lost++)
            for (g_alias.silent = first; g_alias.silent <= total + 3 * 2;
                 g_alias.silent++) {
                g_limit_ms = normal + left;
                g_alias.lose_first = 5;
                g_alias.lose_last = 4 + lost;
                start_sim(&sim, FRESH);
                (void)install_alias(&sim);
                CHECK(g_now_ms <= g_limit_ms || g_now_ms == normal);
            }
    g_limit_ms = 0;
    memset(&g_alias, 0, sizeof(g_alias));

    /* Without a reply even FPKGs that are in place stay off. No other failure
     * of a read before the race means that. */
    for (unsigned read = 0; read < 6; read++) {
        start_sim(&sim, FRESH);
        g_alias.silent = first + read;
        CHECK(install_alias(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
        CHECK(sim.criticals == 1 && !sim.run_writes[2] && g_alias.races == 4);
    }
    /* The normal install tries again after the next wake, as before. */
    for (unsigned read = 1; read <= 5; read++) {
        start_sim(&sim, FRESH);
        g_alias.silent = read;
        CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
        CHECK(!sim.criticals && !sim.writes && !g_alias.races);
    }
    /* So does one that finds the hook in place, in each of its runs. */
    static const unsigned runs[] = {1, 10, 19};
    for (unsigned i = 0; i < 3; i++) {
        start_sim(&sim, KEYED);
        g_alias.silent = runs[i];
        CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
        CHECK(sim.runs == i + 1 && !sim.criticals && !sim.writes);
    }
    g_alias.silent = 0;
    /* It asks the other question, and a skip leaves everything as it was. */
    g_has_time_present = no_time;
    start_sim(&sim, KEYED);
    CHECK(install_alias(&sim) == FPKG_PATCH_FAILURE);
    CHECK(sim.runs == 2 && !sim.criticals && !sim.writes && g_alias.races == 1);
    check_keyed(&sim);
    start_sim(&sim, FRESH);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    g_has_time = no_time;
    g_has_time_present = test_has_time;
    start_sim(&sim, KEYED);
    CHECK(install_alias(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    g_has_time = g_has_time_present = NULL;
}

/* 14.00 and 14.10 install on the other route, which never asks. */
static void test_far_write_time(uint32_t firmware)
{
    struct sim sim;
    use_firmware(firmware);
    snprintf(g_case, sizeof(g_case), "far write time %08x", firmware);
    g_has_time = no_time;
    start_sim(&sim, FRESH);
    CHECK(install(&sim) == FPKG_PATCH_SUCCESS_KEYED);
    g_has_time = NULL;
}

int main(int argc, char **argv)
{
    g_firmware = 0x14000000U;
    g_profile = fpkg_msgbuf_address_profile_for(g_firmware, FPKG_TARGET_RETAIL);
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

    memset(&g_script, 0, sizeof(g_script));
    g_run = backend_run;
    for (unsigned i = 0; i < SUPPORTED; i++)
        if (g_supported[i] >= 0x14200000U) {
            test_alias_repeats(g_supported[i]);
            test_alias_time(g_supported[i]);
        } else {
            test_far_write_time(g_supported[i]);
        }
    /* Its loader starts wherever start_sim's state says it does. */
    memset(&g_alias, 0, sizeof(g_alias));
    memset(&g_script, 0, sizeof(g_script));
    puts("install_test over the real backend:");
    CHECK(install_test_main(argc, argv) == 0);

    puts("msgbuf_test: passed");
    return 0;
}
