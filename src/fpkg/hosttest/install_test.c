/* Host test: runs the installer against a simulated worker that follows
 * fpkg_bootstrap_worker.S record by record. Run: make test-fpkg-install
 * With "plans" and a firmware such as 1440, prints the records of each run of a
 * first install and of a second one that finds the hook in place.
 * msgbuf_test.c runs the same tests over the real backend. */
#include "../fpkg_patch.c"

#include <inttypes.h>

static unsigned long g_checks;

#define CHECK(condition)                                                      \
    do {                                                                      \
        g_checks++;                                                           \
        if (!(condition)) {                                                   \
            fprintf(stderr, "%s:%d: %s: %s (%s)\n", __FILE__, __LINE__,       \
                    __func__, #condition, g_case);                            \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static char g_case[128] = "";

enum {
    QUEUE_VA = 0x04e5baf0, MARK_VA = 0x04e5df28, BASE_VA = 0x04e28008,
    QUEUE_STOCK = (int)0x97ffefedU, QUEUE_HOOK = (int)0x94000898U,
    MARK_STOCK = 0x17fff68e, MARK_HOOK = 0x17ffff78,
    WORDS_MAX = 256, RUNS_MAX = 8,
    COUNT = FPKG_BOOTSTRAP_RECORD_COUNT,
};

enum fault {
    NO_FAULT,
    NOT_STARTED,    /* The transport gave up before it sent anything. */
    LOST_REQUEST,   /* No answer, and the worker did not run. */
    LOST_REPLY,     /* No answer, but the worker ran. */
    NOT_RESTORED,   /* The worker ran but left its dispatch hook in place. */
    BAD_COUNTS,     /* The worker ran, but its counters are not the full ones. */
    PREFLIGHT_STOP, /* Stops at a record before anything is written. */
    WRITE_STOP,     /* Stops at a record before writing it. */
    LATE_MISMATCH,  /* A checked record changes after the first check. */
    BAD_READBACK,   /* Another value is read after a record was written. */
    FAULTS,
};

enum start {
    FRESH,     /* As after a boot or a wake that reloaded the A53. */
    INSTALLED, /* The normal patch only. */
    QUEUED,    /* The mark hook is missing. */
    KEYED,     /* Everything is still there. */
    STARTS,
};

/* What the backend's own steps leave in the A53. For msgbuf_test.c. */
struct loader {
    int ready;
    uint64_t l2[16];
    uint8_t table[0x290];
};

struct sim {
    enum start start;
    int present; /* The first run found the hook in place. */
    struct loader loader;
    uint32_t va[WORDS_MAX], value[WORDS_MAX];
    unsigned words, runs, writes, run_writes[RUNS_MAX];
    enum fault fault;
    unsigned fault_run, fault_record;
    int fault_hit;
    /* Another writer changes this word after run `foreign_run`. */
    unsigned foreign_run;
    uint32_t foreign_va, foreign_value;
    int print;
    unsigned soft_lines, criticals;
};

static uint32_t *word(struct sim *sim, uint64_t va) {
    for (unsigned i = 0; i < sim->words; i++)
        if (sim->va[i] == va)
            return &sim->value[i];
    return NULL;
}

static uint32_t get(struct sim *sim, uint32_t va) {
    const uint32_t *at = word(sim, va);
    CHECK(at);
    return *at;
}

static void put(struct sim *sim, uint32_t va, uint32_t value) {
    uint32_t *at = word(sim, va);
    if (!at) {
        CHECK(sim->words < WORDS_MAX);
        sim->va[sim->words] = va;
        at = &sim->value[sim->words++];
    }
    *at = value;
}

static int image_in_place(struct sim *sim) {
    for (uint32_t i = 0; i < FPKG_KEY_HOOK_WORDS; i++)
        if (get(sim, FPKG_KEY_HOOK_VA + i * 4U) != fpkg_key_hook_image[i])
            return 0;
    return 1;
}

/* Must hold after every single word the worker writes, because the other cores
 * keep running reads meanwhile. */
static void check_live(struct sim *sim) {
    const uint32_t queue = get(sim, QUEUE_VA), mark = get(sim, MARK_VA);
    if (queue == (uint32_t)QUEUE_HOOK)
        CHECK(image_in_place(sim));
    if (mark == MARK_HOOK)
        CHECK(queue == (uint32_t)QUEUE_HOOK && image_in_place(sim));
}

static int is_cave(unsigned i) {
    return i >= FPKG_BOOTSTRAP_GUARDS && i < FPKG_BOOTSTRAP_CAVES_END;
}

/* fpkg_bootstrap_worker.S from .Lpreflight to .Lreport. */
static void sim_worker(struct sim *sim,
                       const struct fpkg_bootstrap_record *records,
                       struct fpkg_bootstrap_result *out) {
    unsigned index = 0, live = 0, writing = 0, status = 0, syncs = 0;
    const int faulty = sim->runs == sim->fault_run;
#define FINISH(code) do { status = (code); goto finish; } while (0)
#define FAULT_AT(kind)                                                        \
    (faulty && sim->fault == (kind) && index == sim->fault_record &&          \
     (sim->fault_hit = 1))
    for (index = 0; index < COUNT; index++) {
        if (is_cave(index))
            continue;
        if (FAULT_AT(PREFLIGHT_STOP)) FINISH(7);
        const uint32_t at = get(sim, (uint32_t)records[index].address);
        if (at == records[index].expected) continue;
        if (at != records[index].replacement) FINISH(3);
        live++;
    }
    if (live)
        for (index = FPKG_BOOTSTRAP_GUARDS; index < FPKG_BOOTSTRAP_CAVES_END;
             index++) {
            if (FAULT_AT(PREFLIGHT_STOP)) FINISH(7);
            if (get(sim, (uint32_t)records[index].address) !=
                records[index].replacement)
                FINISH(3);
        }
    writing = 1;
    for (index = 0; index < COUNT;) {
        if (FAULT_AT(WRITE_STOP)) FINISH(10);
        if (!is_cave(index) && FAULT_AT(LATE_MISMATCH)) FINISH(3);
        uint32_t *at = word(sim, records[index].address);
        if (*at != records[index].replacement) {
            if (!is_cave(index) && *at != records[index].expected) FINISH(3);
            const uint32_t va = (uint32_t)records[index].address;
            CHECK(va != BASE_VA && va != BASE_VA + 4);
            *at = records[index].replacement;
            sim->writes++;
            sim->run_writes[sim->runs]++;
            check_live(sim);
            if (FAULT_AT(BAD_READBACK)) FINISH(4);
        }
        index++;
        if (index == FPKG_BOOTSTRAP_CAVES_END ||
            index == FPKG_BOOTSTRAP_INTERNAL_END)
            syncs++;
    }
    syncs++;
finish:
#undef FAULT_AT
#undef FINISH
    *out = (struct fpkg_bootstrap_result) {
        .status = status, .index = index, .verified = writing ? index : 0,
        .restored = 1, .publications = syncs + 1,
    };
}

static void check_plan(struct sim *sim,
                       const struct fpkg_bootstrap_record *records,
                       uint32_t count, struct fpkg_bootstrap_result *stopped) {
    CHECK(count == COUNT && stopped && !stopped->status && !stopped->restored);
    CHECK(++sim->runs < RUNS_MAX);
    for (unsigned i = 0; i < COUNT; i++) {
        /* The ranges that msgbuf_run accepts. */
        const uint64_t va = records[i].address;
        CHECK((va & 3) == 0);
        CHECK((va >= 0x04e00000 && va < 0x04f00000) ||
              (va >= 0x06400000 && va < 0x06500000));
        if (sim->print)
            printf("%u %08" PRIx64 " %08x %08x\n", sim->runs, va,
                   records[i].expected, records[i].replacement);
    }
}

/* The transport's answers about the time left. NULL if nobody waits. */
static int (*g_has_time)(uint32_t ms), (*g_has_time_present)(uint32_t ms);

static int sim_run(void *context, const struct fpkg_bootstrap_record *records,
                   uint32_t count, struct fpkg_bootstrap_result *stopped,
                   int (*has_time)(uint32_t ms)) {
    struct sim *sim = context;
    check_plan(sim, records, count, stopped);
    /* The normal install is never cut short. */
    CHECK(has_time == (sim->runs == 1 ? NULL :
                       sim->present ? g_has_time_present : g_has_time));
    const enum fault fault =
        sim->runs == sim->fault_run ? sim->fault : NO_FAULT;
    if (fault == NOT_STARTED || fault == LOST_REQUEST) {
        sim->fault_hit = 1;
        return fault == NOT_STARTED ? FPKG_PATCH_FAILURE
                                    : FPKG_PATCH_REBOOT_REQUIRED;
    }
    struct fpkg_bootstrap_result result;
    sim_worker(sim, records, &result);
    if (sim->runs == 1)
        sim->present = result.status == 3;
    if (sim->runs == sim->foreign_run)
        put(sim, sim->foreign_va, sim->foreign_value);
    if (fault == LOST_REPLY) {
        sim->fault_hit = 1;
        return FPKG_PATCH_REBOOT_REQUIRED;
    }
    if (fault == NOT_RESTORED) {
        sim->fault_hit = 1;
        result.restored = 0;
        result.status = 5;
    }
    if (fault == BAD_COUNTS && !result.status) {
        sim->fault_hit = 1;
        result.publications--;
    }
    if (result.status == 0 && result.index == COUNT &&
        result.verified == COUNT && result.restored == 1 &&
        result.publications == 4)
        return FPKG_PATCH_SUCCESS;
    *stopped = result;
    return FPKG_PATCH_REBOOT_REQUIRED;
}

static int no_install(void *context, const struct fpkg_bootstrap_record *records,
                      uint32_t count) {
    (void)context; (void)records; (void)count;
    CHECK(!"firmware with a key hook must report where a run stopped");
    return FPKG_PATCH_FAILURE;
}

static void sim_log(void *context, const char *message) {
    struct sim *sim = context;
    sim->soft_lines += strstr(message, "encrypted FPKGs stay off") != NULL;
    if (getenv("VERBOSE"))
        printf("%s: %s\n", g_case, message);
}

static void sim_critical(void *context, const char *message) {
    ((struct sim *)context)->criticals++;
    sim_log(context, message);
}

static uint32_t g_firmware;
static int (*g_run)(void *, const struct fpkg_bootstrap_record *, uint32_t,
                    struct fpkg_bootstrap_result *, int (*)(uint32_t)) = sim_run;

static int install(struct sim *sim) {
    const struct fpkg_patch_transport transport = {
        .context = sim, .install_bootstrap = no_install,
        .run_bootstrap = g_run, .log = sim_log, .critical = sim_critical,
        .has_time = g_has_time, .has_time_present = g_has_time_present,
        .quiet_mode = 1,
    };
    sim->runs = sim->writes = sim->soft_lines = sim->criticals = 0;
    memset(sim->run_writes, 0, sizeof(sim->run_writes));
    return fpkg_patch_run_target(&transport, g_firmware, FPKG_TARGET_RETAIL,
                                 FPKG_PATCH_INSTALL, 1);
}

enum { STOCK_WORDS = sizeof(fpkg_key_stock) / sizeof(fpkg_key_stock[0]) };

/* The words both caves and all sites hold, from the installer's own images. */
static struct fpkg_context g_patch;

static void start_sim(struct sim *sim, enum start start) {
    const struct fpkg_profile *p = g_patch.profile;
    const int hooked = start != FRESH;
    memset(sim, 0, sizeof(*sim));
    sim->start = start;
    for (uint32_t i = 0; i < FPKG_RUNTIME_SIZE / 4U; i++)
        put(sim, (uint32_t)p->runtime_cave_va + i * 4U,
            hooked ? g_patch.images.runtime[i] : 0x5a000000U + i);
    for (uint32_t i = 0; i < FPKG_PLAINTEXT_SIZE / 4U; i++)
        put(sim, (uint32_t)p->plaintext_cave_va + i * 4U,
            hooked ? g_patch.images.plaintext[i] : 0x5b000000U + i);
    for (uint32_t i = 0; i < FPKG_SITE_COUNT; i++) {
        const uint64_t va = i < FPKG_CALL_COUNT ? p->call_va[i]
            : i < FPKG_SITE_COUNT - 1U ? p->aes_site_va[i - FPKG_CALL_COUNT]
            : p->sha_auth_site_va;
        put(sim, (uint32_t)va, hooked ? g_patch.images.site_hook[i]
                                      : fpkg_stock_site(p, i));
    }
    put(sim, (uint32_t)p->precheck_va, p->precheck_stock);
    put(sim, QUEUE_VA, start >= QUEUED ? (uint32_t)QUEUE_HOOK
                                       : (uint32_t)QUEUE_STOCK);
    if (start == KEYED)
        put(sim, MARK_VA, MARK_HOOK);
    for (uint32_t i = 0; i < FPKG_KEY_HOOK_WORDS; i++)
        put(sim, FPKG_KEY_HOOK_VA + i * 4U,
            start >= QUEUED ? fpkg_key_hook_image[i] : 0xa5000000U + i);
    put(sim, BASE_VA, 0x10000000U);
    put(sim, BASE_VA + 4, 0x00010000U);
    for (unsigned i = 0; i < STOCK_WORDS; i++)
        put(sim, fpkg_key_stock[i].address, fpkg_key_stock[i].word);
}

static void check_keyed(struct sim *sim) {
    struct sim wanted;
    start_sim(&wanted, KEYED);
    CHECK(sim->words == wanted.words);
    for (unsigned i = 0; i < wanted.words; i++)
        CHECK(get(sim, wanted.va[i]) == wanted.value[i]);
}

/* The normal patch, with neither hook connected. The image does not matter. */
static void check_plain(struct sim *sim) {
    struct sim wanted;
    start_sim(&wanted, INSTALLED);
    for (unsigned i = 0; i < wanted.words; i++) {
        const uint32_t va = wanted.va[i];
        if (va >= FPKG_KEY_HOOK_VA && va < FPKG_KEY_HOOK_VA + FPKG_KEY_HOOK_WORDS * 4U)
            continue;
        if (va != BASE_VA && va != BASE_VA + 4)
            CHECK(get(sim, va) == wanted.value[i]);
    }
}

static void test_encodings(void) {
    /* Taken from a disassembly of the linked image, not from the encoder. */
    CHECK(g_patch.images.key_queue_hook == (uint32_t)QUEUE_HOOK);
    CHECK(g_patch.images.key_mark_hook == MARK_HOOK);
    CHECK(g_patch.images.runtime[FPKG_RUNTIME_EXIT] == MARK_STOCK);
    CHECK(g_patch.profile->dispatch_va == QUEUE_VA);
    CHECK(g_patch.profile->dispatch_stock == (uint32_t)QUEUE_STOCK);
}

/* One extra run normally. If the hook is still there, the normal plan stops and
 * two runs compare everything. */
static unsigned runs_from(enum start start) {
    return start < QUEUED ? 2 : 3;
}

static void test_clean_installs(void) {
    static const unsigned image_writes[STARTS] = {
        FPKG_KEY_HOOK_WORDS, FPKG_KEY_HOOK_WORDS, 0, 0,
    };
    static const unsigned hook_writes[STARTS] = {2, 2, 1, 0};
    for (enum start start = FRESH; start < STARTS; start++) {
        struct sim sim;
        snprintf(g_case, sizeof(g_case), "clean start=%d", start);
        start_sim(&sim, start);
        CHECK(install(&sim) == FPKG_PATCH_SUCCESS_KEYED);
        CHECK(sim.runs == runs_from(start));
        CHECK(sim.criticals == 0 && sim.soft_lines == 0);
        CHECK(sim.writes == image_writes[start] + hook_writes[start] +
              (start == FRESH ? COUNT - FPKG_BOOTSTRAP_GUARDS : 0));
        if (start < QUEUED)
            CHECK(sim.run_writes[2] == FPKG_KEY_HOOK_WORDS + 2);
        check_keyed(&sim);
        /* Again without a reboot, as after a cancelled sleep. */
        CHECK(install(&sim) == FPKG_PATCH_SUCCESS_KEYED);
        CHECK(sim.runs == 3 && sim.writes == 0 && sim.criticals == 0);
        check_keyed(&sim);
    }
}

static void test_failure_in_every_run(void) {
    unsigned results[4] = {0};
    for (enum start start = FRESH; start < STARTS; start++)
        for (unsigned run = 1; run <= runs_from(start); run++)
            for (enum fault fault = NOT_STARTED; fault < FAULTS; fault++)
                for (unsigned record = 0; record < COUNT; record++) {
                    if (fault < PREFLIGHT_STOP && record)
                        break;
                    struct sim sim, before;
                    snprintf(g_case, sizeof(g_case),
                             "start=%d run=%u fault=%d record=%u", start, run,
                             fault, record);
                    start_sim(&sim, start);
                    before = sim;
                    sim.fault = fault;
                    sim.fault_run = run;
                    sim.fault_record = record;
                    const int result = install(&sim);
                    /* The record was not looked at or not written in that run. */
                    if (!sim.fault_hit) {
                        CHECK(result == FPKG_PATCH_SUCCESS_KEYED);
                        continue;
                    }
                    check_live(&sim);
                    const int key_run = start < QUEUED && run > 1;
                    CHECK(result != FPKG_PATCH_SUCCESS_KEYED);
                    results[-result]++;
                    if (result == FPKG_PATCH_SUCCESS) {
                        CHECK(key_run && sim.soft_lines == 1 && !sim.criticals);
                        CHECK(sim.runs == run);
                        check_plain(&sim);
                    } else {
                        CHECK(sim.soft_lines == 0);
                    }
                    if (result == FPKG_PATCH_FAILURE) {
                        CHECK(fault == NOT_STARTED && !key_run);
                        if (run == 1)
                            CHECK(!memcmp(sim.value, before.value,
                                          sizeof(sim.value)));
                    }
                    if (result == FPKG_PATCH_REBOOT_REQUIRED && run > 1)
                        CHECK(sim.criticals == 1);
                    /* Which failures of the key hook runs are harmless. */
                    if (key_run) {
                        const int clean = fault == NOT_STARTED ||
                            fault == PREFLIGHT_STOP ||
                            (fault == WRITE_STOP &&
                             record <= FPKG_KEY_RECORD_QUEUE) ||
                            ((fault == LATE_MISMATCH ||
                              fault == BAD_READBACK) &&
                             record < FPKG_KEY_RECORD_QUEUE);
                        CHECK(result == (clean ? FPKG_PATCH_SUCCESS
                                               : FPKG_PATCH_REBOOT_REQUIRED));
                    }
                    if (fault == NOT_STARTED && !key_run)
                        CHECK(result == FPKG_PATCH_FAILURE);
                    /* The next wake finishes what a known state left open. */
                    if (result != FPKG_PATCH_REBOOT_REQUIRED) {
                        sim.fault = NO_FAULT;
                        CHECK(install(&sim) == FPKG_PATCH_SUCCESS_KEYED);
                        check_keyed(&sim);
                    }
                }
    printf("  injected failures: %u kept plain FPKGs, %u retried later, "
           "%u need a reboot\n", results[0], results[1], results[2]);
    CHECK(results[0] && results[1] && results[2]);
}

static void test_wrong_buffer_address(void) {
    for (unsigned bit = 0; bit < 64; bit++) {
        struct sim sim;
        snprintf(g_case, sizeof(g_case), "address bit %u", bit);
        start_sim(&sim, bit & 1 ? FRESH : INSTALLED);
        *word(&sim, BASE_VA + (bit >> 5) * 4U) ^= 1U << (bit & 31);
        CHECK(install(&sim) == FPKG_PATCH_SUCCESS);
        CHECK(sim.runs == 2 && sim.run_writes[2] == 0);
        CHECK(sim.soft_lines == 1 && sim.criticals == 0);
        check_plain(&sim);
    }
    /* Harmless in itself, but the worker could not undo its dispatch hook. */
    struct sim sim;
    start_sim(&sim, FRESH);
    *word(&sim, BASE_VA) ^= 1;
    sim.fault = NOT_RESTORED;
    sim.fault_run = 2;
    CHECK(install(&sim) == FPKG_PATCH_REBOOT_REQUIRED && sim.criticals == 1);
}

/* An A53 whose code is not the one the hook was written for keeps the normal
 * patch and gets no part of the key hook. */
static void test_unknown_stock_code(void) {
    CHECK(STOCK_WORDS == 11);
    for (unsigned i = 0; i < STOCK_WORDS; i++)
        for (unsigned bit = 0; bit < 32; bit++) {
            struct sim sim;
            snprintf(g_case, sizeof(g_case), "%08x stock word %u bit %u",
                     g_firmware, i, bit);
            start_sim(&sim, bit & 1 ? FRESH : INSTALLED);
            *word(&sim, fpkg_key_stock[i].address) ^= 1U << bit;
            CHECK(install(&sim) == FPKG_PATCH_SUCCESS);
            CHECK(sim.runs == 2 && sim.run_writes[2] == 0);
            CHECK(sim.soft_lines == 1 && sim.criticals == 0);
            *word(&sim, fpkg_key_stock[i].address) ^= 1U << bit;
            check_plain(&sim);
        }
}

/* Every word of the patch, changed by someone else at every point. */
static void test_foreign_words(void) {
    struct sim model;
    start_sim(&model, KEYED);
    for (unsigned i = 0; i < model.words; i++) {
        const uint32_t va = model.va[i];
        struct sim sim, before;
        snprintf(g_case, sizeof(g_case), "foreign word %08x", va);
        /* In place before a repeated install: refused without a write. */
        for (enum start start = QUEUED; start < STARTS; start++) {
            start_sim(&sim, start);
            *word(&sim, va) ^= 0x100;
            before = sim;
            CHECK(install(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
            CHECK(sim.criticals == 1);
            for (unsigned j = 0; j < sim.words; j++)
                CHECK(sim.value[j] == before.value[j] ||
                      (start == QUEUED && sim.va[j] == MARK_VA));
        }
    }
    /* A hook word that changes after the normal install checked it. */
    static const struct { uint32_t va, value; } changes[] = {
        {QUEUE_VA, 0}, {QUEUE_VA, (uint32_t)QUEUE_HOOK},
        {MARK_VA, 0}, {MARK_VA, MARK_HOOK},
    };
    for (unsigned i = 0; i < 4; i++) {
        struct sim sim;
        snprintf(g_case, sizeof(g_case), "hook word change %u", i);
        start_sim(&sim, FRESH);
        sim.foreign_run = 1;
        sim.foreign_va = changes[i].va;
        sim.foreign_value = changes[i].value;
        CHECK(install(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
        CHECK(sim.run_writes[2] == 0 && sim.criticals == 1);
    }
    /* The key hook over a patch that lost a site is not repaired in place. */
    struct sim sim;
    for (uint32_t i = 0; i < FPKG_SITE_COUNT; i++) {
        for (unsigned j = 0; j < model.words; j++) {
            if (model.value[j] != g_patch.images.site_hook[i])
                continue;
            snprintf(g_case, sizeof(g_case), "stock site %u", i);
            start_sim(&sim, KEYED);
            sim.value[j] = fpkg_stock_site(g_patch.profile, i);
            CHECK(install(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
            CHECK(sim.writes == 0 && sim.criticals == 1);
        }
    }
    /* The retired hook of older builds at the same word still needs a reboot. */
    snprintf(g_case, sizeof(g_case), "retired hook");
    start_sim(&sim, INSTALLED);
    put(&sim, QUEUE_VA, g_patch.images.legacy_hook[1]);
    CHECK(install(&sim) == FPKG_PATCH_REBOOT_REQUIRED);
    CHECK(sim.writes == 0 && sim.criticals == 1);
}

static const uint32_t g_supported[] = {
    0x14000000U, 0x14100000U, 0x14200000U, 0x14220000U,
    0x14230000U, 0x14400000U, 0x14420000U,
};
enum { SUPPORTED = sizeof(g_supported) / sizeof(g_supported[0]) };

static int always(uint32_t ms) { (void)ms; return 1; }
static int always_present(uint32_t ms) { return always(ms); }

/* No other firmware, and no kit, may get the key hook. */
static void test_supported_firmware(void) {
    for (size_t i = 0;
         i < sizeof(fpkg_target_profiles) / sizeof(fpkg_target_profiles[0]);
         i++) {
        const struct fpkg_target_profile *entry = &fpkg_target_profiles[i];
        int wanted = 0;
        for (unsigned j = 0; j < SUPPORTED; j++)
            wanted |= entry->firmware == g_supported[j];
        snprintf(g_case, sizeof(g_case), "firmware %08x", entry->firmware);
        CHECK(fpkg_has_key_hook(entry->firmware, FPKG_TARGET_RETAIL) == wanted);
        CHECK(!fpkg_has_key_hook(entry->firmware, FPKG_TARGET_TESTKIT));
        CHECK(!fpkg_has_key_hook(entry->firmware, FPKG_TARGET_DEVKIT));
        CHECK(!fpkg_has_key_hook(entry->firmware, FPKG_TARGET_ANY));
    }
}

static void use_firmware(uint32_t firmware) {
    memset(&g_patch, 0, sizeof(g_patch));
    g_firmware = firmware;
    g_patch.profile = fpkg_find_profile(firmware, FPKG_TARGET_RETAIL);
    g_patch.key_hook = 1;
    CHECK(g_patch.profile && !fpkg_build_images(&g_patch));
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "plans")) {
        struct sim sim;
        use_firmware((uint32_t)strtoul(argv[2], NULL, 16) << 16);
        start_sim(&sim, FRESH);
        sim.print = 1;
        return install(&sim) != FPKG_PATCH_SUCCESS_KEYED ||
               install(&sim) != FPKG_PATCH_SUCCESS_KEYED;
    }
    test_supported_firmware();
    g_has_time = always;
    g_has_time_present = always_present;
    for (unsigned i = 0; i < SUPPORTED; i++) {
        use_firmware(g_supported[i]);
        printf("%x.%02x\n", g_firmware >> 24, g_firmware >> 16 & 0xff);
        test_encodings();
        test_clean_installs();
        test_failure_in_every_run();
        test_wrong_buffer_address();
        test_unknown_stock_code();
        test_foreign_words();
    }
    printf("install_test: %lu checks passed\n", g_checks);
    return 0;
}
