/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * "define-kem" cnf parsing + advertise/round-trip test (issue #112,
 * Approach A, Task 1 + Task 2).
 *
 * Task 1 negatives below check only that provider init/config load itself
 * succeeds or fails as expected (no EVP_KEM_fetch — the declared name was not
 * yet advertised). Task 2 adds the positive fetch + keygen/encaps/decaps
 * round-trip for a valid declaration, now that it is advertised.
 *
 * G3 collision reject: a declared hybrid name, or either bare component name,
 * must be rejected when it collides with the static master tables or with
 * whatever the default provider already resolves — never only the post-cede
 * (post-hybrid_filter_algs) advertised list (local research FALSIFICATION.md
 * G3; probes/g3_collision_probe.c).
 *
 * G2 size discovery: a valid declaration's component sizes are derived live
 * (same discovery as test/hybrid_sizes_test.c's disc_kem), not read from a
 * static table, so this test also sanity-checks that the provider loads (and
 * so the discovery for ML-KEM-512 and MLKEM768 succeeded) for a case the
 * component sizes are independently known for (800/1632/32/768 and
 * 1184/2400/32/1088; hybrid_kem_sizes[] rows and probes/g2_size_probe.c).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include "hybrid_prov.h"
#include "prov_util.h"   /* hybrid_test_modules_dir */
#include "tmp_util.h"    /* hybrid_test_tmpfile, HYBRID_TEST_PATH_MAX */

static int tests, passed, failed;
#define OK(cond, ...) do { tests++; if (cond) { passed++; } \
    else { failed++; printf("  FAIL: "); printf(__VA_ARGS__); printf("\n"); \
           ERR_print_errors_fp(stdout); } ERR_clear_error(); } while (0)

/*
 * Register (but do not cnf-activate) the hybrid provider with `extra` lines
 * in its section, then OSSL_PROVIDER_load() it explicitly. A cnf
 * "activate = 1" failure is dropped by OpenSSL without raising an error (see
 * test/hybrid_config_test.c's load_fails_naming), so an explicit load is the
 * only way to observe init failure here. Returns 1 iff the provider loaded.
 */
static int define_loads(const char *extra)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    FILE *f;
    int ok = 0;

    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem")) == NULL)
        return 0;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n"
            "cede-to-default = no\n%s",
            hybrid_test_modules_dir(), extra != NULL ? extra : "");
    if (fclose(f) != 0) {
        remove(cnf);
        return 0;
    }
    if ((libctx = OSSL_LIB_CTX_new()) != NULL
            && OSSL_LIB_CTX_load_config(libctx, cnf))
        ok = (prov = OSSL_PROVIDER_load(libctx, "hybrid")) != NULL;
    OSSL_PROVIDER_unload(prov);
    OSSL_LIB_CTX_free(libctx);
    ERR_clear_error();
    remove(cnf);
    return ok;
}

/*
 * Same cnf setup as define_loads(), but on success leaves the provider
 * LOADED and hands back its libctx + OSSL_PROVIDER (caller unloads both) —
 * needed to fetch/keygen/encaps/decaps the declared name afterwards (Task 2).
 * NULL *out_libctx on any failure (config load or provider load).
 */
static int define_load_libctx(const char *extra, OSSL_LIB_CTX **out_libctx,
                              OSSL_PROVIDER **out_prov)
{
    char cnf[HYBRID_TEST_PATH_MAX];
    OSSL_LIB_CTX *libctx = NULL;
    OSSL_PROVIDER *prov = NULL;
    FILE *f;

    *out_libctx = NULL;
    *out_prov = NULL;
    if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem")) == NULL)
        return 0;
    fprintf(f,
            "openssl_conf = c\n"
            "[c]\nproviders = p\n"
            "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
            "[d]\nactivate = 1\n"
            "[h]\nmodule = %s/hybrid.so\n"
            "cede-to-default = no\n%s",
            hybrid_test_modules_dir(), extra != NULL ? extra : "");
    if (fclose(f) != 0) {
        remove(cnf);
        return 0;
    }
    if ((libctx = OSSL_LIB_CTX_new()) == NULL
            || !OSSL_LIB_CTX_load_config(libctx, cnf)
            || (prov = OSSL_PROVIDER_load(libctx, "hybrid")) == NULL) {
        OSSL_PROVIDER_unload(prov);
        OSSL_LIB_CTX_free(libctx);
        ERR_clear_error();
        remove(cnf);
        return 0;
    }
    remove(cnf);
    *out_libctx = libctx;
    *out_prov = prov;
    return 1;
}

/*
 * Task 2 positive: fetch the declared name's KEYMGMT/KEM, keygen, then a
 * full encapsulate/decapsulate round-trip (shared secret must match), same
 * style as test/hybrid_test.c's hybrid_kem_roundtrip. 1 on full success.
 */
static int define_kem_roundtrip(OSSL_LIB_CTX *libctx, const char *algname)
{
    EVP_KEYMGMT *km = NULL;
    EVP_KEM *kem = NULL;
    EVP_PKEY_CTX *gctx = NULL, *ectx = NULL, *dctx = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *ctext = NULL, *ss_enc = NULL, *ss_dec = NULL;
    size_t ctlen = 0, ss_enc_len = 0, ss_dec_len = 0;
    int ret = 0;

    if ((km = EVP_KEYMGMT_fetch(libctx, algname, "provider=hybrid")) == NULL) {
        printf("  FAIL: EVP_KEYMGMT_fetch(\"%s\") failed\n", algname);
        goto err;
    }
    if ((kem = EVP_KEM_fetch(libctx, algname, "provider=hybrid")) == NULL) {
        printf("  FAIL: EVP_KEM_fetch(\"%s\") failed\n", algname);
        goto err;
    }

    if ((gctx = EVP_PKEY_CTX_new_from_name(libctx, algname, "provider=hybrid")) == NULL
            || EVP_PKEY_keygen_init(gctx) <= 0
            || EVP_PKEY_keygen(gctx, &key) <= 0) {
        printf("  FAIL: keygen(\"%s\") failed\n", algname);
        goto err;
    }

    if ((ectx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=hybrid")) == NULL
            || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0
            || EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &ss_enc_len) <= 0) {
        printf("  FAIL: encapsulate size-probe(\"%s\") failed\n", algname);
        goto err;
    }
    if ((ctext = OPENSSL_malloc(ctlen)) == NULL
            || (ss_enc = OPENSSL_malloc(ss_enc_len)) == NULL
            || EVP_PKEY_encapsulate(ectx, ctext, &ctlen, ss_enc, &ss_enc_len) <= 0) {
        printf("  FAIL: encapsulate(\"%s\") failed\n", algname);
        goto err;
    }

    if ((dctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=hybrid")) == NULL
            || EVP_PKEY_decapsulate_init(dctx, NULL) <= 0
            || EVP_PKEY_decapsulate(dctx, NULL, &ss_dec_len, ctext, ctlen) <= 0) {
        printf("  FAIL: decapsulate size-probe(\"%s\") failed\n", algname);
        goto err;
    }
    if ((ss_dec = OPENSSL_malloc(ss_dec_len)) == NULL
            || EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ctext, ctlen) <= 0) {
        printf("  FAIL: decapsulate(\"%s\") failed\n", algname);
        goto err;
    }

    if (ss_enc_len != ss_dec_len || memcmp(ss_enc, ss_dec, ss_enc_len) != 0) {
        printf("  FAIL: shared secret mismatch for \"%s\"\n", algname);
        goto err;
    }
    ret = 1;

err:
    OPENSSL_free(ctext);
    OPENSSL_free(ss_enc);
    OPENSSL_free(ss_dec);
    EVP_PKEY_CTX_free(gctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(key);
    EVP_KEM_free(kem);
    EVP_KEYMGMT_free(km);
    return ret;
}

int main(void)
{
    char buf[1024];

    printf("define-kem config parsing test\n");

    /* Baseline: no define-kem at all must still load (no-op parse). */
    OK(define_loads(NULL), "no define-kem: provider must still load");

    /* Collision: a standardized hybrid KEM name. */
    snprintf(buf, sizeof(buf),
             "define-kem = X25519MLKEM768\n"
             "X25519MLKEM768.alg1 = X25519\n"
             "X25519MLKEM768.alg2 = MLKEM768\n"
             "X25519MLKEM768.alg1-is-kem = 0\n"
             "X25519MLKEM768.alg2-is-kem = 1\n"
             "X25519MLKEM768.combiner = concat\n");
    OK(!define_loads(buf),
       "define name \"X25519MLKEM768\": must be rejected (standardized hybrid name)");

    /*
     * Collision: declaring the bare component name "MLKEM768" itself as the
     * hybrid name (prompt test table; FALSIFICATION.md G3: "Component names
     * (MLKEM768, X25519) also rejected" — as a DECLARED NAME, not as a
     * component reference inside alg1/alg2, which is the normal, expected
     * use of a default-served algorithm as a component).
     */
    snprintf(buf, sizeof(buf),
             "define-kem = MLKEM768\n"
             "MLKEM768.alg1 = ML-KEM-512\n"
             "MLKEM768.alg2 = X25519\n"
             "MLKEM768.alg1-is-kem = 1\n"
             "MLKEM768.alg2-is-kem = 0\n"
             "MLKEM768.combiner = concat\n");
    OK(!define_loads(buf),
       "define name == default-served component \"MLKEM768\": must be rejected");

    /* Missing / unfetchable component. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-component\n"
             "exp-bad-component.alg1 = ML-KEM-512\n"
             "exp-bad-component.alg2 = NoSuchKemAlgorithmXYZ\n"
             "exp-bad-component.alg1-is-kem = 1\n"
             "exp-bad-component.alg2-is-kem = 1\n"
             "exp-bad-component.combiner = concat\n");
    OK(!define_loads(buf),
       "unfetchable component \"NoSuchKemAlgorithmXYZ\": must be rejected");

    /* combiner = nope (unknown value). */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-combiner\n"
             "exp-bad-combiner.alg1 = ML-KEM-512\n"
             "exp-bad-combiner.alg2 = MLKEM768\n"
             "exp-bad-combiner.alg1-is-kem = 1\n"
             "exp-bad-combiner.alg2-is-kem = 1\n"
             "exp-bad-combiner.combiner = nope\n");
    OK(!define_loads(buf), "combiner = \"nope\": must be rejected");

    /* combiner missing entirely. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-no-combiner\n"
             "exp-no-combiner.alg1 = ML-KEM-512\n"
             "exp-no-combiner.alg2 = MLKEM768\n"
             "exp-no-combiner.alg1-is-kem = 1\n"
             "exp-no-combiner.alg2-is-kem = 1\n");
    OK(!define_loads(buf), "missing combiner: must be rejected (no silent default)");

    /*
     * Finding #1 (CLAUDE_REVIEW_A123_REPORT.md): the default-served half of
     * G3 can only be verified while "default" is loaded in this libctx. A cnf
     * that loads ONLY the hybrid provider (no "default" anywhere in [p]) must
     * fail-closed on the collision check -- not silently narrow to "static
     * tables only" and let a bare default-served name through.
     */
    {
        char cnf[HYBRID_TEST_PATH_MAX];
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;
        FILE *f;
        int loaded = 0;

        if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem_nodef")) != NULL) {
            fprintf(f,
                    "openssl_conf = c\n"
                    "[c]\nproviders = p\n"
                    "[p]\nhybrid = h\n"
                    "[h]\nmodule = %s/hybrid.so\n"
                    "cede-to-default = no\n"
                    "define-kem = exp-nodefault-test\n"
                    "exp-nodefault-test.alg1 = ML-KEM-512\n"
                    "exp-nodefault-test.alg2 = MLKEM768\n"
                    "exp-nodefault-test.alg1-is-kem = 1\n"
                    "exp-nodefault-test.alg2-is-kem = 1\n"
                    "exp-nodefault-test.combiner = concat\n",
                    hybrid_test_modules_dir());
            loaded = (fclose(f) == 0);
        }
        if (loaded) {
            loaded = (libctx = OSSL_LIB_CTX_new()) != NULL
                     && OSSL_LIB_CTX_load_config(libctx, cnf)
                     && (prov = OSSL_PROVIDER_load(libctx, "hybrid")) != NULL;
        }
        remove(cnf);
        ERR_clear_error();
        OK(!loaded,
           "define-kem with no \"default\" provider loaded in the libctx: "
           "must be rejected (cannot verify default-served half of G3)");
        OSSL_PROVIDER_unload(prov);
        OSSL_LIB_CTX_free(libctx);
    }

    /* Finding #3: duplicate define-kem name within one declaration list. */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-dup, exp-dup\n"
             "exp-dup.alg1 = ML-KEM-512\n"
             "exp-dup.alg2 = MLKEM768\n"
             "exp-dup.alg1-is-kem = 1\n"
             "exp-dup.alg2-is-kem = 1\n"
             "exp-dup.combiner = concat\n");
    OK(!define_loads(buf),
       "duplicate define-kem name \"exp-dup\" in one list: must be rejected");

    /* Finding #4: empty-string alg1 value (key present, blank). */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-empty-alg\n"
             "exp-empty-alg.alg1 =\n"
             "exp-empty-alg.alg2 = MLKEM768\n"
             "exp-empty-alg.alg1-is-kem = 1\n"
             "exp-empty-alg.alg2-is-kem = 1\n"
             "exp-empty-alg.combiner = concat\n");
    OK(!define_loads(buf),
       "empty alg1 value: must be rejected (missing/empty, not a vague "
       "component-resolve failure)");

    /*
     * Unrecognized alg<N>-is-kem value must fail the declaration closed, not
     * silently become "key-exchange" (A2 deferred follow-up, fixed in Task 3).
     */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-is-kem\n"
             "exp-bad-is-kem.alg1 = ML-KEM-512\n"
             "exp-bad-is-kem.alg2 = MLKEM768\n"
             "exp-bad-is-kem.alg1-is-kem = maybe\n"
             "exp-bad-is-kem.alg2-is-kem = 1\n"
             "exp-bad-is-kem.combiner = concat\n");
    OK(!define_loads(buf),
       "alg1-is-kem = \"maybe\": must be rejected (fail closed, not treated as 0)");

    /*
     * Valid define: a free experimental name, PQ/PQ KEM||KEM
     * (ML-KEM-512 || MLKEM768), explicit combiner=concat. G2 (component size
     * discovery) succeeds iff provider init succeeds — both components resolve
     * and have independently-known sizes (hybrid_kem_sizes[] rows: ML-KEM-512
     * 800/1632/32/768, MLKEM768 1184/2400/32/1088; probes/g2_size_probe.c).
     * Not advertised/fetchable in this task, so no EVP_KEM_fetch here.
     */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-mlkem512-mlkem768\n"
             "exp-mlkem512-mlkem768.alg1 = ML-KEM-512\n"
             "exp-mlkem512-mlkem768.alg2 = MLKEM768\n"
             "exp-mlkem512-mlkem768.alg1-is-kem = 1\n"
             "exp-mlkem512-mlkem768.alg2-is-kem = 1\n"
             "exp-mlkem512-mlkem768.combiner = concat\n");
    OK(define_loads(buf),
       "valid define \"exp-mlkem512-mlkem768\" (ML-KEM-512 || MLKEM768): "
       "provider must load (G2 size discovery for both components succeeds)");

    /*
     * Task 2 positive: the same valid define, now kept loaded so its name can
     * be fetched. EVP_KEYMGMT_fetch/EVP_KEM_fetch must succeed and a full
     * keygen -> encapsulate -> decapsulate round-trip must agree on the
     * shared secret.
     */
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        OK(define_load_libctx(buf, &libctx, &prov),
           "valid define \"exp-mlkem512-mlkem768\": provider must load (for round-trip)");
        if (libctx != NULL)
            OK(define_kem_roundtrip(libctx, "exp-mlkem512-mlkem768"),
               "\"exp-mlkem512-mlkem768\": fetch + keygen/encaps/decaps round-trip");
        OSSL_PROVIDER_unload(prov);
        OSSL_LIB_CTX_free(libctx);
    }

    /*
     * Finding #2: exceeding HYBRID_MAX_DEFINE_KEM (16) must fail the whole
     * config load. 17 distinct, individually-valid-shaped declarations
     * reusing the same two components (collision check is per-name, not
     * per-component, so reusing ML-KEM-512/MLKEM768 as components in every
     * declaration is fine).
     */
    {
        char over16[16384];
        int n;
        size_t off;

        off = (size_t)snprintf(over16, sizeof(over16), "define-kem = ");
        for (n = 0; n < 17; n++)
            off += (size_t)snprintf(over16 + off, sizeof(over16) - off,
                                    "%sexp-over16-%d", n ? ", " : "", n);
        off += (size_t)snprintf(over16 + off, sizeof(over16) - off, "\n");
        for (n = 0; n < 17; n++)
            off += (size_t)snprintf(over16 + off, sizeof(over16) - off,
                                    "exp-over16-%d.alg1 = ML-KEM-512\n"
                                    "exp-over16-%d.alg2 = MLKEM768\n"
                                    "exp-over16-%d.alg1-is-kem = 1\n"
                                    "exp-over16-%d.alg2-is-kem = 1\n"
                                    "exp-over16-%d.combiner = concat\n",
                                    n, n, n, n, n);
        OK(!define_loads(over16),
           "17 define-kem declarations (> HYBRID_MAX_DEFINE_KEM=16): "
           "must be rejected");
    }

    /*
     * Ruling #8 (A4): multi-define smoke — two distinct valid declarations in
     * one config, exercising keymgmt slots 0 and 1 independently. Both must
     * fetch and round-trip correctly.
     */
    {
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;

        snprintf(buf, sizeof(buf),
                 "define-kem = exp-multi-a, exp-multi-b\n"
                 "exp-multi-a.alg1 = ML-KEM-512\n"
                 "exp-multi-a.alg2 = MLKEM768\n"
                 "exp-multi-a.alg1-is-kem = 1\n"
                 "exp-multi-a.alg2-is-kem = 1\n"
                 "exp-multi-a.combiner = concat\n"
                 "exp-multi-b.alg1 = MLKEM768\n"
                 "exp-multi-b.alg2 = ML-KEM-512\n"
                 "exp-multi-b.alg1-is-kem = 1\n"
                 "exp-multi-b.alg2-is-kem = 1\n"
                 "exp-multi-b.combiner = concat\n");
        OK(define_load_libctx(buf, &libctx, &prov),
           "two distinct define-kem declarations: provider must load (slots 0+1)");
        if (libctx != NULL) {
            OK(define_kem_roundtrip(libctx, "exp-multi-a"),
               "\"exp-multi-a\" (slot 0): fetch + round-trip");
            OK(define_kem_roundtrip(libctx, "exp-multi-b"),
               "\"exp-multi-b\" (slot 1): fetch + round-trip");
        }
        OSSL_PROVIDER_unload(prov);
        OSSL_LIB_CTX_free(libctx);
    }

    /*
     * Cede interaction: a define-kem name is new to this instance (never a
     * static table row), so it must stay advertised even when
     * cede-to-default = yes — the static cede set never contains it (G3
     * already refused any name the default provider resolves).
     */
    {
        char cnf[HYBRID_TEST_PATH_MAX];
        OSSL_LIB_CTX *libctx = NULL;
        OSSL_PROVIDER *prov = NULL;
        FILE *f;
        int loaded = 0;

        if ((f = hybrid_test_tmpfile(cnf, sizeof(cnf), "hybrid_define_kem_cede")) != NULL) {
            fprintf(f,
                    "openssl_conf = c\n"
                    "[c]\nproviders = p\n"
                    "[p]\n" HYBRID_TEST_PLATFORM " = d\nhybrid = h\n"
                    "[d]\nactivate = 1\n"
                    "[h]\nmodule = %s/hybrid.so\n"
                    "cede-to-default = yes\n"
                    "define-kem = exp-mlkem512-mlkem768\n"
                    "exp-mlkem512-mlkem768.alg1 = ML-KEM-512\n"
                    "exp-mlkem512-mlkem768.alg2 = MLKEM768\n"
                    "exp-mlkem512-mlkem768.alg1-is-kem = 1\n"
                    "exp-mlkem512-mlkem768.alg2-is-kem = 1\n"
                    "exp-mlkem512-mlkem768.combiner = concat\n",
                    hybrid_test_modules_dir());
            loaded = (fclose(f) == 0);
        }
        if (loaded) {
            loaded = (libctx = OSSL_LIB_CTX_new()) != NULL
                     && OSSL_LIB_CTX_load_config(libctx, cnf)
                     && (prov = OSSL_PROVIDER_load(libctx, "hybrid")) != NULL;
        }
        remove(cnf);
        OK(loaded, "valid define under cede-to-default=yes: provider must load");
        if (loaded)
            OK(define_kem_roundtrip(libctx, "exp-mlkem512-mlkem768"),
               "\"exp-mlkem512-mlkem768\" survives cede-to-default=yes "
               "(round-trip still succeeds)");
        OSSL_PROVIDER_unload(prov);
        OSSL_LIB_CTX_free(libctx);
    }

    /*
     * Prior Task-1 negatives must stay green once fetchable rows exist too:
     * a bad declaration (unknown combiner) alongside no OTHER define-kem
     * entry must still fail the whole config load (fail-closed, one
     * declaration cannot partially succeed).
     */
    snprintf(buf, sizeof(buf),
             "define-kem = exp-bad-combiner-2\n"
             "exp-bad-combiner-2.alg1 = ML-KEM-512\n"
             "exp-bad-combiner-2.alg2 = MLKEM768\n"
             "exp-bad-combiner-2.alg1-is-kem = 1\n"
             "exp-bad-combiner-2.alg2-is-kem = 1\n"
             "exp-bad-combiner-2.combiner = nope\n");
    OK(!define_loads(buf),
       "regression: bad combiner still rejected after Task 2 advertise changes");

    printf("Results: %d/%d passed", passed, tests);
    if (failed)
        printf(" (%d FAILED)", failed);
    printf("\n");
    return failed == 0 ? 0 : 1;
}
