/*
 * Copyright 2026 hybrid-provider contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "hybrid_prov.h"
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/decoder.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <limits.h>
#include <stdlib.h>
#ifdef HYBRID_COMPOSITE
# include "composite_prov.h"       /* composite (LAMPS) signatures, folded in here */
# include "composite_kem_prov.h"   /* composite (LAMPS) ML-KEM, folded in here */
#endif

/*
 * Component extraction. Emit component |comp|'s
 * SubjectPublicKeyInfo as DER into the OSSL_PARAM, so a caller can d2i_PUBKEY it
 * into a standalone, usable EVP_PKEY. Shared by the hybrid and composite keymgmt
 * get_params. i2d_PUBKEY drives the component's own provider encoder, so this
 * stays EVP-only and provider-agnostic.
 */
int hybrid_component_spki_param(OSSL_PARAM *p, EVP_PKEY *comp)
{
    unsigned char *der = NULL;
    int dlen;
    int ret = 0;

    if (p == NULL || comp == NULL)
        return 0;
    if ((dlen = i2d_PUBKEY(comp, &der)) <= 0)
        return 0;
    ret = OSSL_PARAM_set_octet_string(p, der, (size_t)dlen);
    OPENSSL_free(der);
    return ret;
}

/*
 * As above, but the PKCS#8 PrivateKeyInfo DER of component |comp|. The component
 * carries the actual private key of a real algorithm, so this serializes it the
 * same way any single-algorithm PKCS8 export would (via EVP_PKEY2PKCS8); the
 * private material is cleansed before the buffer is freed.
 */
int hybrid_component_pkcs8_param(OSSL_PARAM *p, EVP_PKEY *comp)
{
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    unsigned char *der = NULL;
    int dlen;
    int ret = 0;

    if (p == NULL || comp == NULL)
        return 0;
    if ((p8 = EVP_PKEY2PKCS8(comp)) == NULL)
        return 0;
    if ((dlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &der)) > 0) {
        ret = OSSL_PARAM_set_octet_string(p, der, (size_t)dlen);
        OPENSSL_clear_free(der, (size_t)dlen);
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}

/* Serialize component |comp|'s RAW public key into a freshly allocated *out of
 * *outlen bytes (caller frees with OPENSSL_free): the PUB_KEY octet for EC /
 * X25519 / PQ, or i2d_PublicKey DER for RSA (no octet param). Returns 1 on
 * success. Shared concat primitive (hybrid slots + composite); design.md
 * "Precondition". */
int hybrid_component_raw_pub(EVP_PKEY *comp, unsigned char **out, size_t *outlen)
{
    size_t n = 0;
    unsigned char *der = NULL;
    int dlen;

    if (comp == NULL || out == NULL || outlen == NULL)
        return 0;
    if (EVP_PKEY_get_octet_string_param(comp, OSSL_PKEY_PARAM_PUB_KEY,
                                        NULL, 0, &n) > 0 && n > 0) {
        if ((*out = OPENSSL_malloc(n)) == NULL
                || EVP_PKEY_get_octet_string_param(comp, OSSL_PKEY_PARAM_PUB_KEY,
                                                   *out, n, outlen) <= 0) {
            OPENSSL_free(*out);
            *out = NULL;
            return 0;
        }
        return 1;
    }
    ERR_clear_error();
    if ((dlen = i2d_PublicKey(comp, &der)) <= 0)
        return 0;
    *out = der;
    *outlen = (size_t)dlen;
    return 1;
}

/* A public-only copy of component |comp| (caller frees), re-imported as its own
 * keytype in |libctx| / |propq| from a PUBLIC_KEY export: a selection-honouring
 * dup through public EVP (EVP_PKEY_dup always copies the private key too). */
EVP_PKEY *hybrid_component_dup_public(OSSL_LIB_CTX *libctx, const char *propq,
                                      EVP_PKEY *comp)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY *out = NULL;

    if (EVP_PKEY_todata(comp, EVP_PKEY_PUBLIC_KEY, &params) <= 0
            || (pctx = EVP_PKEY_CTX_new_from_pkey(libctx, comp, propq)) == NULL
            || EVP_PKEY_fromdata_init(pctx) <= 0
            || EVP_PKEY_fromdata(pctx, &out, EVP_PKEY_PUBLIC_KEY,
                                 params) <= 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_OPERATION_FAIL,
                       "cannot make a public-only copy of component %s",
                       EVP_PKEY_get0_type_name(comp));
        out = NULL;
    }
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(pctx);
    return out;
}

/* Reconstruct a component keypair into *out (caller frees) from raw private
 * (|priv|,|privlen|) + raw public (|pub|,|publen|), fetched as |alg_name| in
 * |libctx| with property query |propq|. The public is supplied because research
 * keytypes cannot re-derive it from the private (design.md "Precondition").
 * Returns 1 on success. Shared by the hybrid slots and composite experimental tier. */
int hybrid_component_load_privpub(OSSL_LIB_CTX *libctx, const char *propq,
                                  const char *alg_name,
                                  const unsigned char *priv, size_t privlen,
                                  const unsigned char *pub, size_t publen,
                                  EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg_name, propq);
    OSSL_PARAM parr[3];
    int ret = 0;

    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0)
        goto err;
    parr[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                (void *)priv, privlen);
    parr[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                                (void *)pub, publen);
    parr[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata(ctx, out,
                          OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                          | OSSL_KEYMGMT_SELECT_KEYPAIR, parr) > 0)
        ret = 1;
err:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

/* NID of a curve named by NIST ("P-256") or SN/LN ("prime256v1",
 * "brainpoolP256r1") spelling, so table and key names compare equal. */
static int curve_nid(const char *name)
{
    int nid = EC_curve_nist2nid(name);

    if (nid == NID_undef)
        nid = OBJ_sn2nid(name);
    if (nid == NID_undef)
        nid = OBJ_ln2nid(name);
    return nid;
}

/* Room for an EC group name ("brainpoolP512r1" and the like); a longer one
 * fails the lookup, which rejects the key. */
#define HYBRID_GROUP_NAME_MAX 64

/* Check that |pk| is the key the table row names (see hybrid_prov.h). */
static int component_conforms(const EVP_PKEY *pk, const char *alg,
                              const char *group, int bits)
{
    char got[HYBRID_GROUP_NAME_MAX];

    if (!EVP_PKEY_is_a(pk, alg)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component key is not of type %s", alg);
        return 0;
    }
    if (group != NULL
            && (!EVP_PKEY_get_group_name(pk, got, sizeof(got), NULL)
                || curve_nid(got) == NID_undef
                || curve_nid(got) != curve_nid(group))) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component key is not on curve %s", group);
        return 0;
    }
    if (bits > 0 && EVP_PKEY_get_bits(pk) != bits) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "component %s key has %d bits, expected %d", alg,
                       EVP_PKEY_get_bits(pk), bits);
        return 0;
    }
    return 1;
}

EVP_PKEY *hybrid_component_d2i_priv(OSSL_LIB_CTX *libctx, const char *propq,
                                    const unsigned char *der, size_t len,
                                    const char *alg, const char *group,
                                    int bits)
{
    const unsigned char *p = der;
    EVP_KEYMGMT *km;
    EVP_PKEY *pk;

    if (len > LONG_MAX)
        return NULL;
    /* The component's routing (algN-propquery) must select a keymgmt for it.
     * d2i_AutoPrivateKey_ex applies propq only to the decoder and, when none
     * matches, falls back to libcrypto's legacy decoding, which builds the key
     * in no routed provider (#238). */
    if ((km = EVP_KEYMGMT_fetch(libctx, alg, propq)) == NULL) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_UNSUPPORTED,
                       "no provider for component %s under \"%s\"", alg,
                       propq != NULL ? propq : "");
        return NULL;
    }
    EVP_KEYMGMT_free(km);
    pk = d2i_AutoPrivateKey_ex(NULL, &p, (long)len, libctx, propq);
    if (pk == NULL)
        return NULL;
    if (p != der + len) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "trailing data after component %s private key", alg);
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (!component_conforms(pk, alg, group, bits)) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

EVP_PKEY *hybrid_component_d2i_rsa_pub(OSSL_LIB_CTX *libctx, const char *propq,
                                       const unsigned char *der, size_t len,
                                       int bits)
{
    /* RSAPublicKey DER via the component libctx's own decoder (d2i_PublicKey
     * would parse in the default libctx). The decoder advances data/left. */
    EVP_PKEY *pk = NULL;
    OSSL_DECODER_CTX *dctx;
    const unsigned char *data = der;
    size_t left = len;
    int ok;

    dctx = OSSL_DECODER_CTX_new_for_pkey(&pk, "DER", "type-specific", "RSA",
                                         EVP_PKEY_PUBLIC_KEY, libctx, propq);
    if (dctx == NULL)
        return NULL;
    ok = OSSL_DECODER_from_data(dctx, &data, &left);
    OSSL_DECODER_CTX_free(dctx);
    if (!ok || pk == NULL) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (left != 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "trailing data after component RSA public key");
        EVP_PKEY_free(pk);
        return NULL;
    }
    if (!component_conforms(pk, "RSA", NULL, bits)) {
        EVP_PKEY_free(pk);
        return NULL;
    }
    return pk;
}

static OSSL_FUNC_provider_teardown_fn hybrid_teardown;
static OSSL_FUNC_provider_gettable_params_fn hybrid_gettable_params;
static OSSL_FUNC_provider_get_params_fn hybrid_get_params;
static OSSL_FUNC_provider_query_operation_fn hybrid_query;
static void hybrid_kem_define_free(HYBRID_KEM_DEFINE *d);

static void hybrid_teardown(void *provctx)
{
    HYBRID_PROV_CTX *ctx = provctx;
    int i;

    if (ctx == NULL)
        return;
    for (i = 0; i < ctx->n_comp_provs; i++)
        OSSL_PROVIDER_unload(ctx->comp_provs[i]);
    if (ctx->comp_owned)
        OSSL_LIB_CTX_free(ctx->comp_libctx);
    for (i = 0; i < HYBRID_MAX_COMP; i++)
        OPENSSL_free(ctx->comp_propq[i]);
    /* Per-instance cede state (immutable after init) — this instance owns it. */
    OPENSSL_free(ctx->ceded);
    OPENSSL_free(ctx->keymgmts_rt);
    OPENSSL_free(ctx->kems_rt);
    OPENSSL_free(ctx->signatures_rt);
    OPENSSL_free(ctx->encoders_rt);
    OPENSSL_free(ctx->decoders_rt);
    for (i = 0; i < (int)ctx->n_defined_kems; i++)
        hybrid_kem_define_free(ctx->defined_kems[i]);
    OPENSSL_free(ctx->defined_kems);
    OPENSSL_free(ctx->keymgmts_with_defines);
    OPENSSL_free(ctx->kems_with_defines);
    OPENSSL_free(ctx);
}

/* Parse a boolean-ish string; return `dflt` for NULL/empty/unrecognized. */
static int hybrid_parse_bool(const char *s, int dflt)
{
    if (s == NULL || *s == '\0')
        return dflt;
    if (strcmp(s, "0") == 0 || OPENSSL_strcasecmp(s, "no") == 0
            || OPENSSL_strcasecmp(s, "off") == 0
            || OPENSSL_strcasecmp(s, "false") == 0)
        return 0;
    if (strcmp(s, "1") == 0 || OPENSSL_strcasecmp(s, "yes") == 0
            || OPENSSL_strcasecmp(s, "on") == 0
            || OPENSSL_strcasecmp(s, "true") == 0)
        return 1;
    return dflt;
}

/*
 * Set up a private component context from a space/comma-separated provider
 * list. On success ctx->comp_libctx points at the new context (comp_owned = 1);
 * when `providers` is empty the component context stays the application context.
 */
static int hybrid_setup_component_ctx(HYBRID_PROV_CTX *ctx,
                                      const char *providers, const char *path)
{
    char *list = NULL, *tok, *save = NULL;
    OSSL_LIB_CTX *cc = NULL;

    if (providers == NULL || *providers == '\0')
        return 1;   /* not configured: comp_libctx remains the app context */

    if ((cc = OSSL_LIB_CTX_new()) == NULL)
        return 0;
    if (path == NULL)
        path = hybrid_getenv("OPENSSL_MODULES");
    if (path != NULL)
        OSSL_PROVIDER_set_default_search_path(cc, path);

    if ((list = OPENSSL_strdup(providers)) == NULL)
        goto err;
    for (tok = strtok_r(list, " \t,", &save); tok != NULL;
         tok = strtok_r(NULL, " \t,", &save)) {
        OSSL_PROVIDER *p;

        if (ctx->n_comp_provs >= HYBRID_MAX_COMPONENT_PROVIDERS)
            break;
        if ((p = OSSL_PROVIDER_load(cc, tok)) == NULL) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_INIT_FAIL,
                           "%s: cannot load \"%s\" (search path: %s)",
                           HYBRID_CONF_COMPONENT_PROVIDERS, tok,
                           path != NULL ? path : "built-in default");
            goto err;
        }
        ctx->comp_provs[ctx->n_comp_provs++] = p;
    }
    OPENSSL_free(list);

    ctx->comp_libctx = cc;
    ctx->comp_owned = 1;
    return 1;
err:
    /* Unload what was loaded and forget it, so hybrid_teardown (the caller's
     * error path) does not unload these handles again after cc is gone. */
    while (ctx->n_comp_provs > 0)
        OSSL_PROVIDER_unload(ctx->comp_provs[--ctx->n_comp_provs]);
    OPENSSL_free(list);
    OSSL_LIB_CTX_free(cc);
    return 0;
}

static const OSSL_PARAM *hybrid_gettable_params(void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
        OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
        OSSL_PARAM_END
    };
    return params;
}

static int hybrid_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    if (params == NULL)
        return 1;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "hybrid-provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "0.1.0"))
        return 0;
    return 1;
}

/* --- Algorithm tables --- */

/* KEM keymgmt registration rows, generated from the master list. */
#define HYBRID_KEM_KMGMT_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid) \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },
#define HYBRID_KEM_KMGMT_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                               w0, w1, w2, cp, sb, ds, oid)                   \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },

/* SIG keymgmt registration rows, generated from the master list. */
#define HYBRID_SIG_KMGMT_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)        \
    { nm, "provider=hybrid", hybrid_##cf##_kmgmt_functions,                   \
      ds " hybrid key management" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_KMGMT_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_##cf##_kmgmt_functions,                \
      "composite key management" },
# define COMPOSITE_KEM_KMGMT_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_##cf##_kem_kmgmt_functions,            \
      "composite ML-KEM key management" },
#endif
static const OSSL_ALGORITHM hybrid_keymgmts[] = {
    /* KEM keymgmts */
    HYBRID_KEM_LIST(HYBRID_KEM_KMGMT_REG, HYBRID_KEM_KMGMT_REG_3)
    /* Signature keymgmts */
    HYBRID_SIG_LIST(HYBRID_SIG_KMGMT_REG)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_KMGMT_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_KMGMT_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_SIG_KMGMT_REG
#undef HYBRID_KEM_KMGMT_REG
#undef HYBRID_KEM_KMGMT_REG_3
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_KMGMT_REG
# undef COMPOSITE_KEM_KMGMT_REG
#endif

/* KEM operation registration rows, generated from the master list. */
#define HYBRID_KEM_OP_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)   \
    { nm, "provider=hybrid", hybrid_kem_functions, ds " hybrid KEM" },
#define HYBRID_KEM_OP_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,      \
                            w0, w1, w2, cp, sb, ds, oid)                     \
    { nm, "provider=hybrid", hybrid_kem_functions, ds " hybrid KEM" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_KEM_OP_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_kem_functions, "composite ML-KEM" },
#endif
static const OSSL_ALGORITHM hybrid_kems[] = {
    HYBRID_KEM_LIST(HYBRID_KEM_OP_REG, HYBRID_KEM_OP_REG_3)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_OP_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_KEM_OP_REG
#undef HYBRID_KEM_OP_REG_3
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_KEM_OP_REG
#endif

/* SIG operation registration rows, generated from the master list. */
#define HYBRID_SIG_OP_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)           \
    { nm, "provider=hybrid", hybrid_sig_functions, ds " hybrid signature" },

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_SIG_OP_REG(cf, nm, ...) \
    { nm, "provider=hybrid", composite_sig_functions, "composite signature" },
#endif
static const OSSL_ALGORITHM hybrid_signatures[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_OP_REG)
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_SIG_OP_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#undef HYBRID_SIG_OP_REG
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_SIG_OP_REG
#endif

/*
 * Encoders: SubjectPublicKeyInfo in DER and PEM, one pair per signature
 * algorithm (matched by key-type name + output/structure properties).
 */
#define HYBRID_SIG_ENC_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)          \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },         \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },

/*
 * KEM text encoder. Always registered (not gated by HYBRID_KEM_ENCODERS): the
 * "pkey -text" human-readable dump is a diagnostic, not a key file, so it needs
 * no OID and carries none of the key-file caveats the gate exists for. Keeping
 * it unconditional matches the signature hybrids (which always offer -text) and
 * ensures the hybrid provider serves its OWN text encoder for a hybrid KEM key.
 * That matters under co-load: oqsprovider registers a same-named text encoder,
 * and without a hybrid one the encoder machinery routes a hybrid key to oqs's,
 * which cannot encode a foreign key and yields no output (issue #84).
 */
#define HYBRID_KEM_TEXT_ENC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid) \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },
#define HYBRID_KEM_TEXT_ENC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3, \
                                  w0, w1, w2, cp, sb, ds, oid)                \
    { nm, "provider=hybrid,output=text",                                     \
      hybrid_text_encoder_functions, ds " text encoder" },

/*
 * KEM key-file encoders (SPKI/PKCS8). Gated by HYBRID_KEM_ENCODERS (off by
 * default), mirroring oqsprovider's OQS_KEM_ENCODERS build option: KEM key files
 * are rarely used and only a few hybrid KEMs have an assigned OID. The shared
 * encoder code handles both families; NULL-OID KEMs registered here simply
 * decline to encode.
 */
#ifdef HYBRID_KEM_ENCODERS
# define HYBRID_KEM_ENC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)  \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },
# define HYBRID_KEM_ENC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                              w0, w1, w2, cp, sb, ds, oid)                    \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_der_encoder_functions, ds " SPKI DER encoder" },           \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      hybrid_spki_pem_encoder_functions, ds " SPKI PEM encoder" },           \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_der_encoder_functions, ds " PKCS8 DER encoder" },         \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      hybrid_pkcs8_pem_encoder_functions, ds " PKCS8 PEM encoder" },
#endif

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_ENC_REG(cf, nm, ...)                                       \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      composite_spki_der_encoder_functions, "composite SPKI DER encoder" },  \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      composite_spki_pem_encoder_functions, "composite SPKI PEM encoder" },  \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      composite_pkcs8_der_encoder_functions, "composite PKCS8 DER encoder" },\
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      composite_pkcs8_pem_encoder_functions, "composite PKCS8 PEM encoder" },\
    { nm, "provider=hybrid,output=text",                                     \
      composite_text_encoder_functions, "composite text encoder" },
# define COMPOSITE_KEM_ENC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",       \
      composite_kem_spki_der_encoder_functions,                              \
      "composite ML-KEM SPKI DER encoder" },                                 \
    { nm, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",       \
      composite_kem_spki_pem_encoder_functions,                              \
      "composite ML-KEM SPKI PEM encoder" },                                 \
    { nm, "provider=hybrid,output=der,structure=PrivateKeyInfo",             \
      composite_kem_pkcs8_der_encoder_functions,                             \
      "composite ML-KEM PKCS8 DER encoder" },                                \
    { nm, "provider=hybrid,output=pem,structure=PrivateKeyInfo",             \
      composite_kem_pkcs8_pem_encoder_functions,                             \
      "composite ML-KEM PKCS8 PEM encoder" },                                \
    { nm, "provider=hybrid,output=text",                                     \
      composite_kem_text_encoder_functions, "composite ML-KEM text encoder" },
#endif
static const OSSL_ALGORITHM hybrid_encoders[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_ENC_REG)
    HYBRID_KEM_LIST(HYBRID_KEM_TEXT_ENC_REG, HYBRID_KEM_TEXT_ENC_REG_3)   /* -text: always available */
#ifdef HYBRID_KEM_ENCODERS
    HYBRID_KEM_LIST(HYBRID_KEM_ENC_REG, HYBRID_KEM_ENC_REG_3)
#else
    /* X-Wing's key files are the draft's own (§5.8), not the hybrid blob the
     * gate is about, so they are offered either way; with the gate on, the
     * list above already registers them. */
    { HYBRID_XWING_NAME, "provider=hybrid,output=der,structure=SubjectPublicKeyInfo",
      hybrid_spki_der_encoder_functions, HYBRID_XWING_DESC " SPKI DER encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=pem,structure=SubjectPublicKeyInfo",
      hybrid_spki_pem_encoder_functions, HYBRID_XWING_DESC " SPKI PEM encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=der,structure=PrivateKeyInfo",
      hybrid_pkcs8_der_encoder_functions, HYBRID_XWING_DESC " PKCS8 DER encoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,output=pem,structure=PrivateKeyInfo",
      hybrid_pkcs8_pem_encoder_functions, HYBRID_XWING_DESC " PKCS8 PEM encoder" },
#endif
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_ENC_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_ENC_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_ENC_REG
# undef COMPOSITE_KEM_ENC_REG
#endif
#undef HYBRID_SIG_ENC_REG
#undef HYBRID_KEM_TEXT_ENC_REG
#undef HYBRID_KEM_TEXT_ENC_REG_3
#ifdef HYBRID_KEM_ENCODERS
# undef HYBRID_KEM_ENC_REG
# undef HYBRID_KEM_ENC_REG_3
#endif

/* Decoders: DER SubjectPublicKeyInfo -> key, one per signature algorithm. */
#define HYBRID_SIG_DEC_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)          \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },

#ifdef HYBRID_KEM_ENCODERS
# define HYBRID_KEM_DEC_REG(cf, nm, a1, grp, a1k, a2, slot, cp, sb, ds, oid)  \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },
# define HYBRID_KEM_DEC_REG_3(cf, nm, a1, g1, k1, a2, g2, k2, a3, g3, k3,    \
                              w0, w1, w2, cp, sb, ds, oid)                    \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      hybrid_spki_der_decoder_functions, ds " SPKI DER decoder" },           \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      hybrid_pkcs8_der_decoder_functions, ds " PKCS8 DER decoder" },
#endif

#ifdef HYBRID_COMPOSITE
# define COMPOSITE_DEC_REG(cf, nm, ...)                                       \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      composite_spki_der_decoder_functions, "composite SPKI DER decoder" },  \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      composite_pkcs8_der_decoder_functions, "composite PKCS8 DER decoder" },
# define COMPOSITE_KEM_DEC_REG(cf, nm, ...)                                   \
    { nm, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",        \
      composite_kem_spki_der_decoder_functions,                              \
      "composite ML-KEM SPKI DER decoder" },                                 \
    { nm, "provider=hybrid,input=der,structure=PrivateKeyInfo",              \
      composite_kem_pkcs8_der_decoder_functions,                             \
      "composite ML-KEM PKCS8 DER decoder" },
#endif
static const OSSL_ALGORITHM hybrid_decoders[] = {
    HYBRID_SIG_LIST(HYBRID_SIG_DEC_REG)
#ifdef HYBRID_KEM_ENCODERS
    HYBRID_KEM_LIST(HYBRID_KEM_DEC_REG, HYBRID_KEM_DEC_REG_3)
#else
    /* X-Wing's own key files (see the encoders above). */
    { HYBRID_XWING_NAME, "provider=hybrid,input=der,structure=SubjectPublicKeyInfo",
      hybrid_spki_der_decoder_functions, HYBRID_XWING_DESC " SPKI DER decoder" },
    { HYBRID_XWING_NAME, "provider=hybrid,input=der,structure=PrivateKeyInfo",
      hybrid_pkcs8_der_decoder_functions, HYBRID_XWING_DESC " PKCS8 DER decoder" },
#endif
#ifdef HYBRID_COMPOSITE
    COMPOSITE_SIG_LIST(COMPOSITE_DEC_REG)
    COMPOSITE_KEM_LIST(COMPOSITE_KEM_DEC_REG)
#endif
    { NULL, NULL, NULL, NULL }
};
#ifdef HYBRID_COMPOSITE
# undef COMPOSITE_DEC_REG
# undef COMPOSITE_KEM_DEC_REG
#endif
#undef HYBRID_SIG_DEC_REG
#ifdef HYBRID_KEM_ENCODERS
# undef HYBRID_KEM_DEC_REG
# undef HYBRID_KEM_DEC_REG_3
#endif

/*
 * Concurrency model
 * -----------------
 * This provider keeps NO shared mutable runtime state, so its operational paths
 * take no locks:
 *
 *   - The cede-to-default runtime tables (the withdrawn-name list and the
 *     filtered query tables) are PER-PROVCTX (in HYBRID_PROV_CTX): built once
 *     during OSSL_provider_init, before *provctx is handed back, and immutable
 *     until teardown (which the core runs only once the instance is no longer
 *     queryable). No reader/writer window ever overlaps, so hybrid_query and
 *     hybrid_is_ceded read them lock-free, and one instance's load/unload never
 *     touches another's tables. The cede decision is re-evaluated per init (per
 *     libctx + lever). The probe that computes it calls out of the provider (EVP
 *     fetches, capability callbacks) into a stack-local set, holding no lock and
 *     writing only to per-provctx memory no other thread can yet see.
 *
 *   - Component sizes are compile-time constants (hybrid_kem_sizes[] /
 *     hybrid_sig_sizes[]) copied into each key at construction, so there is no
 *     lazily-computed, shared size cache to synchronize.
 *
 * Everything else per key/context is either immutable after construction or
 * owned by a single operation. See test/hybrid_threads_test.c.
 */

/*
 * Cede-to-default (see HYBRID_CONF_CEDE_TO_DEFAULT). Mirrors oqsprovider's
 * rt_disabled_algs idiom: a small list of withdrawn algorithm names drives
 * everything. hybrid_query returns filtered copies of the static tables and the
 * capability advertisers consult hybrid_is_ceded(); both keep the provider from
 * offering what the default provider already does.
 *
 * The list and the filtered tables live in HYBRID_PROV_CTX — per instance, not
 * global — computed at init and immutable thereafter (see the locking-discipline
 * comment above). A withdrawal set (HYBRID_CEDE_SET) is first built on the stack
 * by the probing phase, which calls out into EVP and capability callbacks and so
 * must touch no shared state; the result is then copied into the provctx.
 */
#ifdef HYBRID_COMPOSITE
# define HYBRID_COMPOSITE_CEDE_EXTRA + COMPOSITE_SIG_ALG_COUNT + COMPOSITE_KEM_ALG_COUNT
#else
# define HYBRID_COMPOSITE_CEDE_EXTRA
#endif
#define HYBRID_CEDE_MAX (HYBRID_KEM_ALG_COUNT + HYBRID_SIG_ALG_COUNT             \
        HYBRID_COMPOSITE_CEDE_EXTRA)

typedef struct {
    const char *names[HYBRID_CEDE_MAX];
    size_t n;
} HYBRID_CEDE_SET;

static int cede_set_has(const HYBRID_CEDE_SET *set, const char *name)
{
    size_t i;

    if (name != NULL)
        for (i = 0; i < set->n; i++)
            if (strcmp(set->names[i], name) == 0)
                return 1;
    return 0;
}

/* Record `name` (a static-lifetime master-table pointer) as ceded, if new.
 * `names` is sized to hold every algorithm, so this never overflows. */
static void cede_set_add(HYBRID_CEDE_SET *set, const char *name)
{
    if (name != NULL && !cede_set_has(set, name))
        set->names[set->n++] = name;
}

int hybrid_is_ceded(void *provctx, const char *name)
{
    HYBRID_PROV_CTX *ctx = provctx;
    size_t i;

    if (ctx != NULL && name != NULL)
        for (i = 0; i < ctx->n_ceded; i++)
            if (strcmp(ctx->ceded[i], name) == 0)
                return 1;
    return 0;
}

/* OSSL_PROVIDER_do_all callback: capture the loaded "default" provider, if any.
 * Returns 0 to stop the walk once found. */
static int hybrid_find_default_cb(OSSL_PROVIDER *prov, void *arg)
{
    const char *nm = OSSL_PROVIDER_get0_name(prov);

    if (nm != NULL && strcmp(nm, "default") == 0) {
        *(OSSL_PROVIDER **)arg = prov;
        return 0;
    }
    return 1;
}

/* Cede any KEM the default provider advertises as a TLS group under the same
 * name or code point (OSSL_PROVIDER_get_capabilities callback; arg is the set). */
static int hybrid_cede_group_cb(const OSSL_PARAM params[], void *arg)
{
    HYBRID_CEDE_SET *set = arg;
    const OSSL_PARAM *p;
    unsigned int id = 0;
    const char *nm = NULL;
    size_t i;

    if ((p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ID)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &id);
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        nm = p->data;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if ((id != 0 && (unsigned int)hybrid_kem_table[i].tls_codepoint == id)
                || (nm != NULL
                    && strcmp(nm, hybrid_kem_table[i].hybrid_name) == 0))
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
    return 1;
}

/* Cede any hybrid/composite signature the default provider advertises as a TLS
 * sigalg under the same name, code point or OID (arg is the set).
 *
 * The TLS-SIGALG capability params are 3.2+ (see hybrid_caps.c); the whole
 * callback — and its registration below — is compiled out on 3.0/3.1, where the
 * default provider advertises no TLS sigalgs and the KEM-only build must link. */
#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT
static int hybrid_cede_sigalg_cb(const OSSL_PARAM params[], void *arg)
{
    HYBRID_CEDE_SET *set = arg;
    const OSSL_PARAM *p;
    unsigned int cp = 0;
    const char *nm = NULL, *oid = NULL;
    size_t i;

    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT)) != NULL)
        (void)OSSL_PARAM_get_uint(p, &cp);
    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_NAME)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        nm = p->data;
    if ((p = OSSL_PARAM_locate_const(params,
            OSSL_CAPABILITY_TLS_SIGALG_OID)) != NULL
            && p->data_type == OSSL_PARAM_UTF8_STRING)
        oid = p->data;

    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];

        if ((cp != 0 && (unsigned int)r->tls_codepoint == cp)
                || (nm != NULL && strcmp(nm, r->hybrid_name) == 0)
                || (oid != NULL && r->oid != NULL && strcmp(oid, r->oid) == 0))
            cede_set_add(set, r->hybrid_name);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_SIG_INFO *r = &composite_sig_table[i];

        if ((cp != 0 && (unsigned int)r->tls_codepoint == cp)
                || (nm != NULL && strcmp(nm, r->name) == 0)
                || (oid != NULL && r->oid != NULL && strcmp(oid, r->oid) == 0))
            cede_set_add(set, r->name);
    }
#endif
    return 1;
}
#endif /* OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT */

/* Cede every algorithm the default provider resolves by a direct fetch (KEM by
 * name; signature by name, else by OID) — catching those it serves without a
 * TLS capability (e.g. a KEM with no group, or a certificate-only signature). */
static void hybrid_cede_by_fetch(OSSL_LIB_CTX *libctx, HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++) {
        EVP_KEM *k = EVP_KEM_fetch(libctx, hybrid_kem_table[i].hybrid_name,
                                   "provider=default");

        if (k != NULL)
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
        EVP_KEM_free(k);
    }
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++) {
        const HYBRID_SIG_INFO *r = &hybrid_sig_table[i];
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(libctx, r->hybrid_name,
                                               "provider=default");

        if (s == NULL && r->oid != NULL)
            s = EVP_SIGNATURE_fetch(libctx, r->oid, "provider=default");
        if (s != NULL)
            cede_set_add(set, r->hybrid_name);
        EVP_SIGNATURE_free(s);
    }
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++) {
        const COMPOSITE_SIG_INFO *r = &composite_sig_table[i];
        EVP_SIGNATURE *s = EVP_SIGNATURE_fetch(libctx, r->name,
                                               "provider=default");

        if (s == NULL && r->oid != NULL)
            s = EVP_SIGNATURE_fetch(libctx, r->oid, "provider=default");
        if (s != NULL)
            cede_set_add(set, r->name);
        EVP_SIGNATURE_free(s);
    }
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++) {
        const COMPOSITE_KEM_INFO *r = &composite_kem_table[i];
        EVP_KEM *k = EVP_KEM_fetch(libctx, r->name, "provider=default");

        if (k == NULL && r->oid != NULL)
            k = EVP_KEM_fetch(libctx, r->oid, "provider=default");
        if (k != NULL)
            cede_set_add(set, r->name);
        EVP_KEM_free(k);
    }
#endif
}

/* Heap copy of `src` minus every entry in the withdrawal set (names are single,
 * non-aliased tokens in our tables, so strcmp is exact). NULL on OOM. */
static OSSL_ALGORITHM *hybrid_filter_algs(const HYBRID_CEDE_SET *set,
                                          const OSSL_ALGORITHM *src)
{
    size_t count = 0, i, j = 0;
    OSSL_ALGORITHM *out;

    while (src[count].algorithm_names != NULL)
        count++;
    if ((out = OPENSSL_malloc((count + 1) * sizeof(*out))) == NULL)
        return NULL;
    for (i = 0; i < count; i++)
        if (!cede_set_has(set, src[i].algorithm_names))
            out[j++] = src[i];
    out[j] = src[count];   /* the {NULL,...} terminator */
    return out;
}

#ifdef HYBRID_COMPOSITE
/*
 * Withdraw the composite algorithms that require the 3.5 ML-DSA/ML-KEM seed API.
 * The standardized composite tiers serialize the PQ private key AS its seed
 * (draft mandate), which needs OpenSSL 3.5; below that the seed API is absent, so
 * on <3.5 mark every standardized composite signature and every standardized
 * composite ML-KEM (both seed-based, tier STANDARD) as ceded. That leaves the
 * experimental tiers — which serialize the raw private key (present since 3.0) —
 * advertised. A no-op on >=3.5 (every row servable). Independent of cede-to-default: these
 * are withdrawn because we cannot honor them, not because the default provider
 * serves them.
 */
static void hybrid_withdraw_seedless_composites(HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (!COMPOSITE_SIG_ROW_SERVABLE(&composite_sig_table[i]))
            cede_set_add(set, composite_sig_table[i].name);
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (!COMPOSITE_KEM_ROW_SERVABLE(&composite_kem_table[i]))
            cede_set_add(set, composite_kem_table[i].name);
}
#endif /* HYBRID_COMPOSITE */

/*
 * Withdraw the seeded hybrid KEMs (the CFRG framework instances, hybrid_kem_cfrg[])
 * below 3.5: their private key is the
 * seed, and no ML-KEM there imports one (OPENSSL_SEED_API_AVAILABLE). Withdraws
 * nothing on >=3.5 (HYBRID_KEM_ROW_SERVABLE). Like the seed-less composites,
 * withdrawn because we cannot honor them, independent of cede-to-default.
 */
static void hybrid_withdraw_seedless_kems(HYBRID_CEDE_SET *set)
{
    size_t i;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (!HYBRID_KEM_ROW_SERVABLE(i))
            cede_set_add(set, hybrid_kem_table[i].hybrid_name);
}

/*
 * Compute the withdrawal set for this init into `set`, on the stack. Two
 * independent sources:
 *   1. seed-keyed algorithms — always withdrawn below 3.5 (we cannot honor
 *      them): X-Wing and the standardized composites;
 *   2. cede-to-default — when `cede`, withdraw everything the default provider
 *      already serves in `libctx`, matched by any shared identifier (name, TLS
 *      code point or OID), tracking whatever it offers now (the hybrid KEM
 *      groups) or later (e.g. native composite signatures).
 * Touches NO shared state and holds NO lock: the fetches and capability queries
 * here are calls out of the provider (and could re-enter it), so they must run
 * lock-free. Runs at init, before this provider is active in the store, so they
 * cannot recurse into hybrid_query.
 */
static void hybrid_probe_cede(OSSL_LIB_CTX *libctx, int cede,
                              HYBRID_CEDE_SET *set)
{
    set->n = 0;

    hybrid_withdraw_seedless_kems(set);
#ifdef HYBRID_COMPOSITE
    hybrid_withdraw_seedless_composites(set);
#endif

    if (cede) {
        OSSL_PROVIDER *def = NULL;

        OSSL_PROVIDER_do_all(libctx, hybrid_find_default_cb, &def);
        if (def != NULL) {
            /* Probing pushes "unable to fetch" errors for absent identifiers; a
             * miss is the expected case, so keep them off the error stack. */
            ERR_set_mark();
            hybrid_cede_by_fetch(libctx, set);
            (void)OSSL_PROVIDER_get_capabilities(def, "TLS-GROUP",
                                                 hybrid_cede_group_cb, set);
#ifdef OSSL_CAPABILITY_TLS_SIGALG_CODE_POINT
            (void)OSSL_PROVIDER_get_capabilities(def, "TLS-SIGALG",
                                                 hybrid_cede_sigalg_cb, set);
#endif
            ERR_pop_to_mark();
        }
    }
}

/*
 * Compute this instance's withdrawal set and, if non-empty, build its
 * per-provctx cede tables. Probing runs lock-free (it calls out of the provider)
 * into a stack-local set; the results are then written into `ctx`, which no
 * other thread can observe until init returns. Runs once per init, so the cede
 * decision is re-evaluated per libctx + lever. Returns 0 only on allocation
 * failure; the caller's error path (hybrid_teardown) frees any partial state.
 */
static int hybrid_apply_cede(HYBRID_PROV_CTX *ctx, int cede)
{
    HYBRID_CEDE_SET set;
    size_t i;

    hybrid_probe_cede(ctx->libctx, cede, &set);
    if (set.n == 0)
        return 1;               /* nothing withdrawn: serve the static tables */

    ctx->ceded = OPENSSL_malloc(set.n * sizeof(*ctx->ceded));
    if (ctx->ceded == NULL)
        return 0;
    for (i = 0; i < set.n; i++)
        ctx->ceded[i] = set.names[i];
    ctx->n_ceded = set.n;

    ctx->keymgmts_rt = hybrid_filter_algs(&set, hybrid_keymgmts);
    ctx->kems_rt = hybrid_filter_algs(&set, hybrid_kems);
    ctx->signatures_rt = hybrid_filter_algs(&set, hybrid_signatures);
    ctx->encoders_rt = hybrid_filter_algs(&set, hybrid_encoders);
    ctx->decoders_rt = hybrid_filter_algs(&set, hybrid_decoders);
    if (ctx->keymgmts_rt == NULL || ctx->kems_rt == NULL
            || ctx->signatures_rt == NULL || ctx->encoders_rt == NULL
            || ctx->decoders_rt == NULL)
        return 0;
    ctx->filter_enabled = 1;
    return 1;
}

/*
 * cnf-declared hybrid KEMs ("define-kem"; issue #112, Approach A, Task 1).
 *
 * G3 collision rejection: the universe a declared name (and its bare
 * component names) must avoid is the static master tables PLUS whatever the
 * default provider resolves right now — NEVER the post-hybrid_filter_algs
 * (post-cede) advertised list. A name cede-to-default withdrew from this
 * provider's own advertisement is still reserved: withdrawal frees nothing.
 * (local research FALSIFICATION.md G3; probes/g3_collision_probe.c)
 */
static int hybrid_define_name_collides(OSSL_LIB_CTX *libctx, const char *name)
{
    size_t i;
    OSSL_PROVIDER *def = NULL;
    EVP_KEM *k;
    EVP_KEYMGMT *km;
    int collide;

    for (i = 0; i < HYBRID_KEM_ALG_COUNT; i++)
        if (strcmp(name, hybrid_kem_table[i].hybrid_name) == 0)
            return 1;
    for (i = 0; i < HYBRID_SIG_ALG_COUNT; i++)
        if (strcmp(name, hybrid_sig_table[i].hybrid_name) == 0)
            return 1;
#ifdef HYBRID_COMPOSITE
    for (i = 0; i < COMPOSITE_SIG_ALG_COUNT; i++)
        if (strcmp(name, composite_sig_table[i].name) == 0)
            return 1;
    for (i = 0; i < COMPOSITE_KEM_ALG_COUNT; i++)
        if (strcmp(name, composite_kem_table[i].name) == 0)
            return 1;
#endif

    /*
     * The default-served half of G3 can only be verified while "default" is
     * actually loaded in this libctx (same existence check as
     * hybrid_probe_cede's OSSL_PROVIDER_do_all/hybrid_find_default_cb): a
     * fetch against an absent "provider=default" always misses, which would
     * silently narrow the collision universe to "static tables only" and let
     * a bare default-served name (e.g. MLKEM768, X25519) through. Fail
     * closed instead: treat "cannot verify" as "collides".
     */
    OSSL_PROVIDER_do_all(libctx, hybrid_find_default_cb, &def);
    if (def == NULL) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "%s: \"%s\": the default provider is not loaded in "
                       "this library context, so the default-served half of "
                       "the collision check cannot be verified — refusing "
                       "to declare experimental hybrids", HYBRID_CONF_DEFINE_KEM,
                       name);
        return 1;
    }

    /* Probing pushes "unable to fetch" errors for the (expected) miss case;
     * keep them off the error stack, same discipline as hybrid_probe_cede. */
    ERR_set_mark();
    k = EVP_KEM_fetch(libctx, name, "provider=default");
    km = EVP_KEYMGMT_fetch(libctx, name, "provider=default");
    collide = (k != NULL || km != NULL);
    EVP_KEM_free(k);
    EVP_KEYMGMT_free(km);
    ERR_pop_to_mark();
    return collide;
}

/* G2: discover a component's sizes the same way test/hybrid_sizes_test.c's
 * disc_kem does — live keygen/encapsulate/derive, no static-table lookup —
 * so a cnf-declared hybrid needs no size fields of its own. 1 on success. */
static int hybrid_define_disc_comp(OSSL_LIB_CTX *libctx, const char *propq,
                                   const HYBRID_KEM_COMPONENT *comp,
                                   HYBRID_COMP_SIZES *out)
{
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *tmp = NULL, *eph = NULL;
    EVP_PKEY_CTX *op = NULL;
    int ret = 0;

    memset(out, 0, sizeof(*out));
    if ((kctx = EVP_PKEY_CTX_new_from_name(libctx, comp->name, propq)) == NULL
            || EVP_PKEY_keygen_init(kctx) <= 0)
        goto end;
    if (comp->group != NULL) {
        OSSL_PARAM p[2];

        p[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                (char *)comp->group, 0);
        p[1] = OSSL_PARAM_construct_end();
        if (EVP_PKEY_CTX_set_params(kctx, p) <= 0)
            goto end;
    }
    if (EVP_PKEY_keygen(kctx, &tmp) <= 0)
        goto end;
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PUB_KEY, NULL, 0,
                                        &out->pub) <= 0)
        goto end;
    if (EVP_PKEY_get_octet_string_param(tmp, OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0,
                                        &out->prv) <= 0) {
        int bits = EVP_PKEY_get_bits(tmp);

        ERR_clear_error();
        if (bits <= 0)
            goto end;
        out->prv = (size_t)(bits + 7) / 8;
    }
    if (comp->is_kem) {
        op = EVP_PKEY_CTX_new_from_pkey(libctx, tmp, propq);
        if (op == NULL || EVP_PKEY_encapsulate_init(op, NULL) <= 0
                || EVP_PKEY_encapsulate(op, NULL, &out->ct, NULL, &out->ss) <= 0)
            goto end;
    } else {
        out->ct = out->pub;
        op = EVP_PKEY_CTX_new_from_pkey(libctx, tmp, propq);
        if (op == NULL || EVP_PKEY_keygen_init(op) <= 0
                || EVP_PKEY_keygen(op, &eph) <= 0)
            goto end;
        EVP_PKEY_CTX_free(op);
        op = EVP_PKEY_CTX_new_from_pkey(libctx, eph, propq);
        if (op == NULL || EVP_PKEY_derive_init(op) <= 0
                || EVP_PKEY_derive_set_peer(op, tmp) <= 0
                || EVP_PKEY_derive(op, NULL, &out->ss) <= 0)
            goto end;
    }
    ret = 1;
end:
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_free(eph);
    EVP_PKEY_free(tmp);
    EVP_PKEY_CTX_free(kctx);
    return ret;
}

static void hybrid_kem_define_free(HYBRID_KEM_DEFINE *d)
{
    unsigned i;

    if (d == NULL)
        return;
    OPENSSL_free((char *)d->info.hybrid_name);
    for (i = 0; i < d->info.n_comp; i++) {
        OPENSSL_free((char *)d->info.component[i].name);
        OPENSSL_free((char *)d->info.component[i].group);
    }
    OPENSSL_free(d);
}

/* One "<name>.<key>" cnf lookup via the core param-get callback; *val is
 * OPENSSL_strdup'd (caller frees) or left NULL if the key is absent. 0 only
 * on allocation failure. */
static int hybrid_define_get_str(OSSL_FUNC_core_get_params_fn *c_get_params,
                                 const OSSL_CORE_HANDLE *handle,
                                 const char *name, const char *key,
                                 char **val)
{
    char keybuf[256];
    char *raw = NULL;
    OSSL_PARAM params[2];
    int n;

    *val = NULL;
    n = snprintf(keybuf, sizeof(keybuf), "%s.%s", name, key);
    if (n < 0 || (size_t)n >= sizeof(keybuf))
        return 1;   /* name too long to form a key: treat as absent */
    params[0] = OSSL_PARAM_construct_utf8_ptr(keybuf, &raw, 0);
    params[1] = OSSL_PARAM_construct_end();
    if (!c_get_params(handle, params) || raw == NULL)
        return 1;
    *val = OPENSSL_strdup(raw);
    return *val != NULL;
}

/*
 * Parse, validate (G3) and discover sizes for (G2) one "define-kem" entry
 * `name`. Builds a heap HYBRID_KEM_DEFINE. Fails closed: any missing/unknown
 * required key, a collision, or an unresolvable component aborts the whole
 * provider init (via the caller), naming the problem in the error stack.
 * Never appends to OSSL_ALGORITHM (Task 2); never touches HYBRID_KEM_LIST.
 */
static HYBRID_KEM_DEFINE *
hybrid_parse_one_define_kem(OSSL_LIB_CTX *libctx,
                            OSSL_FUNC_core_get_params_fn *c_get_params,
                            const OSSL_CORE_HANDLE *handle,
                            const char *name, const char *comp_propq[2])
{
    static const struct { const char *key; int slot; } alg_keys[2] = {
        { HYBRID_CONF_DEFINE_ALG1, 0 }, { HYBRID_CONF_DEFINE_ALG2, 1 }
    };
    HYBRID_KEM_DEFINE *d = NULL;
    char *alg[2] = { NULL, NULL };
    char *is_kem_s[2] = { NULL, NULL };
    char *propq[2] = { NULL, NULL };
    char *combiner = NULL;
    int i;

    if (hybrid_define_name_collides(libctx, name)) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "%s: \"%s\" collides with a standardized or "
                       "default-served identifier", HYBRID_CONF_DEFINE_KEM,
                       name);
        return NULL;
    }

    if (!hybrid_define_get_str(c_get_params, handle, name,
                               HYBRID_CONF_DEFINE_COMBINER, &combiner)
            || combiner == NULL
            || strcmp(combiner, HYBRID_DEFINE_COMBINER_CONCAT) != 0) {
        ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                       "%s.%s: must be \"%s\" (got %s)", name,
                       HYBRID_CONF_DEFINE_COMBINER,
                       HYBRID_DEFINE_COMBINER_CONCAT,
                       combiner != NULL ? combiner : "(missing)");
        OPENSSL_free(combiner);
        return NULL;
    }
    OPENSSL_free(combiner);

    for (i = 0; i < 2; i++) {
        if (!hybrid_define_get_str(c_get_params, handle, name,
                                   alg_keys[i].key, &alg[i])
                || alg[i] == NULL) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s.%s: missing", name, alg_keys[i].key);
            goto err;
        }
        if (*alg[i] == '\0') {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s.%s: empty", name, alg_keys[i].key);
            goto err;
        }
        if (!hybrid_define_get_str(c_get_params, handle, name,
                                   i == 0 ? HYBRID_CONF_DEFINE_ALG1_IS_KEM
                                          : HYBRID_CONF_DEFINE_ALG2_IS_KEM,
                                   &is_kem_s[i])
                || is_kem_s[i] == NULL) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s.%s: missing", name,
                           i == 0 ? HYBRID_CONF_DEFINE_ALG1_IS_KEM
                                  : HYBRID_CONF_DEFINE_ALG2_IS_KEM);
            goto err;
        }
        /* Component routing: this declaration's own alg<n>-propquery if set,
         * else fall back to the provider-wide alg<n>-propquery already read
         * for the static table (HYBRID_CONF_ALGN_PROPQUERY) — no separate
         * classic-/pq-propquery key (FALSIFICATION.md F2). */
        if (!hybrid_define_get_str(c_get_params, handle, name,
                                   i == 0 ? HYBRID_CONF_DEFINE_ALG1_PROPQ
                                          : HYBRID_CONF_DEFINE_ALG2_PROPQ,
                                   &propq[i]))
            goto err;
    }

    if ((d = OPENSSL_zalloc(sizeof(*d))) == NULL)
        goto err;
    if ((d->info.hybrid_name = OPENSSL_strdup(name)) == NULL)
        goto err;
    d->info.n_comp = 2;
    d->info.wire[0] = 0;
    d->info.wire[1] = 1;
    d->info.oid = NULL;
    d->info.tls_codepoint = 0;
    for (i = 0; i < 2; i++) {
        HYBRID_KEM_COMPONENT *c = &d->info.component[i];

        if ((c->name = OPENSSL_strdup(alg[i])) == NULL)
            goto err;
        c->group = NULL;        /* MVP: no EC-group component (role-neutral) */
        {
            int is_kem_v = hybrid_parse_bool(is_kem_s[i], -1);

            if (is_kem_v != 0 && is_kem_v != 1) {
                ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                               "%s.%s: must be a recognized boolean "
                               "(got \"%s\")", name,
                               i == 0 ? HYBRID_CONF_DEFINE_ALG1_IS_KEM
                                      : HYBRID_CONF_DEFINE_ALG2_IS_KEM,
                               is_kem_s[i]);
                goto err;
            }
            c->is_kem = is_kem_v == 1;
        }
        if (!hybrid_define_disc_comp(libctx,
                                     propq[i] != NULL ? propq[i]
                                                       : comp_propq[i],
                                     c, &d->sizes.comp[i])) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s.%s: component \"%s\" does not resolve "
                           "(keygen/encapsulate probe failed)", name,
                           alg_keys[i].key, alg[i]);
            goto err;
        }
    }

    for (i = 0; i < 2; i++) {
        OPENSSL_free(alg[i]);
        OPENSSL_free(is_kem_s[i]);
        OPENSSL_free(propq[i]);
    }
    return d;

err:
    for (i = 0; i < 2; i++) {
        OPENSSL_free(alg[i]);
        OPENSSL_free(is_kem_s[i]);
        OPENSSL_free(propq[i]);
    }
    hybrid_kem_define_free(d);
    return NULL;
}

/*
 * Parse every "define-kem" declaration (comma/space-separated names, same
 * tokenizing as HYBRID_CONF_COMPONENT_PROVIDERS) into ctx->defined_kems. A
 * no-op (returns 1, ctx unchanged) when the key is absent. Fails closed: any
 * one bad declaration fails provider init entirely (ctx->defined_kems/
 * n_defined_kems are left however far parsing got; the caller's error path
 * frees them via hybrid_teardown). `comp_propq` is ctx->comp_propq (the
 * already-parsed provider-wide alg1-/alg2-propquery), the fallback when a
 * declaration sets no propquery of its own.
 */
static int hybrid_apply_define_kem(HYBRID_PROV_CTX *ctx,
                                   OSSL_FUNC_core_get_params_fn *c_get_params,
                                   const OSSL_CORE_HANDLE *handle,
                                   const char *define_kem,
                                   const char *comp_propq[2])
{
    char *list, *tok, *save = NULL;
    HYBRID_KEM_DEFINE **arr;

    if (define_kem == NULL || *define_kem == '\0')
        return 1;
    if ((list = OPENSSL_strdup(define_kem)) == NULL)
        return 0;
    for (tok = strtok_r(list, " \t,", &save); tok != NULL;
         tok = strtok_r(NULL, " \t,", &save)) {
        HYBRID_KEM_DEFINE *d;
        size_t j;

        if (ctx->n_defined_kems >= HYBRID_MAX_DEFINE_KEM) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s: more than %d declarations",
                           HYBRID_CONF_DEFINE_KEM, HYBRID_MAX_DEFINE_KEM);
            OPENSSL_free(list);
            return 0;
        }
        for (j = 0; j < ctx->n_defined_kems; j++)
            if (strcmp(ctx->defined_kems[j]->info.hybrid_name, tok) == 0) {
                ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                               "%s: \"%s\" declared more than once", tok,
                               HYBRID_CONF_DEFINE_KEM);
                OPENSSL_free(list);
                return 0;
            }
        if (hybrid_define_name_collides(ctx->libctx, tok)) {
            ERR_raise_data(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT,
                           "%s: \"%s\" collides with a standardized or "
                           "default-served identifier", HYBRID_CONF_DEFINE_KEM,
                           tok);
            OPENSSL_free(list);
            return 0;
        }
        if ((d = hybrid_parse_one_define_kem(ctx->libctx, c_get_params, handle,
                                             tok, comp_propq)) == NULL) {
            OPENSSL_free(list);
            return 0;
        }
        arr = OPENSSL_realloc(ctx->defined_kems,
                              (ctx->n_defined_kems + 1) * sizeof(*arr));
        if (arr == NULL) {
            hybrid_kem_define_free(d);
            OPENSSL_free(list);
            return 0;
        }
        ctx->defined_kems = arr;
        ctx->defined_kems[ctx->n_defined_kems++] = d;
    }
    OPENSSL_free(list);
    return 1;
}

/*
 * G1 advertise (issue #112 Task 2): append each ctx->defined_kems[i] to a heap
 * copy of `base` (the keymgmt or KEM table this instance already serves —
 * cede-filtered or static, whichever hybrid_apply_cede chose) under its own
 * name, with the matching per-slot keymgmt dispatch table (kmgmt_dispatch[i])
 * or the shared hybrid_kem_functions (kem op table). One row per entry; NULL
 * on OOM (caller fails init, same discipline as hybrid_filter_algs/_apply_cede).
 *
 * kmgmt_dispatch may be NULL (building the KEM op table): every defined KEM
 * then shares the ONE static hybrid_kem_functions table, since encaps/decaps
 * read only key->info/key->sizes (set by hybrid_key_new_defined), never a
 * compile-time variant index — unlike keymgmt's new/gen_init, which do need a
 * per-row table (see the comment on hybrid_defined_kem_kmgmt_functions in
 * hybrid_prov.h).
 */
static OSSL_ALGORITHM *
hybrid_append_defined_algs(const OSSL_ALGORITHM *base,
                           HYBRID_KEM_DEFINE **defined_kems,
                           size_t n_defined_kems,
                           const OSSL_DISPATCH *const *kmgmt_dispatch,
                           const OSSL_DISPATCH *kem_dispatch)
{
    size_t base_count = 0, i;
    OSSL_ALGORITHM *out;

    while (base[base_count].algorithm_names != NULL)
        base_count++;
    out = OPENSSL_malloc((base_count + n_defined_kems + 1) * sizeof(*out));
    if (out == NULL)
        return NULL;
    memcpy(out, base, base_count * sizeof(*out));
    for (i = 0; i < n_defined_kems; i++) {
        out[base_count + i].algorithm_names = defined_kems[i]->info.hybrid_name;
        out[base_count + i].property_definition = "provider=hybrid";
        out[base_count + i].implementation =
            kmgmt_dispatch != NULL ? kmgmt_dispatch[i] : kem_dispatch;
        out[base_count + i].algorithm_description =
            "cnf-declared experimental hybrid KEM (concat)";
    }
    out[base_count + n_defined_kems].algorithm_names = NULL;
    out[base_count + n_defined_kems].property_definition = NULL;
    out[base_count + n_defined_kems].implementation = NULL;
    out[base_count + n_defined_kems].algorithm_description = NULL;
    return out;
}

/*
 * Build ctx->keymgmts_with_defines / kems_with_defines once n_defined_kems
 * and the cede tables are both final (run after hybrid_apply_cede, so this
 * never second-guesses cede's own choice of base table). No-op (returns 1,
 * leaves both NULL) when nothing was defined: hybrid_query then serves the
 * pre-Task-2 base tables completely unchanged, so a config with no
 * "define-kem" is byte-for-byte the Task 1 behaviour. Defined names are new
 * to this instance (never in the static tables, so never in `ceded` either —
 * hybrid_define_name_collides already refuses any name the default provider
 * resolves now, independent of cede-to-default), so they are unconditionally
 * advertised here regardless of the cede-to-default lever.
 */
static int hybrid_build_defined_algs(HYBRID_PROV_CTX *ctx)
{
    const OSSL_ALGORITHM *keymgmt_base, *kem_base;

    if (ctx->n_defined_kems == 0)
        return 1;
    if (ctx->n_defined_kems > HYBRID_MAX_DEFINE_KEM)
        return 0;   /* unreachable: hybrid_apply_define_kem already bounds this */

    keymgmt_base = ctx->filter_enabled ? ctx->keymgmts_rt : hybrid_keymgmts;
    kem_base = ctx->filter_enabled ? ctx->kems_rt : hybrid_kems;

    ctx->keymgmts_with_defines =
        hybrid_append_defined_algs(keymgmt_base, ctx->defined_kems,
                                   ctx->n_defined_kems,
                                   hybrid_defined_kem_kmgmt_functions, NULL);
    ctx->kems_with_defines =
        hybrid_append_defined_algs(kem_base, ctx->defined_kems,
                                   ctx->n_defined_kems, NULL,
                                   hybrid_kem_functions);
    return ctx->keymgmts_with_defines != NULL && ctx->kems_with_defines != NULL;
}

/*
 * Return the algorithm table for an operation. The tables are fully populated
 * before this can ever run: the static tables are compile-time constants and the
 * per-provctx filtered tables are built by hybrid_apply_cede() during
 * OSSL_provider_init, BEFORE *provctx is handed back — so the core cannot consult
 * this callback until the answer is complete. We therefore never return an
 * empty/partial result that OpenSSL would cache and thereby disable us for the
 * process (issue #47), and it is safe to leave *no_cache = 0 (let the core cache
 * the fetch — the narrow, legitimate opposite of the blanket no_cache tax
 * discussed in the performance write-up).
 */
static const OSSL_ALGORITHM *
hybrid_query(void *provctx, int operation_id, int *no_cache)
{
    HYBRID_PROV_CTX *ctx = provctx;
    int filtered = (ctx != NULL && ctx->filter_enabled);
    int has_defines = (ctx != NULL && ctx->n_defined_kems > 0);

    if (no_cache != NULL)
        *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_KEYMGMT:
        if (has_defines)
            return ctx->keymgmts_with_defines;
        return filtered ? ctx->keymgmts_rt : hybrid_keymgmts;
    case OSSL_OP_KEM:
        if (has_defines)
            return ctx->kems_with_defines;
        return filtered ? ctx->kems_rt : hybrid_kems;
    case OSSL_OP_SIGNATURE:
        return filtered ? ctx->signatures_rt : hybrid_signatures;
    case OSSL_OP_ENCODER:
        return filtered ? ctx->encoders_rt : hybrid_encoders;
    case OSSL_OP_DECODER:
        return filtered ? ctx->decoders_rt : hybrid_decoders;
    default:
        return NULL;
    }
}

/* --- Provider dispatch table --- */

static const OSSL_DISPATCH hybrid_dispatch_table[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))hybrid_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
      (void (*)(void))hybrid_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))hybrid_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))hybrid_query },
    { OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
      (void (*)(void))hybrid_get_capabilities },
    { 0, NULL }
};

/* --- Provider entry point --- */

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    HYBRID_PROV_CTX *ctx;
    OSSL_FUNC_core_get_libctx_fn *c_get_libctx = NULL;
    OSSL_FUNC_core_get_params_fn *c_get_params = NULL;
    OSSL_FUNC_core_obj_create_fn *c_obj_create = NULL;
    OSSL_FUNC_core_obj_add_sigid_fn *c_obj_add_sigid = NULL;
    OSSL_FUNC_BIO_write_ex_fn *bio_write_ex = NULL;
    OSSL_FUNC_BIO_read_ex_fn *bio_read_ex = NULL;
    int cede_to_default;
    char *log_conf = NULL;      /* "log" config key; core-owned, valid here */

    if (!HYBRID_ARG(in) || !HYBRID_ARG(out) || !HYBRID_ARG(provctx))
        return 0;
    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_GET_LIBCTX:
            c_get_libctx = OSSL_FUNC_core_get_libctx(in);
            break;
        case OSSL_FUNC_CORE_GET_PARAMS:
            c_get_params = OSSL_FUNC_core_get_params(in);
            break;
        case OSSL_FUNC_CORE_OBJ_CREATE:
            c_obj_create = OSSL_FUNC_core_obj_create(in);
            break;
        case OSSL_FUNC_CORE_OBJ_ADD_SIGID:
            c_obj_add_sigid = OSSL_FUNC_core_obj_add_sigid(in);
            break;
        case OSSL_FUNC_BIO_WRITE_EX:
            bio_write_ex = OSSL_FUNC_BIO_write_ex(in);
            break;
        case OSSL_FUNC_BIO_READ_EX:
            bio_read_ex = OSSL_FUNC_BIO_read_ex(in);
            break;
        default:
            break;
        }
    }

    if (c_get_libctx == NULL)
        return 0;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return 0;

    ctx->handle = handle;
    ctx->libctx = (OSSL_LIB_CTX *)c_get_libctx(handle);
    ctx->bio_write_ex = bio_write_ex;
    ctx->bio_read_ex = bio_read_ex;

    /*
     * Read optional component property queries from the provider's config
     * section. The core hands the configured values back as UTF8 pointers;
     * duplicate them since the originals are not guaranteed to outlive this
     * call. Absent keys leave the pointers untouched (NULL).
     */
    /* Cede-to-default lever, resolved below: config key first, then the env var
     * (which wins when set). On by default. */
    cede_to_default = 1;

    if (c_get_params != NULL) {
        /* One property-query config key per component (alg1-/alg2-/…), indexed
         * by logical component; the N>2 groups use alg3-propquery for their
         * third component. */
        static const char *const propq_keys[HYBRID_MAX_COMP] =
            HYBRID_CONF_ALGN_PROPQUERY;
        char *propq_vals[HYBRID_MAX_COMP] = { NULL };
        char *comp = NULL, *comp_path = NULL, *cede = NULL;
        char *define_kem = NULL;
        OSSL_PARAM core_params[HYBRID_MAX_COMP + 6];
        unsigned ci;
        int np = 0;

        for (ci = 0; ci < HYBRID_MAX_COMP; ci++)
            core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
                propq_keys[ci], &propq_vals[ci], 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_COMPONENT_PROVIDERS, &comp, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_COMPONENT_PATH, &comp_path, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_CEDE_TO_DEFAULT, &cede, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_LOG, &log_conf, 0);
        core_params[np++] = OSSL_PARAM_construct_utf8_ptr(
            HYBRID_CONF_DEFINE_KEM, &define_kem, 0);
        core_params[np] = OSSL_PARAM_construct_end();

        if (c_get_params(handle, core_params)) {
            const char *comp_propq_fallback[2];

            for (ci = 0; ci < HYBRID_MAX_COMP; ci++)
                if (propq_vals[ci] != NULL
                        && (ctx->comp_propq[ci] =
                                OPENSSL_strdup(propq_vals[ci])) == NULL)
                    goto err;
            if (cede != NULL)
                cede_to_default = hybrid_parse_bool(cede, cede_to_default);
            if (!hybrid_setup_component_ctx(ctx, comp, comp_path))
                goto err;
            comp_propq_fallback[0] = ctx->comp_propq[HYBRID_COMP_ALG1];
            comp_propq_fallback[1] = ctx->comp_propq[HYBRID_COMP_ALG2];
            if (!hybrid_apply_define_kem(ctx, c_get_params, handle,
                                         define_kem, comp_propq_fallback))
                goto err;
        }
    }

    /* HYBRID_LOG overrides the "log" config key when set. */
    ctx->log_mask = hybrid_log_mask(log_conf);

    /* Environment variable overrides the config key when set. Then apply
     * withdrawals: the seed-less composites (always, below 3.5) and — when
     * enabled — everything the default provider already serves in this context. */
    cede_to_default = hybrid_parse_bool(hybrid_getenv(HYBRID_ENV_CEDE_TO_DEFAULT),
                                        cede_to_default);
    /* Compute this instance's cede tables before returning *provctx. */
    if (!hybrid_apply_cede(ctx, cede_to_default))
        goto err;
    /* G1 advertise (Task 2): merge any define-kem rows into the keymgmt/KEM
     * tables this instance just settled on. Must run after cede, never before
     * (it reads ctx->filter_enabled to pick the right base table). */
    if (!hybrid_build_defined_algs(ctx))
        goto err;

    /*
     * Register the hybrid signature OIDs so the X.509 / TLS layers can map a
     * signatureAlgorithm OID back to the algorithm — required to verify
     * hybrid-signed certificates and the TLS CertificateVerify message. Uses the
     * core OBJ up-calls (libctx-scoped, provider-clean; the same mechanism
     * oqsprovider uses). If an OID is already registered (e.g. oqsprovider is
     * also loaded, sharing these OIDs and names) the calls are harmless; marks
     * keep any resulting "already exists" notices off the error stack.
     */
    if (c_obj_create != NULL && c_obj_add_sigid != NULL) {
        ERR_set_mark();
#define HYBRID_SIG_OID_REG(cf, nm, a1, grp, a2, grp2, lvl, oid, ds, cp)       \
        if ((oid) != NULL) {         /* operation-only rows (§3.4) have none */ \
            (void)c_obj_create(handle, oid, nm, nm);                         \
            (void)c_obj_add_sigid(handle, nm, "", nm);                       \
        }
        HYBRID_SIG_LIST(HYBRID_SIG_OID_REG)
#undef HYBRID_SIG_OID_REG
        {   /* Hybrid KEMs: register the OID<->name mapping for the few rows that
             * carry an X.509 key OID (the experimental standalone-key hybrids; the
             * MLX/X-Wing TLS groups have none). Without this, OpenSSL's generic
             * SubjectPublicKeyInfo decoder names the keytype from the
             * AlgorithmIdentifier OID via OBJ_obj2txt() and — for an OID it does
             * not know — yields the raw dotted string instead of our keytype name,
             * so our decoder (registered under the name) is never selected and the
             * key cannot be loaded from a cert/SPKI file (blocking e.g.
             * `cms -encrypt -recip <hybrid-cert>`). Registering OID<->name lets the
             * X.509 / CLI layers map the SPKI OID back to the algorithm, exactly
             * like the composite-KEM block below. A KEM is not a signature, so no
             * add_sigid. Only meaningful when the key-file encoders/decoders are
             * built, but harmless otherwise. */
            size_t ki;

            for (ki = 0; ki < HYBRID_KEM_ALG_COUNT; ki++)
                if (hybrid_kem_table[ki].oid != NULL)
                    (void)c_obj_create(handle, hybrid_kem_table[ki].oid,
                                       hybrid_kem_table[ki].hybrid_name,
                                       hybrid_kem_table[ki].hybrid_name);
        }
#ifdef HYBRID_COMPOSITE
        {   /* composite signatures: register OID<->name for the rows we serve.
             * Skip rows with no OID, and — below 3.5, where the standardized tier
             * is not served (no seed API) — skip the standardized rows too. */
            size_t ci;

            for (ci = 0; ci < COMPOSITE_SIG_ALG_COUNT; ci++) {
                const COMPOSITE_SIG_INFO *cin = &composite_sig_table[ci];

                if (cin->oid == NULL)
                    continue;
                if (!COMPOSITE_SIG_ROW_SERVABLE(cin))
                    continue;
                (void)c_obj_create(handle, cin->oid, cin->name, cin->name);
                (void)c_obj_add_sigid(handle, cin->name, cin->prehash,
                                      cin->name);
            }
        }
        {   /* composite ML-KEM: register the OID<->name mapping only (a KEM is
             * not a signature, so no add_sigid). Lets the X.509 / CLI layers map
             * a composite-KEM SPKI OID back to the algorithm name. Skip the
             * standardized (seed-based) rows below 3.5, where they are not
             * served; the experimental raw-private rows are registered always. */
            size_t ki;

            for (ki = 0; ki < COMPOSITE_KEM_ALG_COUNT; ki++) {
                const COMPOSITE_KEM_INFO *kin = &composite_kem_table[ki];

                if (!COMPOSITE_KEM_ROW_SERVABLE(kin))
                    continue;
                (void)c_obj_create(handle, kin->oid, kin->name, kin->name);
            }
        }
#endif
        ERR_pop_to_mark();
    }

    *provctx = ctx;
    *out = hybrid_dispatch_table;
    return 1;

err:
    hybrid_teardown(ctx);
    return 0;
}
