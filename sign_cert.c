/*
 * Certificate Signing Tool with YubiKey/PKCS#11 Support
 *
 * This program signs a certificate signing request (CSR) using a CA private key
 * stored in a YubiKey or other PKCS#11 device.
 *
 * Equivalent to:
 * openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
 *   -out server.crt -days 365 -extfile server.ext
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/engine.h>
#include <openssl/conf.h>

#ifdef _WIN32
    #include <windows.h>
    #define PKCS11_LIB_HANDLE HMODULE
    #define PKCS11_LOAD_LIB(path) LoadLibrary(path)
    #define PKCS11_GET_FUNC(handle, name) GetProcAddress(handle, name)
    #define PKCS11_UNLOAD_LIB(handle) FreeLibrary(handle)
#else
    #include <dlfcn.h>
    #define PKCS11_LIB_HANDLE void*
    #define PKCS11_LOAD_LIB(path) dlopen(path, RTLD_NOW)
    #define PKCS11_GET_FUNC(handle, name) dlsym(handle, name)
    #define PKCS11_UNLOAD_LIB(handle) dlclose(handle)
#endif

/* PKCS#11 definitions */
#define CKR_OK 0x00000000
#define CKU_USER 1
#define CKO_CERTIFICATE 0x00000001
#define CKO_PRIVATE_KEY 0x00000003
#define CKA_CLASS 0x00000000
#define CKA_LABEL 0x00000003
#define CKA_ID 0x00000102
#define CKA_SUBJECT 0x00000101
#define CKK_RSA 0x00000000
#define CKK_EC 0x00000003
#define CKA_KEY_TYPE 0x00000100

typedef unsigned long CK_RV;
typedef unsigned long CK_ULONG;
typedef unsigned long CK_SLOT_ID;
typedef unsigned long CK_SESSION_HANDLE;
typedef unsigned long CK_OBJECT_HANDLE;
typedef unsigned long CK_OBJECT_CLASS;
typedef unsigned long CK_KEY_TYPE;
typedef unsigned char CK_BYTE;
typedef CK_BYTE *CK_BYTE_PTR;
typedef CK_ULONG *CK_ULONG_PTR;
typedef char *CK_UTF8CHAR_PTR;
typedef void *CK_VOID_PTR;

typedef struct CK_ATTRIBUTE {
    CK_ULONG type;
    CK_VOID_PTR pValue;
    CK_ULONG ulValueLen;
} CK_ATTRIBUTE;

typedef CK_RV (*CK_C_Initialize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_Finalize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_GetSlotList)(CK_BYTE, CK_SLOT_ID *, CK_ULONG_PTR);
typedef CK_RV (*CK_C_OpenSession)(CK_SLOT_ID, CK_ULONG, CK_VOID_PTR, CK_VOID_PTR, CK_SESSION_HANDLE *);
typedef CK_RV (*CK_C_CloseSession)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_UTF8CHAR_PTR, CK_ULONG);
typedef CK_RV (*CK_C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
typedef CK_RV (*CK_C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE *, CK_ULONG, CK_ULONG_PTR);
typedef CK_RV (*CK_C_FindObjectsFinal)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);

#define CKF_SERIAL_SESSION 0x00000004

/* Fix for Windows OPENSSL_Applink error when using OpenSSL DLLs */
#if defined(_WIN32) || defined(_WIN64)
    #ifdef OPENSSL_USE_APPLINK
        #include <openssl/applink.c>
    #endif
#endif

#define DEFAULT_DAYS 365

/* Platform-specific default PKCS#11 module paths */
#if defined(_WIN32) || defined(_WIN64)
    #define DEFAULT_PKCS11_MODULE "C:\\Program Files\\OpenSC Project\\OpenSC\\pkcs11\\opensc-pkcs11.dll"
    #define YUBICO_PKCS11_MODULE "C:\\Program Files\\Yubico\\Yubico PIV Tool\\bin\\libykcs11.dll"
#elif defined(__APPLE__)
    #define DEFAULT_PKCS11_MODULE "/usr/local/lib/opensc-pkcs11.so"
    #define YUBICO_PKCS11_MODULE "/usr/local/lib/libykcs11.dylib"
#else
    #define DEFAULT_PKCS11_MODULE "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so"
    #define YUBICO_PKCS11_MODULE "/usr/lib/x86_64-linux-gnu/libykcs11.so"
#endif

/* Function prototypes */
X509_REQ *load_csr(const char *csr_file);
X509 *load_ca_cert(const char *ca_cert_file);
X509 *load_pkcs11_cert(const char *pkcs11_module, const char *cert_id, const char *pin);
EVP_PKEY *load_pkcs11_key(const char *pkcs11_module, const char *key_id, const char *pin);
int add_extensions_from_file(X509 *cert, X509_REQ *req, const char *extfile);
int sign_certificate(X509_REQ *req, X509 *ca_cert, EVP_PKEY *ca_key,
                     const char *output_file, int days, const char *extfile);
void print_cert_info(X509 *cert);
void list_pkcs11_objects(const char *pkcs11_module, const char *pin);
void print_usage(const char *prog_name);

/**
 * Print certificate information
 */
void print_cert_info(X509 *cert) {
    char *subj, *issuer;
    ASN1_TIME *not_before, *not_after;
    BIO *bio_out;

    printf("\n--- CA Certificate Information ---\n");

    /* Print subject */
    subj = X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);
    if (subj) {
        printf("Subject: %s\n", subj);
        OPENSSL_free(subj);
    }

    /* Print issuer */
    issuer = X509_NAME_oneline(X509_get_issuer_name(cert), NULL, 0);
    if (issuer) {
        printf("Issuer:  %s\n", issuer);
        OPENSSL_free(issuer);
    }

    /* Print serial number */
    printf("Serial:  ");
    bio_out = BIO_new_fp(stdout, BIO_NOCLOSE);
    i2a_ASN1_INTEGER(bio_out, X509_get_serialNumber(cert));
    BIO_free(bio_out);
    printf("\n");

    /* Print validity period */
    not_before = X509_get_notBefore(cert);
    not_after = X509_get_notAfter(cert);

    printf("Valid from: ");
    ASN1_TIME_print(BIO_new_fp(stdout, BIO_NOCLOSE), not_before);
    printf("\n");

    printf("Valid to:   ");
    ASN1_TIME_print(BIO_new_fp(stdout, BIO_NOCLOSE), not_after);
    printf("\n");

    /* Print key algorithm */
    EVP_PKEY *pkey = X509_get_pubkey(cert);
    if (pkey) {
        printf("Public Key: ");
        if (EVP_PKEY_base_id(pkey) == EVP_PKEY_RSA) {
            printf("RSA %d bits\n", EVP_PKEY_bits(pkey));
        } else if (EVP_PKEY_base_id(pkey) == EVP_PKEY_EC) {
            printf("EC %d bits\n", EVP_PKEY_bits(pkey));
        } else {
            printf("Unknown (%d bits)\n", EVP_PKEY_bits(pkey));
        }
        EVP_PKEY_free(pkey);
    }

    printf("----------------------------------\n\n");
}

/**
 * Load CSR from file
 */
X509_REQ *load_csr(const char *csr_file) {
    FILE *fp;
    X509_REQ *req = NULL;

    fp = fopen(csr_file, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open CSR file: %s\n", csr_file);
        return NULL;
    }

    req = PEM_read_X509_REQ(fp, NULL, NULL, NULL);
    fclose(fp);

    if (!req) {
        fprintf(stderr, "Error: Failed to parse CSR file\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    return req;
}

/**
 * Load CA certificate from file
 */
X509 *load_ca_cert(const char *ca_cert_file) {
    FILE *fp;
    X509 *cert = NULL;

    fp = fopen(ca_cert_file, "r");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open CA certificate file: %s\n", ca_cert_file);
        return NULL;
    }

    cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);

    if (!cert) {
        fprintf(stderr, "Error: Failed to parse CA certificate\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    return cert;
}

/**
 * Load certificate from PKCS#11 device (YubiKey)
 */
X509 *load_pkcs11_cert(const char *pkcs11_module, const char *cert_id, const char *pin) {
    ENGINE *engine = NULL;
    X509 *cert = NULL;
    struct {
        const char *cert_id;
        X509 *cert;
    } parms;

    /* Initialize OpenSSL */
    ENGINE_load_builtin_engines();

    /* Load PKCS#11 engine */
    engine = ENGINE_by_id("pkcs11");
    if (!engine) {
        fprintf(stderr, "Error: Cannot load PKCS11 engine\n");
        fprintf(stderr, "Make sure libengine-pkcs11-openssl is installed\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    /* Set PKCS#11 module path */
    if (!ENGINE_ctrl_cmd_string(engine, "MODULE_PATH", pkcs11_module, 0)) {
        fprintf(stderr, "Error: Cannot set PKCS11 module path\n");
        ERR_print_errors_fp(stderr);
        ENGINE_free(engine);
        return NULL;
    }

    /* Initialize engine */
    if (!ENGINE_init(engine)) {
        fprintf(stderr, "Error: Cannot initialize PKCS11 engine\n");
        ERR_print_errors_fp(stderr);
        ENGINE_free(engine);
        return NULL;
    }

    /* Set PIN if provided */
    if (pin && !ENGINE_ctrl_cmd_string(engine, "PIN", pin, 0)) {
        fprintf(stderr, "Error: Cannot set PIN\n");
        ERR_print_errors_fp(stderr);
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }

    /* Construct PKCS#11 URI for the certificate */
    char cert_uri[512];
    char encoded_cert_id[256];
    snprintf(encoded_cert_id, sizeof(encoded_cert_id), "%%%s", cert_id);
    snprintf(cert_uri, sizeof(cert_uri), "pkcs11:id=%s;type=cert", encoded_cert_id);

    /* Load certificate using ENGINE_ctrl_cmd */
    parms.cert_id = cert_uri;
    parms.cert = NULL;

    if (!ENGINE_ctrl_cmd(engine, "LOAD_CERT_CTRL", 0, &parms, NULL, 1)) {
        fprintf(stderr, "Error: Cannot load certificate from PKCS11 device\n");
        fprintf(stderr, "Certificate ID: %s\n", cert_id);
        ERR_print_errors_fp(stderr);

        /* Try alternative method: read certificate object directly */
        fprintf(stderr, "Attempting alternative certificate loading method...\n");

        /* Note: This is a simplified approach. In production, you may need to use
         * PKCS#11 C_GetAttributeValue to read the certificate data directly */

        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }

    cert = parms.cert;
    if (!cert) {
        fprintf(stderr, "Error: Certificate loading returned NULL\n");
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }

    printf("Successfully loaded certificate from PKCS#11 device\n");

    /* Note: Don't free the engine yet, as cert might depend on it */
    ENGINE_finish(engine);
    ENGINE_free(engine);

    return cert;
}

/**
 * Load private key from PKCS#11 device (YubiKey)
 */
EVP_PKEY *load_pkcs11_key(const char *pkcs11_module, const char *key_id, const char *pin) {
    ENGINE *engine = NULL;
    EVP_PKEY *pkey = NULL;
    char key_uri[512];

    /* Initialize OpenSSL */
    ENGINE_load_builtin_engines();

    /* Load PKCS#11 engine */
    engine = ENGINE_by_id("pkcs11");
    if (!engine) {
        fprintf(stderr, "Error: Cannot load PKCS11 engine\n");
        fprintf(stderr, "Make sure libengine-pkcs11-openssl is installed\n");
        ERR_print_errors_fp(stderr);
        return NULL;
    }

    /* Set PKCS#11 module path */
    if (!ENGINE_ctrl_cmd_string(engine, "MODULE_PATH", pkcs11_module, 0)) {
        fprintf(stderr, "Error: Cannot set PKCS11 module path\n");
        ERR_print_errors_fp(stderr);
        ENGINE_free(engine);
        return NULL;
    }

    /* Initialize engine */
    if (!ENGINE_init(engine)) {
        fprintf(stderr, "Error: Cannot initialize PKCS11 engine\n");
        ERR_print_errors_fp(stderr);
        ENGINE_free(engine);
        return NULL;
    }

    /* Set PIN if provided */
    if (pin && !ENGINE_ctrl_cmd_string(engine, "PIN", pin, 0)) {
        fprintf(stderr, "Error: Cannot set PIN\n");
        ERR_print_errors_fp(stderr);
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }

    /* Construct PKCS#11 URI for the key */
    /* URL-encode the key ID (e.g., "01" becomes "%01") */
    char encoded_key_id[256];
    snprintf(encoded_key_id, sizeof(encoded_key_id), "%%%s", key_id);
    snprintf(key_uri, sizeof(key_uri), "pkcs11:id=%s", encoded_key_id);

    /* Load private key */
    pkey = ENGINE_load_private_key(engine, key_uri, NULL, NULL);
    if (!pkey) {
        fprintf(stderr, "Error: Cannot load private key from PKCS11 device\n");
        fprintf(stderr, "Key ID: %s\n", key_id);
        ERR_print_errors_fp(stderr);
        ENGINE_finish(engine);
        ENGINE_free(engine);
        return NULL;
    }

    printf("Successfully loaded private key from PKCS#11 device\n");

    /* Note: Don't free the engine yet, as pkey depends on it */
    ENGINE_finish(engine);
    ENGINE_free(engine);

    return pkey;
}

/**
 * Add X.509 extensions from configuration file
 */
int add_extensions_from_file(X509 *cert, X509_REQ *req, const char *extfile) {
    CONF *conf = NULL;
    X509V3_CTX ctx;
    STACK_OF(CONF_VALUE) *nval;
    long errorline = -1;
    int i, ret = 0;

    if (!extfile) {
        return 1; /* No extensions file, that's OK */
    }

    /* Load configuration file */
    conf = NCONF_new(NULL);
    if (!conf) {
        fprintf(stderr, "Error: Cannot create CONF object\n");
        return 0;
    }

    if (NCONF_load(conf, extfile, &errorline) <= 0) {
        if (errorline <= 0) {
            fprintf(stderr, "Error: Cannot load extension file: %s\n", extfile);
        } else {
            fprintf(stderr, "Error: Cannot load extension file: %s (line %ld)\n",
                    extfile, errorline);
        }
        NCONF_free(conf);
        return 0;
    }

    /* Initialize extension context */
    X509V3_set_ctx(&ctx, cert, cert, req, NULL, 0);
    X509V3_set_nconf(&ctx, conf);

    /* Try to get extensions from default section or v3_req/v3_ca sections */
    const char *sections[] = {"v3_req", "v3_ca", "usr_cert", NULL};

    for (i = 0; sections[i] != NULL; i++) {
        nval = NCONF_get_section(conf, sections[i]);
        if (nval) {
            printf("Loading extensions from section: %s\n", sections[i]);
            if (!X509V3_EXT_add_nconf(conf, &ctx, sections[i], cert)) {
                fprintf(stderr, "Error: Cannot add extensions from section %s\n", sections[i]);
                ERR_print_errors_fp(stderr);
                NCONF_free(conf);
                return 0;
            }
            ret = 1;
            break;
        }
    }

    if (!ret) {
        fprintf(stderr, "Warning: No valid extension section found in %s\n", extfile);
        fprintf(stderr, "Looking for sections: v3_req, v3_ca, usr_cert\n");
    }

    NCONF_free(conf);
    return ret;
}

/**
 * Sign certificate using CA private key from PKCS#11 device
 */
int sign_certificate(X509_REQ *req, X509 *ca_cert, EVP_PKEY *ca_key,
                     const char *output_file, int days, const char *extfile) {
    X509 *cert = NULL;
    FILE *fp = NULL;
    EVP_PKEY *req_pubkey = NULL;
    ASN1_INTEGER *serial = NULL;
    int ret = 0;

    /* Verify CSR signature */
    req_pubkey = X509_REQ_get_pubkey(req);
    if (!req_pubkey) {
        fprintf(stderr, "Error: Cannot get public key from CSR\n");
        goto cleanup;
    }

    if (X509_REQ_verify(req, req_pubkey) <= 0) {
        fprintf(stderr, "Error: CSR signature verification failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    printf("CSR signature verified successfully\n");

    /* Create new certificate */
    cert = X509_new();
    if (!cert) {
        fprintf(stderr, "Error: Cannot create X509 certificate\n");
        goto cleanup;
    }

    /* Set version to X509v3 */
    X509_set_version(cert, 2);

    /* Set serial number (read from ca.srl file or generate new one) */
    serial = ASN1_INTEGER_new();
    FILE *srl_fp = fopen("ca.srl", "r");
    if (srl_fp) {
        BIGNUM *bn = BN_new();
        char srl_str[256];
        if (fgets(srl_str, sizeof(srl_str), srl_fp)) {
            BN_hex2bn(&bn, srl_str);
            BN_to_ASN1_INTEGER(bn, serial);
            BN_add_word(bn, 1);
        }
        fclose(srl_fp);

        /* Write incremented serial back */
        srl_fp = fopen("ca.srl", "w");
        if (srl_fp) {
            char *hex = BN_bn2hex(bn);
            fprintf(srl_fp, "%s\n", hex);
            OPENSSL_free(hex);
            fclose(srl_fp);
        }
        BN_free(bn);
    } else {
        /* Generate random serial number */
        ASN1_INTEGER_set(serial, 1000 + rand() % 9000);
        srl_fp = fopen("ca.srl", "w");
        if (srl_fp) {
            fprintf(srl_fp, "%04lX\n", ASN1_INTEGER_get(serial) + 1);
            fclose(srl_fp);
        }
    }
    X509_set_serialNumber(cert, serial);

    /* Set validity period */
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), (long)60 * 60 * 24 * days);

    /* Set subject from CSR */
    X509_set_subject_name(cert, X509_REQ_get_subject_name(req));

    /* Set issuer from CA certificate */
    X509_set_issuer_name(cert, X509_get_subject_name(ca_cert));

    /* Set public key from CSR */
    X509_set_pubkey(cert, req_pubkey);

    /* Add extensions from file if provided */
    if (extfile) {
        if (!add_extensions_from_file(cert, req, extfile)) {
            fprintf(stderr, "Warning: Failed to add some extensions\n");
        }
    }

    /* Add basic constraints if not already present */
    if (X509_get_ext_by_NID(cert, NID_basic_constraints, -1) == -1) {
        X509_EXTENSION *ext;
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, ca_cert, cert, req, NULL, 0);

        ext = X509V3_EXT_conf_nid(NULL, &ctx, NID_basic_constraints, "CA:FALSE");
        if (ext) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }

    /* Sign the certificate with CA private key */
    printf("Signing certificate with CA private key from PKCS#11 device...\n");
    if (!X509_sign(cert, ca_key, EVP_sha256())) {
        fprintf(stderr, "Error: Certificate signing failed\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }
    printf("Certificate signed successfully\n");

    /* Write certificate to file */
    fp = fopen(output_file, "w");
    if (!fp) {
        fprintf(stderr, "Error: Cannot create output file: %s\n", output_file);
        goto cleanup;
    }

    if (!PEM_write_X509(fp, cert)) {
        fprintf(stderr, "Error: Cannot write certificate to file\n");
        ERR_print_errors_fp(stderr);
        goto cleanup;
    }

    printf("Certificate written to: %s\n", output_file);
    ret = 1;

cleanup:
    if (fp) fclose(fp);
    if (cert) X509_free(cert);
    if (req_pubkey) EVP_PKEY_free(req_pubkey);
    if (serial) ASN1_INTEGER_free(serial);

    return ret;
}

/**
 * List certificates and private keys in PKCS#11 device
 */
void list_pkcs11_objects(const char *pkcs11_module, const char *pin) {
    PKCS11_LIB_HANDLE lib_handle = NULL;
    CK_C_Initialize p_C_Initialize = NULL;
    CK_C_Finalize p_C_Finalize = NULL;
    CK_C_GetSlotList p_C_GetSlotList = NULL;
    CK_C_OpenSession p_C_OpenSession = NULL;
    CK_C_CloseSession p_C_CloseSession = NULL;
    CK_C_Login p_C_Login = NULL;
    CK_C_FindObjectsInit p_C_FindObjectsInit = NULL;
    CK_C_FindObjects p_C_FindObjects = NULL;
    CK_C_FindObjectsFinal p_C_FindObjectsFinal = NULL;
    CK_C_GetAttributeValue p_C_GetAttributeValue = NULL;

    CK_RV rv;
    CK_SLOT_ID slots[10];
    CK_ULONG slot_count = 10;
    CK_SESSION_HANDLE session;
    CK_OBJECT_HANDLE objects[100];
    CK_ULONG object_count;
    CK_ULONG i, j;

    printf("\nListing PKCS#11 Objects\n");
    printf("========================\n");
    printf("Module: %s\n\n", pkcs11_module);

    /* Load PKCS#11 library */
    lib_handle = PKCS11_LOAD_LIB(pkcs11_module);
    if (!lib_handle) {
        fprintf(stderr, "Error: Cannot load PKCS#11 module: %s\n", pkcs11_module);
#ifndef _WIN32
        fprintf(stderr, "       %s\n", dlerror());
#endif
        return;
    }

    /* Get C_GetFunctionList to retrieve all function pointers */
    typedef CK_RV (*CK_C_GetFunctionList)(void **);
    typedef struct CK_FUNCTION_LIST {
        void *version;
        CK_C_Initialize C_Initialize;
        CK_C_Finalize C_Finalize;
        void *C_GetInfo;
        void *C_GetFunctionList;
        CK_C_GetSlotList C_GetSlotList;
        void *C_GetSlotInfo;
        void *C_GetTokenInfo;
        void *C_GetMechanismList;
        void *C_GetMechanismInfo;
        void *C_InitToken;
        void *C_InitPIN;
        void *C_SetPIN;
        CK_C_OpenSession C_OpenSession;
        CK_C_CloseSession C_CloseSession;
        void *C_CloseAllSessions;
        void *C_GetSessionInfo;
        void *C_GetOperationState;
        void *C_SetOperationState;
        CK_C_Login C_Login;
        void *C_Logout;
        void *C_CreateObject;
        void *C_CopyObject;
        void *C_DestroyObject;
        void *C_GetObjectSize;
        CK_C_GetAttributeValue C_GetAttributeValue;
        void *C_SetAttributeValue;
        CK_C_FindObjectsInit C_FindObjectsInit;
        CK_C_FindObjects C_FindObjects;
        CK_C_FindObjectsFinal C_FindObjectsFinal;
        /* ... other functions ... */
    } CK_FUNCTION_LIST;

    CK_FUNCTION_LIST *funcs = NULL;
    CK_C_GetFunctionList p_C_GetFunctionList = (CK_C_GetFunctionList)PKCS11_GET_FUNC(lib_handle, "C_GetFunctionList");

    if (p_C_GetFunctionList) {
        /* Use C_GetFunctionList to get all functions at once */
        rv = p_C_GetFunctionList((void **)&funcs);
        if (rv == CKR_OK && funcs) {
            p_C_Initialize = funcs->C_Initialize;
            p_C_Finalize = funcs->C_Finalize;
            p_C_GetSlotList = funcs->C_GetSlotList;
            p_C_OpenSession = funcs->C_OpenSession;
            p_C_CloseSession = funcs->C_CloseSession;
            p_C_Login = funcs->C_Login;
            p_C_FindObjectsInit = funcs->C_FindObjectsInit;
            p_C_FindObjects = funcs->C_FindObjects;
            p_C_FindObjectsFinal = funcs->C_FindObjectsFinal;
            p_C_GetAttributeValue = funcs->C_GetAttributeValue;
        } else {
            fprintf(stderr, "Error: C_GetFunctionList failed: 0x%lx\n", rv);
            PKCS11_UNLOAD_LIB(lib_handle);
            return;
        }
    } else {
        /* Fallback: get each function individually */
        fprintf(stderr, "Warning: C_GetFunctionList not found, trying individual functions\n");
        p_C_Initialize = (CK_C_Initialize)PKCS11_GET_FUNC(lib_handle, "C_Initialize");
        p_C_Finalize = (CK_C_Finalize)PKCS11_GET_FUNC(lib_handle, "C_Finalize");
        p_C_GetSlotList = (CK_C_GetSlotList)PKCS11_GET_FUNC(lib_handle, "C_GetSlotList");
        p_C_OpenSession = (CK_C_OpenSession)PKCS11_GET_FUNC(lib_handle, "C_OpenSession");
        p_C_CloseSession = (CK_C_CloseSession)PKCS11_GET_FUNC(lib_handle, "C_CloseSession");
        p_C_Login = (CK_C_Login)PKCS11_GET_FUNC(lib_handle, "C_Login");
        p_C_FindObjectsInit = (CK_C_FindObjectsInit)PKCS11_GET_FUNC(lib_handle, "C_FindObjectsInit");
        p_C_FindObjects = (CK_C_FindObjects)PKCS11_GET_FUNC(lib_handle, "C_FindObjects");
        p_C_FindObjectsFinal = (CK_C_FindObjectsFinal)PKCS11_GET_FUNC(lib_handle, "C_FindObjectsFinal");
        p_C_GetAttributeValue = (CK_C_GetAttributeValue)PKCS11_GET_FUNC(lib_handle, "C_GetAttributeValue");
    }

    if (!p_C_Initialize || !p_C_GetSlotList) {
        fprintf(stderr, "Error: Cannot get required PKCS#11 function pointers\n");
        fprintf(stderr, "       C_Initialize: %p, C_GetSlotList: %p\n",
                (void*)p_C_Initialize, (void*)p_C_GetSlotList);
        PKCS11_UNLOAD_LIB(lib_handle);
        return;
    }

    /* Initialize PKCS#11 */
    rv = p_C_Initialize(NULL);
    if (rv != CKR_OK) {
        fprintf(stderr, "Error: C_Initialize failed: 0x%lx\n", rv);
        PKCS11_UNLOAD_LIB(lib_handle);
        return;
    }

    /* Get slot list */
    rv = p_C_GetSlotList(1, slots, &slot_count);
    if (rv != CKR_OK || slot_count == 0) {
        fprintf(stderr, "Error: No slots found\n");
        p_C_Finalize(NULL);
        PKCS11_UNLOAD_LIB(lib_handle);
        return;
    }

    printf("Found %lu slot(s)\n\n", slot_count);

    /* Open session on first slot */
    rv = p_C_OpenSession(slots[0], CKF_SERIAL_SESSION, NULL, NULL, &session);
    if (rv != CKR_OK) {
        fprintf(stderr, "Error: C_OpenSession failed: 0x%lx\n", rv);
        p_C_Finalize(NULL);
        PKCS11_UNLOAD_LIB(lib_handle);
        return;
    }

    /* Login if PIN provided */
    if (pin) {
        rv = p_C_Login(session, CKU_USER, (CK_UTF8CHAR_PTR)pin, strlen(pin));
        if (rv != CKR_OK) {
            fprintf(stderr, "Warning: C_Login failed: 0x%lx\n", rv);
            fprintf(stderr, "         Some private keys may not be visible without login\n");
        } else {
            printf("Successfully logged in to token\n\n");
        }
    } else {
        printf("Note: No PIN provided. Some private keys may not be visible.\n");
        printf("      Use -pin option to access all objects.\n\n");
    }

    /* List certificates */
    printf("Certificates:\n");
    printf("-------------\n");
    CK_OBJECT_CLASS cert_class = CKO_CERTIFICATE;
    CK_ATTRIBUTE cert_template[] = {
        {CKA_CLASS, &cert_class, sizeof(cert_class)}
    };

    rv = p_C_FindObjectsInit(session, cert_template, 1);
    if (rv == CKR_OK) {
        rv = p_C_FindObjects(session, objects, 100, &object_count);
        if (rv == CKR_OK) {
            for (i = 0; i < object_count; i++) {
                CK_BYTE id[128] = {0};
                CK_BYTE label[256] = {0};
                CK_BYTE subject[512] = {0};
                CK_ATTRIBUTE attrs[] = {
                    {CKA_ID, id, sizeof(id)},
                    {CKA_LABEL, label, sizeof(label)},
                    {CKA_SUBJECT, subject, sizeof(subject)}
                };

                /* Get attribute sizes */
                p_C_GetAttributeValue(session, objects[i], attrs, 3);

                /* Get actual values */
                p_C_GetAttributeValue(session, objects[i], attrs, 3);

                printf("\nCertificate %lu:\n", i + 1);

                if (attrs[0].ulValueLen > 0 && attrs[0].ulValueLen != (CK_ULONG)-1) {
                    printf("  ID:    ");
                    for (j = 0; j < attrs[0].ulValueLen && j < 128; j++) {
                        printf("%02X", id[j]);
                    }
                    printf("\n");
                }

                if (attrs[1].ulValueLen > 0 && attrs[1].ulValueLen != (CK_ULONG)-1) {
                    printf("  Label: %.*s\n", (int)attrs[1].ulValueLen, label);
                }

                if (attrs[2].ulValueLen > 0 && attrs[2].ulValueLen != (CK_ULONG)-1) {
                    /* Try to parse subject */
                    const unsigned char *p = subject;
                    X509_NAME *name = d2i_X509_NAME(NULL, &p, attrs[2].ulValueLen);
                    if (name) {
                        char *name_str = X509_NAME_oneline(name, NULL, 0);
                        if (name_str) {
                            printf("  Subject: %s\n", name_str);
                            OPENSSL_free(name_str);
                        }
                        X509_NAME_free(name);
                    }
                }
            }
        }
        p_C_FindObjectsFinal(session);
    }

    if (object_count == 0) {
        printf("  (No certificates found)\n");
    }

    /* List private keys */
    printf("\n\nPrivate Keys:\n");
    printf("-------------\n");
    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE key_template[] = {
        {CKA_CLASS, &key_class, sizeof(key_class)}
    };

    rv = p_C_FindObjectsInit(session, key_template, 1);
    if (rv == CKR_OK) {
        rv = p_C_FindObjects(session, objects, 100, &object_count);
        if (rv == CKR_OK) {
            printf("Found %lu private key(s)\n", object_count);
            for (i = 0; i < object_count; i++) {
                CK_BYTE id[128] = {0};
                CK_BYTE label[256] = {0};
                CK_KEY_TYPE key_type = 0;
                CK_ATTRIBUTE attrs[] = {
                    {CKA_ID, id, sizeof(id)},
                    {CKA_LABEL, label, sizeof(label)},
                    {CKA_KEY_TYPE, &key_type, sizeof(key_type)}
                };

                /* Get attribute sizes */
                rv = p_C_GetAttributeValue(session, objects[i], attrs, 3);
                if (rv != CKR_OK) {
                    printf("\nPrivate Key %lu: (Error getting attributes: 0x%lx)\n", i + 1, rv);
                    continue;
                }

                /* Get actual values */
                rv = p_C_GetAttributeValue(session, objects[i], attrs, 3);
                if (rv != CKR_OK) {
                    printf("\nPrivate Key %lu: (Error getting values: 0x%lx)\n", i + 1, rv);
                    continue;
                }

                printf("\nPrivate Key %lu:\n", i + 1);

                if (attrs[0].ulValueLen > 0 && attrs[0].ulValueLen != (CK_ULONG)-1) {
                    printf("  ID:    ");
                    for (j = 0; j < attrs[0].ulValueLen && j < 128; j++) {
                        printf("%02X", id[j]);
                    }
                    printf("\n");
                }

                if (attrs[1].ulValueLen > 0 && attrs[1].ulValueLen != (CK_ULONG)-1) {
                    printf("  Label: %.*s\n", (int)attrs[1].ulValueLen, label);
                }

                if (attrs[2].ulValueLen == sizeof(key_type)) {
                    printf("  Type:  ");
                    if (key_type == CKK_RSA) {
                        printf("RSA\n");
                    } else if (key_type == CKK_EC) {
                        printf("EC\n");
                    } else {
                        printf("Unknown (0x%lx)\n", key_type);
                    }
                }
            }
        } else {
            fprintf(stderr, "Error: C_FindObjects failed for private keys: 0x%lx\n", rv);
        }
        p_C_FindObjectsFinal(session);
    } else {
        fprintf(stderr, "Error: C_FindObjectsInit failed for private keys: 0x%lx\n", rv);
    }

    if (object_count == 0) {
        printf("  (No private keys found)\n");
    }

    printf("\n");

    /* Cleanup */
    p_C_CloseSession(session);
    p_C_Finalize(NULL);
    PKCS11_UNLOAD_LIB(lib_handle);
}

/**
 * Print usage information
 */
void print_usage(const char *prog_name) {
    printf("Usage: %s [options]\n", prog_name);
    printf("\nRequired options:\n");
    printf("  -in FILE          Input CSR file\n");
    printf("  -CA FILE          CA certificate file (mutually exclusive with -CAcert)\n");
    printf("  -CAcert ID        CA certificate ID in PKCS#11 device (mutually exclusive with -CA)\n");
    printf("  -out FILE         Output certificate file\n");
    printf("\nPKCS#11 options:\n");
    printf("  -pkcs11 FILE      PKCS#11 module path (default: %s)\n", DEFAULT_PKCS11_MODULE);
    printf("  -keyid ID         Key ID in hex format (e.g., 01)\n");
    printf("  -pin PIN          PIN for PKCS#11 device\n");
    printf("  -list             List all certificates and private keys in PKCS#11 device\n");
    printf("\nOptional:\n");
    printf("  -days N           Certificate validity in days (default: %d)\n", DEFAULT_DAYS);
    printf("  -extfile FILE     Extension configuration file\n");
    printf("  -h, --help        Show this help message\n");
#if defined(_WIN32) || defined(_WIN64)
    printf("\nCommon Windows PKCS#11 module paths:\n");
    printf("  OpenSC:  %s\n", DEFAULT_PKCS11_MODULE);
    printf("  YubiKey: %s\n", YUBICO_PKCS11_MODULE);
    printf("\nExample (CA cert from file):\n");
    printf("  %s -in server.csr -CA ca.crt -out server.crt ^\n", prog_name);
    printf("    -pkcs11 \"%s\" ^\n", DEFAULT_PKCS11_MODULE);
    printf("    -keyid 01 -pin 123456 -days 365 -extfile server.ext\n");
    printf("\nExample (CA cert from PKCS#11 device):\n");
    printf("  %s -in server.csr -CAcert 01 -out server.crt ^\n", prog_name);
    printf("    -pkcs11 \"%s\" ^\n", DEFAULT_PKCS11_MODULE);
    printf("    -keyid 01 -pin 123456 -days 365 -extfile server.ext\n");
#else
    printf("\nExample (CA cert from file):\n");
    printf("  %s -in server.csr -CA ca.crt -out server.crt \\\n", prog_name);
    printf("    -pkcs11 %s \\\n", DEFAULT_PKCS11_MODULE);
    printf("    -keyid 01 -pin 123456 -days 365 -extfile server.ext\n");
    printf("\nExample (CA cert from PKCS#11 device):\n");
    printf("  %s -in server.csr -CAcert 01 -out server.crt \\\n", prog_name);
    printf("    -pkcs11 %s \\\n", DEFAULT_PKCS11_MODULE);
    printf("    -keyid 01 -pin 123456 -days 365 -extfile server.ext\n");
#endif
}

/**
 * Main function
 */
int main(int argc, char **argv) {
    const char *csr_file = NULL;
    const char *ca_cert_file = NULL;
    const char *ca_cert_id = NULL;
    const char *output_file = NULL;
    const char *pkcs11_module = DEFAULT_PKCS11_MODULE;
    const char *key_id = NULL;
    const char *pin = NULL;
    const char *extfile = NULL;
    int days = DEFAULT_DAYS;
    int list_mode = 0;

    X509_REQ *req = NULL;
    X509 *ca_cert = NULL;
    EVP_PKEY *ca_key = NULL;
    int ret = EXIT_FAILURE;
    int i;

    /* Parse command line arguments */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-in") == 0 && i + 1 < argc) {
            csr_file = argv[++i];
        } else if (strcmp(argv[i], "-CA") == 0 && i + 1 < argc) {
            ca_cert_file = argv[++i];
        } else if (strcmp(argv[i], "-CAcert") == 0 && i + 1 < argc) {
            ca_cert_id = argv[++i];
        } else if (strcmp(argv[i], "-out") == 0 && i + 1 < argc) {
            output_file = argv[++i];
        } else if (strcmp(argv[i], "-pkcs11") == 0 && i + 1 < argc) {
            pkcs11_module = argv[++i];
        } else if (strcmp(argv[i], "-keyid") == 0 && i + 1 < argc) {
            key_id = argv[++i];
        } else if (strcmp(argv[i], "-pin") == 0 && i + 1 < argc) {
            pin = argv[++i];
        } else if (strcmp(argv[i], "-days") == 0 && i + 1 < argc) {
            days = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-extfile") == 0 && i + 1 < argc) {
            extfile = argv[++i];
        } else if (strcmp(argv[i], "-list") == 0) {
            list_mode = 1;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    /* Handle list mode */
    if (list_mode) {
        /* Initialize OpenSSL for certificate parsing */
        OpenSSL_add_all_algorithms();
        ERR_load_crypto_strings();

        list_pkcs11_objects(pkcs11_module, pin);

        EVP_cleanup();
        ERR_free_strings();
        return EXIT_SUCCESS;
    }

    /* Check required arguments */
    if (!csr_file || !output_file) {
        fprintf(stderr, "Error: Missing required arguments\n\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* Check that either -CA or -CAcert is provided, but not both */
    if (ca_cert_file && ca_cert_id) {
        fprintf(stderr, "Error: Cannot specify both -CA and -CAcert options\n\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (!ca_cert_file && !ca_cert_id) {
        fprintf(stderr, "Error: Must specify either -CA (file) or -CAcert (PKCS#11 ID)\n\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (!key_id) {
        fprintf(stderr, "Error: Key ID (-keyid) is required for PKCS#11 device\n\n");
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* Initialize OpenSSL */
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();

    printf("Certificate Signing Tool with PKCS#11 Support\n");
    printf("=============================================\n\n");

    /* Load CSR */
    printf("Loading CSR from: %s\n", csr_file);
    req = load_csr(csr_file);
    if (!req) {
        goto cleanup;
    }

    /* Load CA certificate */
    if (ca_cert_file) {
        printf("Loading CA certificate from file: %s\n", ca_cert_file);
        ca_cert = load_ca_cert(ca_cert_file);
        if (!ca_cert) {
            goto cleanup;
        }
        print_cert_info(ca_cert);
    } else {
        printf("Loading CA certificate from PKCS#11 device...\n");
        printf("Module: %s\n", pkcs11_module);
        printf("Certificate ID: %s\n", ca_cert_id);
        ca_cert = load_pkcs11_cert(pkcs11_module, ca_cert_id, pin);
        if (!ca_cert) {
            goto cleanup;
        }
        print_cert_info(ca_cert);
    }

    /* Load CA private key from PKCS#11 device */
    printf("Loading CA private key from PKCS#11 device...\n");
    printf("Module: %s\n", pkcs11_module);
    printf("Key ID: %s\n", key_id);
    ca_key = load_pkcs11_key(pkcs11_module, key_id, pin);
    if (!ca_key) {
        goto cleanup;
    }

    /* Sign the certificate */
    printf("\n");
    if (!sign_certificate(req, ca_cert, ca_key, output_file, days, extfile)) {
        goto cleanup;
    }

    printf("\nCertificate signing completed successfully!\n");
    ret = EXIT_SUCCESS;

cleanup:
    if (req) X509_REQ_free(req);
    if (ca_cert) X509_free(ca_cert);
    if (ca_key) EVP_PKEY_free(ca_key);

    EVP_cleanup();
    ERR_free_strings();

    return ret;
}
