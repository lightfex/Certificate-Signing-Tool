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
EVP_PKEY *load_pkcs11_key(const char *pkcs11_module, const char *key_id, const char *pin);
int add_extensions_from_file(X509 *cert, X509_REQ *req, const char *extfile);
int sign_certificate(X509_REQ *req, X509 *ca_cert, EVP_PKEY *ca_key,
                     const char *output_file, int days, const char *extfile);
void print_usage(const char *prog_name);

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
 * Print usage information
 */
void print_usage(const char *prog_name) {
    printf("Usage: %s [options]\n", prog_name);
    printf("\nRequired options:\n");
    printf("  -in FILE          Input CSR file\n");
    printf("  -CA FILE          CA certificate file\n");
    printf("  -out FILE         Output certificate file\n");
    printf("\nPKCS#11 options:\n");
    printf("  -pkcs11 FILE      PKCS#11 module path (default: %s)\n", DEFAULT_PKCS11_MODULE);
    printf("  -keyid ID         Key ID in hex format (e.g., 01)\n");
    printf("  -pin PIN          PIN for PKCS#11 device\n");
    printf("\nOptional:\n");
    printf("  -days N           Certificate validity in days (default: %d)\n", DEFAULT_DAYS);
    printf("  -extfile FILE     Extension configuration file\n");
    printf("  -h, --help        Show this help message\n");
#if defined(_WIN32) || defined(_WIN64)
    printf("\nCommon Windows PKCS#11 module paths:\n");
    printf("  OpenSC:  %s\n", DEFAULT_PKCS11_MODULE);
    printf("  YubiKey: %s\n", YUBICO_PKCS11_MODULE);
    printf("\nExample:\n");
    printf("  %s -in server.csr -CA ca.crt -out server.crt ^\n", prog_name);
    printf("    -pkcs11 \"%s\" ^\n", DEFAULT_PKCS11_MODULE);
    printf("    -keyid 01 -pin 123456 -days 365 -extfile server.ext\n");
#else
    printf("\nExample:\n");
    printf("  %s -in server.csr -CA ca.crt -out server.crt \\\n", prog_name);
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
    const char *output_file = NULL;
    const char *pkcs11_module = DEFAULT_PKCS11_MODULE;
    const char *key_id = NULL;
    const char *pin = NULL;
    const char *extfile = NULL;
    int days = DEFAULT_DAYS;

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
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    /* Check required arguments */
    if (!csr_file || !ca_cert_file || !output_file) {
        fprintf(stderr, "Error: Missing required arguments\n\n");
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
    printf("Loading CA certificate from: %s\n", ca_cert_file);
    ca_cert = load_ca_cert(ca_cert_file);
    if (!ca_cert) {
        goto cleanup;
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
