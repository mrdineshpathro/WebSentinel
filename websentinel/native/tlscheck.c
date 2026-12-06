/*
 * tlscheck.c — OPTIONAL fast TLS expiry checker (OpenSSL).
 *
 * Build:  cc -O2 -o tlscheck tlscheck.c -lssl -lcrypto
 * Usage:  ./tlscheck example.com 443
 * Output: one JSON object on stdout (expiry, days remaining, hostname
 *         match, self-signed, key size, negotiated protocol).
 *
 * WebSentinel calls this binary via subprocess when it is present next to
 * this source file (websentinel/native/tlscheck) and silently falls back
 * to the Python `cryptography`/`ssl` implementation otherwise.
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void json_escape(FILE *out, const char *s) {
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\') fprintf(out, "\\%c", *s);
        else if ((unsigned char)*s < 0x20) fprintf(out, "\\u%04x", *s);
        else fputc(*s, out);
    }
}

static int name_oneline(X509_NAME *name, char *buf, size_t len) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return 0;
    X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253);
    BUF_MEM *mem = NULL;
    BIO_get_mem_ptr(bio, &mem);
    size_t n = mem && mem->data ? strlen(mem->data) : 0;
    if (n >= len) n = len - 1;
    if (mem && mem->data) memcpy(buf, mem->data, n);
    buf[n] = '\0';
    BIO_free(bio);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s HOST [PORT]\n", argv[0]);
        return 2;
    }
    const char *host = argv[1];
    const char *port = argc > 2 ? argv[2] : "443";

    SSL_library_init();
    SSL_load_error_strings();

    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        printf("{\"host\":\"%s\",\"error\":\"dns failure\"}\n", host);
        return 1;
    }
    int sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0 || connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
        printf("{\"host\":\"%s\",\"error\":\"connect failure\"}\n", host);
        return 1;
    }
    freeaddrinfo(res);

    const SSL_METHOD *method = TLS_client_method();
    SSL_CTX *ctx = SSL_CTX_new(method);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);
    SSL_set_tlsext_host_name(ssl, host);
    if (SSL_connect(ssl) != 1) {
        printf("{\"host\":\"%s\",\"error\":\"tls handshake failure\"}\n", host);
        return 1;
    }

    X509 *cert = SSL_get_peer_certificate(ssl);
    if (!cert) {
        printf("{\"host\":\"%s\",\"error\":\"no certificate\"}\n", host);
        return 1;
    }

    char subject[512] = "", issuer[512] = "";
    name_oneline(X509_get_subject_name(cert), subject, sizeof(subject));
    name_oneline(X509_get_issuer_name(cert), issuer, sizeof(issuer));
    int self_signed = strcmp(subject, issuer) == 0;

    EVP_PKEY *pkey = X509_get_pubkey(cert);
    int key_bits = pkey ? EVP_PKEY_bits(pkey) : 0;

    /* SAN dNSNames -> hostname match (wildcard aware). */
    int hostname_match = 0;
    GENERAL_NAMES *sans = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
    if (sans) {
        for (int i = 0; i < sk_GENERAL_NAME_num(sans); i++) {
            GENERAL_NAME *gn = sk_GENERAL_NAME_value(sans, i);
            if (gn->type == GEN_DNS) {
                const char *dns = (const char *)ASN1_STRING_get0_data(gn->dNSName);
                int dlen = ASN1_STRING_length(gn->dNSName);
                if ((int)strlen(host) == dlen && strncasecmp(host, dns, dlen) == 0)
                    hostname_match = 1;
                if (dlen > 2 && dns[0] == '*' && dns[1] == '.') {
                    const char *dot = strchr(host, '.');
                    if (dot && (int)strlen(dot) == dlen - 1 &&
                        strncasecmp(dot, dns + 1, dlen - 1) == 0)
                        hostname_match = 1;
                }
            }
        }
        GENERAL_NAMES_free(sans);
    }

    /* Expiry: "Dec  6 10:00:00 2026 GMT" -> epoch -> days remaining. */
    char not_after[64] = "";
    BIO *bio = BIO_new(BIO_s_mem());
    ASN1_TIME_print(bio, X509_getm_notAfter(cert));
    BUF_MEM *mem = NULL;
    BIO_get_mem_ptr(bio, &mem);
    if (mem && mem->data) strncpy(not_after, mem->data, sizeof(not_after) - 1);
    BIO_free(bio);

    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    long days_remaining = -1;
    if (strptime(not_after, "%b %d %H:%M:%S %Y GMT", &tmv) ||
        strptime(not_after, "%b  %d %H:%M:%S %Y GMT", &tmv)) {
        time_t expiry = timegm(&tmv);
        days_remaining = (long)((expiry - time(NULL)) / 86400);
    }

    printf("{\"host\":\"");
    json_escape(stdout, host);
    printf("\",\"port\":%s,\"subject\":\"", port);
    json_escape(stdout, subject);
    printf("\",\"issuer\":\"");
    json_escape(stdout, issuer);
    printf("\",\"self_signed\":%s,\"hostname_match\":%s,\"key_size\":%d,"
           "\"not_after\":\"",
           self_signed ? "true" : "false",
           hostname_match ? "true" : "false", key_bits);
    json_escape(stdout, not_after);
    printf("\",\"days_remaining\":%ld,\"protocol_version\":\"%s\",\"error\":null}\n",
           days_remaining, SSL_get_version(ssl));

    X509_free(cert);
    if (pkey) EVP_PKEY_free(pkey);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(sock);
    return 0;
}
