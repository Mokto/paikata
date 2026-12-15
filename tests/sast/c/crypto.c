#include <stdlib.h>
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/ssl.h>
#include <windows.h>
#include <wincrypt.h>

struct session {
    unsigned int session_id;
    unsigned int retries;
};

void fingerprint(const unsigned char *data, size_t len, unsigned char *out)
{
    // ruleid: c-weak-hash
    MD5(data, len, out);
    // ruleid: c-weak-hash
    const EVP_MD *legacy = EVP_sha1();
    // ruleid: c-weak-hash
    const EVP_MD *named = EVP_get_digestbyname("md5");
    // ok: c-weak-hash
    const EVP_MD *modern = EVP_sha256();
}

void windows_hash(HCRYPTPROV provider, HCRYPTHASH *hash, HCRYPTKEY *key)
{
    // ruleid: c-weak-hash
    CryptCreateHash(provider, CALG_MD5, 0, 0, hash);
    // ok: c-weak-hash
    CryptCreateHash(provider, CALG_SHA_256, 0, 0, hash);
    // ruleid: c-weak-cipher
    CryptDeriveKey(provider, CALG_3DES, *hash, 0, key);
    // ok: c-weak-cipher
    CryptDeriveKey(provider, CALG_AES_256, *hash, 0, key);
}

void encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv)
{
    // ruleid: c-weak-cipher
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
    // ruleid: c-weak-cipher
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    // ok: c-weak-cipher
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}

void connect_tls(SSL_CTX *ctx, CURL *curl)
{
    // ruleid: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    // ruleid: c-tls-verification-disabled
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    // ruleid: c-tls-verification-disabled
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0);
    // ok: c-tls-verification-disabled
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    // ok: c-tls-verification-disabled
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    // ruleid: c-legacy-tls
    SSL_CTX *old = SSL_CTX_new(TLSv1_method());
    // ruleid: c-legacy-tls
    SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION);
    // ok: c-legacy-tls
    SSL_CTX *current = SSL_CTX_new(TLS_client_method());
    // ok: c-legacy-tls
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
}

void new_session(struct session *s, char *reset_token)
{
    // ruleid: c-insecure-random
    s->session_id = rand();
    // ruleid: c-insecure-random
    unsigned long nonce = random() ^ (unsigned long)s;
    // ok: c-insecure-random
    s->retries = rand() % 5;
    // ok: c-insecure-random
    arc4random_buf(reset_token, 32);
}
