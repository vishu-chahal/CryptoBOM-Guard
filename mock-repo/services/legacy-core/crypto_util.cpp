#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

void hash_legacy(const unsigned char *data, size_t len, unsigned char *out) {
    SHA1(data, len, out);
}

const EVP_CIPHER *old_cipher() {
    return EVP_des_ede3_cbc();
}

const EVP_CIPHER *stream_cipher() {
    return EVP_rc4();
}

RSA *make_key() {
    return RSA_generate_key(1024, 65537, NULL, NULL);
}
