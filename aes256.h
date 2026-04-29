//biblioteca para AES, poderia ter feito para o SHA256? sim, mas faltou tempo

#ifndef AES256_H
#define AES256_H

#include <stdint.h>
#include <stddef.h>

//AES256 constantes
#define AES_KEY_SIZE   32
#define AES_ROUNDS     14
#define AES_ROUND_KEYS 15

//tamanhos do cofre (AJUSTAR)
#define MAX_MSG    100
#define MAX_BUFFER (MAX_MSG + 16)

//sha256
typedef uint8_t  BYTE;
typedef uint32_t DWORD;
typedef uint64_t ULONGLONG;
typedef uint32_t WORD;

typedef struct {
    BYTE     data[64];
    DWORD    datalen;
    ULONGLONG bitlen;
    DWORD    state[8];
} SHA256_CTX;

void sha256_transform(SHA256_CTX *ctx, const BYTE data[]);
void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len);
void sha256_final(SHA256_CTX *ctx, BYTE hash[]);
void sha256(const uint8_t *data, size_t len, uint8_t *hash);

//HMAC e derivação de chave
void hmac_sha256(const uint8_t *chave, size_t tam_chave,
                 const uint8_t *dados, size_t tam_dados,
                 uint8_t *saida);
void keyDerive(const char *senha, const uint8_t *salt, uint8_t *chave);

//AES nucleo
void keyExpansion(const uint8_t *chave, uint8_t roundKey[AES_ROUND_KEYS][16]);
void AES(const uint8_t *text, const uint8_t roundKeys[AES_ROUND_KEYS][16], uint8_t *cripto);
void invAES(const uint8_t *cripto, const uint8_t roundKeys[AES_ROUND_KEYS][16], uint8_t *text);

//padding
int padding(uint8_t *mensagem, int tam);
int invPadding(uint8_t *cripto, int tam);

//auxiliares
void printHex(const uint8_t *data, int tam);

#endif