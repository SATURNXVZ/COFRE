#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

//biblioteca para outro arquivo
#include "aes256.h"

//CIFRAR ARQUIVO
void cifrar(const char *caminho) {
    //abre arquivo de entrada
    FILE *fin = fopen(caminho, "rb");
    if (!fin) { printf("ERRO: nao foi possivel abrir '%s'\n", caminho); return; }

    fseek(fin, 0, SEEK_END);
    long tam = ftell(fin);
    rewind(fin);

    if (tam <= 0 || tam > MAX_MSG) {
        printf("ERRO: arquivo vazio ou maior que %d bytes\n", MAX_MSG);
        fclose(fin);
        return;
    }

    uint8_t mensagem[MAX_BUFFER];
    memset(mensagem, 0, MAX_BUFFER);
    fread(mensagem, 1, tam, fin);
    fclose(fin);

    //Senha
    char senha[100];
    printf("Digite a senha: ");
    fgets(senha, sizeof(senha), stdin);
    senha[strcspn(senha, "\n")] = 0;

    //Salt e IV aleatorios
    srand((unsigned int)time(NULL));
    uint8_t salt[16], iv[16];
    for (int i = 0; i < 16; i++) { salt[i] = rand() % 256; iv[i] = rand() % 256; }

    //deriva chave
    printf("Derivando chave (aguarde)...\n");
    uint8_t chave[32];
    keyDerive(senha, salt, chave);

    //expande chave
    uint8_t roundKeys[AES_ROUND_KEYS][16];
    keyExpansion(chave, roundKeys);

    //adiciona Padding/espacamento
    int newTam = padding(mensagem, (int)tam);
    if (newTam == -1) return;

    //cifrar CBC
    uint8_t cripto[MAX_BUFFER];
    uint8_t anterior[16];
    memcpy(anterior, iv, 16);
    int numBlocos = newTam / 16;

    for (int bloco = 0; bloco < numBlocos; bloco++) {
        int off = bloco * 16;
        for (int i = 0; i < 16; i++) mensagem[off + i] ^= anterior[i];
        AES(&mensagem[off], roundKeys, &cripto[off]);
        memcpy(anterior, &cripto[off], 16);
    }

    //salva: salt(16) + iv(16) + ciphertext
    char saida_path[256];
    snprintf(saida_path, sizeof(saida_path), "%s.cifrado", caminho);

    FILE *fout = fopen(saida_path, "wb");
    if (!fout) { printf("ERRO: nao foi possivel criar '%s'\n", saida_path); return; }

    fwrite(salt,  1, 16,     fout);
    fwrite(iv,    1, 16,     fout);
    fwrite(cripto, 1, newTam, fout);
    fclose(fout);

    printf("Arquivo cifrado salvo em: %s\n", saida_path);
}

//DECIFRAR ARQUIVO
void decifrar(const char *caminho) {
    FILE *fin = fopen(caminho, "rb");
    if (!fin) { printf("ERRO: nao foi possivel abrir '%s'\n", caminho); return; }

    fseek(fin, 0, SEEK_END);
    long tam = ftell(fin);
    rewind(fin);

    //minimo: salt(16) + iv(16) + 1 bloco(16)
    if (tam < 48) { printf("ERRO: arquivo muito pequeno ou corrompido\n"); fclose(fin); return; }

    //lendo salt e IV
    uint8_t salt[16], iv[16];
    fread(salt, 1, 16, fin);
    fread(iv,   1, 16, fin);

    //lendo ciphertext
    int tamCripto = (int)(tam - 32);
    uint8_t cripto[MAX_BUFFER];
    fread(cripto, 1, tamCripto, fin);
    fclose(fin);

    //recebendo senha
    char senha[100];
    printf("Digite a senha: ");
    fgets(senha, sizeof(senha), stdin);
    senha[strcspn(senha, "\n")] = 0;

    //deriva chave com o mesmo salt
    printf("Derivando chave (aguarde)...\n");
    uint8_t chave[32];
    keyDerive(senha, salt, chave);

    //expande chave
    uint8_t roundKeys[AES_ROUND_KEYS][16];
    keyExpansion(chave, roundKeys);

    //CBC decifrando
    uint8_t decripto[MAX_BUFFER];
    uint8_t anterior[16];
    memcpy(anterior, iv, 16);
    int numBlocos = tamCripto / 16;

    for (int bloco = 0; bloco < numBlocos; bloco++) {
        int off = bloco * 16;
        uint8_t criptoBlock[16];
        memcpy(criptoBlock, &cripto[off], 16);
        invAES(&cripto[off], roundKeys, &decripto[off]);
        for (int i = 0; i < 16; i++) decripto[off + i] ^= anterior[i];
        memcpy(anterior, criptoBlock, 16);
    }

    //remove padding
    int tam_final = invPadding(decripto, tamCripto);
    if (tam_final == -1) { printf("ERRO: senha incorreta ou arquivo corrompido\n"); return; }

    //resultado
    printf("\n=== Conteudo decifrado ===\n");
    for (int i = 0; i < tam_final; i++) printf("%c", decripto[i]);
    printf("\n=========================\n"); //deixando bonitinho
}

//TESTE NIST AES-256 ECB ----------------------------------------------------
/*void testar(void) {
    //vetor oficial NIST FIPS-197, Apendice B (adaptado para AES-256)
    
    //chave (32 bytes):
    static const uint8_t chave_teste[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };

    //plaintext (16 bytes):
    static const uint8_t plain_teste[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    };
    //ciphertext esperado:
    static const uint8_t esperado[16] = {
        0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,
        0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
    };

    uint8_t roundKeys[AES_ROUND_KEYS][16];
    keyExpansion(chave_teste, roundKeys);

    uint8_t resultado[16];
    AES(plain_teste, roundKeys, resultado);

    printf("\n=== Teste NIST AES-256 ===\n");
    printf("Plaintext:  "); printHex(plain_teste, 16);
    printf("Esperado:   "); printHex(esperado,    16);
    printf("Obtido:     "); printHex(resultado,   16);

    if (memcmp(resultado, esperado, 16) == 0)
        printf("Cifragem:   SUCESSO\n");
    else
        printf("Cifragem:   FALHA\n");

    //teste inverso
    uint8_t decifrado[16];
    invAES(esperado, roundKeys, decifrado);
    printf("\nDecifrado:  "); printHex(decifrado, 16);

    if (memcmp(decifrado, plain_teste, 16) == 0)
        printf("Decifragem: SUCESSO\n");
    else
        printf("Decifragem: FALHA\n");

    printf("=========================\n");
}
*/


//MAIN
int main(int argc, char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "testar") == 0) {
        testar();
        return 0;
    }

    if (argc == 3 && strcmp(argv[1], "cifrar") == 0) {
        cifrar(argv[2]);
        return 0;
    }

    if (argc == 3 && strcmp(argv[1], "decifrar") == 0) {
        decifrar(argv[2]);
        return 0;
    }

    printf("Uso:\n");
    printf("  %s cifrar   <arquivo>\n", argv[0]);
    printf("  %s decifrar <arquivo.cifrado>\n", argv[0]);
    printf("  %s testar\n", argv[0]);
    return 1;
}
