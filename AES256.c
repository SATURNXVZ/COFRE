#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <memory.h>

#include "aes256.h"

//SHA-256 macros
#define ROTLEFT(a,b)  (((a) << (b)) | ((a) >> (32-(b))))
#define ROTRIGHT(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH(x,y,z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2)  ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6)  ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))
#define SIG0(x) (ROTRIGHT(x,7)  ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))

static const WORD k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256_CTX *ctx, const BYTE data[])
{
    WORD a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];

    for(i=0,j=0; i<16; ++i,j+=4)
        m[i] = (data[j]<<24)|(data[j+1]<<16)|(data[j+2]<<8)|(data[j+3]);
    for(; i<64; ++i)
        m[i] = SIG1(m[i-2])+m[i-7]+SIG0(m[i-15])+m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for(i=0; i<64; ++i){
        t1=h+EP1(e)+CH(e,f,g)+k[i]+m[i];
        t2=EP0(a)+MAJ(a,b,c);
        h=g; g=f; f=e; e=d+t1;
        d=c; c=b; b=a; a=t1+t2;
    }

    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

void sha256_init(SHA256_CTX *ctx)
{
    ctx->datalen=0; ctx->bitlen=0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85;
    ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c;
    ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}

void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len)
{
    WORD i;
    for(i=0; i<len; ++i){
        ctx->data[ctx->datalen]=data[i];
        ctx->datalen++;
        if(ctx->datalen==64){
            sha256_transform(ctx,ctx->data);
            ctx->bitlen+=512;
            ctx->datalen=0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, BYTE hash[])
{
    WORD i;
    i=ctx->datalen;
    if(ctx->datalen<56){
        ctx->data[i++]=0x80;
        while(i<56) ctx->data[i++]=0x00;
    } else {
        ctx->data[i++]=0x80;
        while(i<64) ctx->data[i++]=0x00;
        sha256_transform(ctx,ctx->data);
        memset(ctx->data,0,56);
    }
    ctx->bitlen+=ctx->datalen*8;
    ctx->data[63]=ctx->bitlen;      ctx->data[62]=ctx->bitlen>>8;
    ctx->data[61]=ctx->bitlen>>16;  ctx->data[60]=ctx->bitlen>>24;
    ctx->data[59]=ctx->bitlen>>32;  ctx->data[58]=ctx->bitlen>>40;
    ctx->data[57]=ctx->bitlen>>48;  ctx->data[56]=ctx->bitlen>>56;
    sha256_transform(ctx,ctx->data);
    for(i=0; i<4; ++i){
        hash[i]    =(ctx->state[0]>>(24-i*8))&0xff;
        hash[i+4]  =(ctx->state[1]>>(24-i*8))&0xff;
        hash[i+8]  =(ctx->state[2]>>(24-i*8))&0xff;
        hash[i+12] =(ctx->state[3]>>(24-i*8))&0xff;
        hash[i+16] =(ctx->state[4]>>(24-i*8))&0xff;
        hash[i+20] =(ctx->state[5]>>(24-i*8))&0xff;
        hash[i+24] =(ctx->state[6]>>(24-i*8))&0xff;
        hash[i+28] =(ctx->state[7]>>(24-i*8))&0xff;
    }
}

void sha256(const uint8_t *data, size_t len, uint8_t *hash)
{
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx,data,len);
    sha256_final(&ctx,hash);
}

//HMAC-SHA256
void hmac_sha256(const uint8_t *chave, size_t tam_chave,
                 const uint8_t *dados, size_t tam_dados,
                 uint8_t *saida)
{
    uint8_t chave_normalizada[64];
    memset(chave_normalizada, 0, 64);

    if(tam_chave > 64)
        sha256(chave, tam_chave, chave_normalizada);
    else
        memcpy(chave_normalizada, chave, tam_chave);

    uint8_t ipad[64], opad[64];
    for(int i=0; i<64; i++){
        ipad[i] = chave_normalizada[i] ^ 0x36;
        opad[i] = chave_normalizada[i] ^ 0x5C;
    }

    //inner = SHA256(ipad||dados)
    uint8_t inner[32];
    uint8_t *buff_inner = malloc(64 + tam_dados);
    memcpy(buff_inner, ipad, 64);
    memcpy(buff_inner + 64, dados, tam_dados);
    sha256(buff_inner, 64 + tam_dados, inner);
    free(buff_inner);

    //saida = SHA256(opad||inner)
    uint8_t buff_outer[64 + 32];
    memcpy(buff_outer, opad, 64);
    memcpy(buff_outer + 64, inner, 32);
    sha256(buff_outer, 64 + 32, saida);
}

//PBKDF2
void keyDerive(const char *senha, const uint8_t *salt, uint8_t *chave)
{
    uint8_t u[32], t[32];
    int tam_senha = strlen(senha);

    uint8_t buff[20];
    memcpy(buff, salt, 16);
    buff[16]=0; buff[17]=0; buff[18]=0; buff[19]=1;

    hmac_sha256((uint8_t*)senha, tam_senha, buff, 20, u);
    memcpy(t, u, 32);

    for(int i=1; i<100000; i++){
        hmac_sha256((uint8_t*)senha, tam_senha, u, 32, u);
        for(int j=0; j<32; j++) t[j] ^= u[j];
    }

    memcpy(chave, t, 32);
}

//S-BOX
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t invSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

//AES auxiliares
void printHex(const uint8_t *data, int tam){
    for(int i=0; i<tam; i++){
        printf("%02x ", data[i]);
        if((i+1)%16==0) printf("\n");
    }
    printf("\n");
}

static void invSubBytes(uint8_t estado[4][4]){
    for(int l=0; l<4; l++)
        for(int c=0; c<4; c++)
            estado[l][c]=invSbox[estado[l][c]];
}

//mascara de bytes
static void sub_bytes(uint8_t estado[4][4]){
    for(int l=0; l<4; l++)
        for(int c=0; c<4; c++)
            estado[l][c]=sbox[estado[l][c]];
}

static void invShiftRows(uint8_t estado[4][4]){
    uint8_t temp;
    temp=estado[1][3]; estado[1][3]=estado[1][2]; estado[1][2]=estado[1][1]; estado[1][1]=estado[1][0]; estado[1][0]=temp;
    temp=estado[2][0]; estado[2][0]=estado[2][2]; estado[2][2]=temp;
    temp=estado[2][1]; estado[2][1]=estado[2][3]; estado[2][3]=temp;
    temp=estado[3][0]; estado[3][0]=estado[3][1]; estado[3][1]=estado[3][2]; estado[3][2]=estado[3][3]; estado[3][3]=temp;
}

//troca de linhas
static void shiftRows(uint8_t estado[4][4]){
    uint8_t temp;
    temp=estado[1][0]; estado[1][0]=estado[1][1]; estado[1][1]=estado[1][2]; estado[1][2]=estado[1][3]; estado[1][3]=temp;
    temp=estado[2][0]; estado[2][0]=estado[2][2]; estado[2][2]=temp;
    temp=estado[2][1]; estado[2][1]=estado[2][3]; estado[2][3]=temp;
    temp=estado[3][3]; estado[3][3]=estado[3][2]; estado[3][2]=estado[3][1]; estado[3][1]=estado[3][0]; estado[3][0]=temp;
}

//calculo de galois
static uint8_t gmul(uint8_t a, uint8_t b){
    uint8_t res=0;
    for(int i=0; i<8; i++){
        if(b&1) res^=a;
        uint8_t carry=a&0x80;
        a<<=1;
        if(carry) a^=0x1b;
        b>>=1;
    }
    return res;
}

//troca de colunas (decripto)
static void invMixColumns(uint8_t estado[4][4]){
    uint8_t a,b,c,d;
    for(int col=0; col<4; col++){
        a=estado[0][col]; b=estado[1][col]; c=estado[2][col]; d=estado[3][col];
        estado[0][col]=gmul(0x0e,a)^gmul(0x0b,b)^gmul(0x0d,c)^gmul(0x09,d);
        estado[1][col]=gmul(0x09,a)^gmul(0x0e,b)^gmul(0x0b,c)^gmul(0x0d,d);
        estado[2][col]=gmul(0x0d,a)^gmul(0x09,b)^gmul(0x0e,c)^gmul(0x0b,d);
        estado[3][col]=gmul(0x0b,a)^gmul(0x0d,b)^gmul(0x09,c)^gmul(0x0e,d);
    }
}

//troca de colunas
static void mixColumns(uint8_t estado[4][4]){
    uint8_t a,b,c,d;
    for(int col=0; col<4; col++){
        a=estado[0][col]; b=estado[1][col]; c=estado[2][col]; d=estado[3][col];
        estado[0][col]=gmul(0x02,a)^gmul(0x03,b)^c^d;
        estado[1][col]=a^gmul(0x02,b)^gmul(0x03,c)^d;
        estado[2][col]=a^b^gmul(0x02,c)^gmul(0x03,d);
        estado[3][col]=gmul(0x03,a)^b^c^gmul(0x02,d);
    }
}

static void add_round_key(uint8_t estado[4][4], const uint8_t roundKey[16]){
    for(int col=0; col<4; col++)
        for(int lin=0; lin<4; lin++)
            estado[lin][col]^=roundKey[col*4+lin];
}

static const uint8_t rcon[11]={0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

void keyExpansion(const uint8_t *chave, uint8_t roundKey[AES_ROUND_KEYS][16]){
    for(int i=0; i<AES_KEY_SIZE; i++) roundKey[0][i]=chave[i];

    uint8_t temp[4];
    int pw=8;

    while(pw < AES_ROUND_KEYS*4){
        for(int i=0; i<4; i++)
            temp[i]=roundKey[(pw-1)/4][((pw-1)%4)*4+i];

        if(pw%8==0){
            uint8_t t=temp[0]; temp[0]=temp[1]; temp[1]=temp[2]; temp[2]=temp[3]; temp[3]=t;
            for(int i=0; i<4; i++) temp[i]=sbox[temp[i]];
            temp[0]^=rcon[pw/8];
        } else if(pw%8==4){
            for(int i=0; i<4; i++) temp[i]=sbox[temp[i]];
        }

        int bloco=pw/4, off=(pw%4)*4;
        int bant=(pw-8)/4, offant=((pw-8)%4)*4;
        for(int i=0; i<4; i++)
            roundKey[bloco][off+i]=roundKey[bant][offant+i]^temp[i];
        pw++;
    }
}

//espacamento, encher a palavra até 16 bytes
int padding(uint8_t *mensagem, int tam){
    int less=16-(tam%16);
    if(less==0) less=16;
    if(!((tam+less)<=MAX_BUFFER)){
        printf("ERRO! A palavra excede o tamanho maximo!\n");
        return -1;
    }
    for(int i=0; i<less; i++) mensagem[tam+i]=(uint8_t)less;
    return tam+less;
}

int invPadding(uint8_t *cripto, int tam){
    uint8_t value=cripto[tam-1];
    if(value>MAX_BUFFER || value<1){ printf("ERRO! Padding invalido!\n"); return -1; }
    if(value>tam){ printf("ERRO! Padding maior que a mensagem!\n"); return -1; }
    for(int i=0; i<value; i++){
        if(cripto[tam-1-i]!=value){ printf("ERRO! Ultimo byte diferente!\n"); return -1; }
    }
    return tam-value;
}

//funcao "Main" = principal
void AES(const uint8_t *text, const uint8_t roundKeys[AES_ROUND_KEYS][16], uint8_t *cripto){
    uint8_t estado[4][4];
    for(int c=0; c<4; c++) for(int l=0; l<4; l++) estado[l][c]=text[c*4+l];
    add_round_key(estado,roundKeys[0]);
    for(int r=1; r<=AES_ROUNDS-1; r++){
        sub_bytes(estado); shiftRows(estado); mixColumns(estado);
        add_round_key(estado,roundKeys[r]);
    }
    sub_bytes(estado); shiftRows(estado); add_round_key(estado,roundKeys[AES_ROUNDS]);
    for(int c=0; c<4; c++) for(int l=0; l<4; l++) cripto[c*4+l]=estado[l][c];
}

//decripto principal
void invAES(const uint8_t *cripto, const uint8_t roundKeys[AES_ROUND_KEYS][16], uint8_t *text){
    uint8_t estado[4][4];
    for(int c=0; c<4; c++) for(int l=0; l<4; l++) estado[l][c]=cripto[c*4+l];
    add_round_key(estado,roundKeys[AES_ROUNDS]);
    for(int r=AES_ROUNDS-1; r>=1; r--){
        invShiftRows(estado); invSubBytes(estado);
        add_round_key(estado,roundKeys[r]);
        invMixColumns(estado);
    }
    invShiftRows(estado); invSubBytes(estado); add_round_key(estado,roundKeys[0]);
    for(int c=0; c<4; c++) for(int l=0; l<4; l++) text[c*4+l]=estado[l][c];
}
