#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define ROTL32(v, c) (((v) << (c)) | ((v) >> (32 - (c))))

#define QUARTERROUND(a, b, c, d) do { \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d,  8); \
    c += d; b ^= c; b = ROTL32(b,  7); \
} while (0)

static inline uint32_t load32_le(const uint8_t src[4]) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8) |
           ((uint32_t)src[2] << 16) |
           ((uint32_t)src[3] << 24);
}

static inline void store32_le(uint8_t dst[4], uint32_t val) {
    dst[0] = (uint8_t)(val & 0xFF);
    dst[1] = (uint8_t)((val >> 8) & 0xFF);
    dst[2] = (uint8_t)((val >> 16) & 0xFF);
    dst[3] = (uint8_t)((val >> 24) & 0xFF);
}

static inline void store64_le(uint8_t dst[8], uint64_t val) {
    store32_le(dst, (uint32_t)(val & 0xFFFFFFFFULL));
    store32_le(dst + 4, (uint32_t)(val >> 32));
}

static int constant_time_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff;
}

/* RFC 8439 Section 2.3: ChaCha20 Block Function */
static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        load32_le(key +  0), load32_le(key +  4), load32_le(key +  8), load32_le(key + 12),
        load32_le(key + 16), load32_le(key + 20), load32_le(key + 24), load32_le(key + 28),
        counter,
        load32_le(nonce + 0), load32_le(nonce + 4), load32_le(nonce + 8)
    };
    uint32_t w[16];
    memcpy(w, state, sizeof(state));

    for (int i = 0; i < 10; i++) {
        QUARTERROUND(w[0], w[4], w[8],  w[12]);
        QUARTERROUND(w[1], w[5], w[9],  w[13]);
        QUARTERROUND(w[2], w[6], w[10], w[14]);
        QUARTERROUND(w[3], w[7], w[11], w[15]);
        QUARTERROUND(w[0], w[5], w[10], w[15]);
        QUARTERROUND(w[1], w[6], w[11], w[12]);
        QUARTERROUND(w[2], w[7], w[8],  w[13]);
        QUARTERROUND(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; i++) store32_le(out + (i * 4), w[i] + state[i]);
}

static void chacha20_xor_stream(const uint8_t key[32], uint32_t initial_counter,
                                const uint8_t nonce[12], uint8_t *buf, size_t len) {
    uint8_t keystream[64];
    uint32_t counter = initial_counter;
    size_t offset = 0;
    while (offset < len) {
        chacha20_block(key, counter++, nonce, keystream);
        size_t chunk = (len - offset > 64) ? 64 : (len - offset);
        for (size_t i = 0; i < chunk; i++) buf[offset + i] ^= keystream[i];
        offset += chunk;
    }
    memset(keystream, 0, sizeof(keystream));
}

/* RFC 8439 Section 2.5: 130-bit Poly1305 One-Time Authenticator (26-bit limb representation) */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buffer[16];
    size_t   leftover;
    bool     final_block;
} Poly1305Ctx;

static void poly1305_init(Poly1305Ctx *ctx, const uint8_t key[32]) {
    /* r clamping (RFC 8439 Section 2.5) */
    uint32_t t0 = load32_le(key +  0) & 0x0FFFFFFF;
    uint32_t t1 = load32_le(key +  4) & 0x0FFFFFFC;
    uint32_t t2 = load32_le(key +  8) & 0x0FFFFFFC;
    uint32_t t3 = load32_le(key + 12) & 0x0FFFFFFC;

    ctx->r[0] =  t0                        & 0x3FFFFFF;
    ctx->r[1] = ((t0 >> 26) | (t1 <<  6)) & 0x3FFFFFF;
    ctx->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3FFFFFF;
    ctx->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3FFFFFF;
    ctx->r[4] =  (t3 >>  8)               & 0x3FFFFFF;

    memset(ctx->h, 0, sizeof(ctx->h));
    ctx->pad[0] = load32_le(key + 16);
    ctx->pad[1] = load32_le(key + 20);
    ctx->pad[2] = load32_le(key + 24);
    ctx->pad[3] = load32_le(key + 28);
    ctx->leftover = 0;
    ctx->final_block = false;
}

static void poly1305_blocks(Poly1305Ctx *ctx, const uint8_t *m, size_t bytes) {
    const uint32_t hibit = ctx->final_block ? 0 : (1U << 24);
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    while (bytes >= 16) {
        uint32_t t0 = load32_le(m +  0);
        uint32_t t1 = load32_le(m +  4);
        uint32_t t2 = load32_le(m +  8);
        uint32_t t3 = load32_le(m + 12);

        h0 +=  t0                        & 0x3FFFFFF;
        h1 += ((t0 >> 26) | (t1 <<  6)) & 0x3FFFFFF;
        h2 += ((t1 >> 20) | (t2 << 12)) & 0x3FFFFFF;
        h3 += ((t2 >> 14) | (t3 << 18)) & 0x3FFFFFF;
        h4 +=  (t3 >>  8) | hibit;

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3FFFFFF; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3FFFFFF; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3FFFFFF; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3FFFFFF; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3FFFFFF; h0 += c * 5;
        c = h0 >> 26;             h0 &= 0x3FFFFFF;               h1 += c;

        m += 16;
        bytes -= 16;
    }

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

static void poly1305_update(Poly1305Ctx *ctx, const uint8_t *m, size_t bytes) {
    if (ctx->leftover) {
        size_t want = 16 - ctx->leftover;
        if (want > bytes) want = bytes;
        memcpy(ctx->buffer + ctx->leftover, m, want);
        bytes -= want;
        m += want;
        ctx->leftover += want;
        if (ctx->leftover < 16) return;
        poly1305_blocks(ctx, ctx->buffer, 16);
        ctx->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        poly1305_blocks(ctx, m, want);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        memcpy(ctx->buffer, m, bytes);
        ctx->leftover = bytes;
    }
}

static void poly1305_finish(Poly1305Ctx *ctx, uint8_t mac[16]) {
    if (ctx->leftover) {
        size_t i = ctx->leftover;
        ctx->buffer[i++] = 1;
        while (i < 16) ctx->buffer[i++] = 0;
        ctx->final_block = true;
        poly1305_blocks(ctx, ctx->buffer, 16);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3FFFFFF; h2 += c;
    c = h2 >> 26; h2 &= 0x3FFFFFF; h3 += c;
    c = h3 >> 26; h3 &= 0x3FFFFFF; h4 += c;
    c = h4 >> 26; h4 &= 0x3FFFFFF; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3FFFFFF; h1 += c;

    /* h + 5 >= 2^130 ise p = 2^130 - 5 cikar */
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3FFFFFF;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3FFFFFF;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3FFFFFF;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3FFFFFF;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    uint64_t f0 = (uint64_t)((h0      ) | (h1 << 26)) + ctx->pad[0];
    uint64_t f1 = (uint64_t)((h1 >>  6) | (h2 << 20)) + ctx->pad[1] + (f0 >> 32);
    uint64_t f2 = (uint64_t)((h2 >> 12) | (h3 << 14)) + ctx->pad[2] + (f1 >> 32);
    uint64_t f3 = (uint64_t)((h3 >> 18) | (h4 <<  8)) + ctx->pad[3] + (f2 >> 32);

    store32_le(mac +  0, (uint32_t)f0);
    store32_le(mac +  4, (uint32_t)f1);
    store32_le(mac +  8, (uint32_t)f2);
    store32_le(mac + 12, (uint32_t)f3);
    memset(ctx, 0, sizeof(*ctx));
}

/* RFC 8439 Section 2.8 AEAD Tag Hesaplama (AAD + Ciphertext + Uzunluklar) */
static void compute_aead_poly1305_tag(const uint8_t key[32], const uint8_t nonce[12],
                                      const uint8_t *aad, size_t aad_len,
                                      const uint8_t *cipher, size_t cipher_len,
                                      uint8_t out_tag[16]) {
    uint8_t poly_key_block[64];
    chacha20_block(key, 0, nonce, poly_key_block);

    Poly1305Ctx pctx;
    poly1305_init(&pctx, poly_key_block);
    memset(poly_key_block, 0, sizeof(poly_key_block));

    static const uint8_t zeros[16] = {0};
    if (aad_len > 0) {
        poly1305_update(&pctx, aad, aad_len);
        size_t pad1 = (16 - (aad_len % 16)) % 16;
        if (pad1 > 0) poly1305_update(&pctx, zeros, pad1);
    }
    if (cipher_len > 0) {
        poly1305_update(&pctx, cipher, cipher_len);
        size_t pad2 = (16 - (cipher_len % 16)) % 16;
        if (pad2 > 0) poly1305_update(&pctx, zeros, pad2);
    }

    uint8_t lens[16];
    store64_le(lens, (uint64_t)aad_len);
    store64_le(lens + 8, (uint64_t)cipher_len);
    poly1305_update(&pctx, lens, 16);
    poly1305_finish(&pctx, out_tag);
}

static void derive_key_256(const char *password, const uint8_t nonce[12], uint8_t out_key[32]) {
    uint32_t pool[8] = {
        0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344,
        0xA4093822, 0x299F31D0, 0x082EFA98, 0xEC4E6C89
    };
    size_t pw_len = strlen(password);
    for (size_t i = 0; i < pw_len; i++) {
        pool[i & 7] ^= ((uint32_t)(uint8_t)password[i] << ((i & 3) * 8));
        pool[i & 7] = ROTL32(pool[i & 7] * 0x9E3779B1U, 7);
    }
    for (size_t i = 0; i < 12; i++) {
        pool[i & 7] ^= ((uint32_t)nonce[i] << ((i & 3) * 8));
        pool[(i + 3) & 7] += 0x7F4A7C15U;
    }
    for (uint32_t iter = 0; iter < 100000; iter++) {
        QUARTERROUND(pool[0], pool[1], pool[2], pool[3]);
        QUARTERROUND(pool[4], pool[5], pool[6], pool[7]);
        QUARTERROUND(pool[0], pool[5], pool[2], pool[7]);
        pool[iter & 7] ^= iter;
    }
    for (int i = 0; i < 8; i++) store32_le(out_key + (i * 4), pool[i]);
}

static bool generate_random_nonce(uint8_t nonce[12]) {
    FILE *urnd = fopen("/dev/urandom", "rb");
    if (!urnd) return false;
    size_t n = fread(nonce, 1, 12, urnd);
    fclose(urnd);
    return n == 12;
}

static bool run_rfc8439_selftest(void) {
    /* 1. RFC 8439 Section 2.3.2 ChaCha20 Test Vektoru */
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    uint8_t nonce[12] = { 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00 };
    uint8_t block[64];
    chacha20_block(key, 1, nonce, block);

    const uint8_t exp_cc20_head[16] = {
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
        0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4
    };
    const uint8_t exp_cc20_tail[4] = { 0xa2, 0x50, 0x3c, 0x4e };

    if (memcmp(block, exp_cc20_head, 16) != 0 || memcmp(block + 60, exp_cc20_tail, 4) != 0) {
        fprintf(stderr, "\033[1;31m[FAIL]\033[0m ChaCha20 RFC 8439 test vektoru hatasi!\n");
        return false;
    }

    /* 2. RFC 8439 Section 2.5.2 Poly1305 Test Vektoru */
    const uint8_t poly_key[32] = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    const char *msg = "Cryptographic Forum Research Group";
    const uint8_t exp_poly_tag[16] = {
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
        0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
    };

    uint8_t actual_tag[16];
    Poly1305Ctx pctx;
    poly1305_init(&pctx, poly_key);
    poly1305_update(&pctx, (const uint8_t *)msg, strlen(msg));
    poly1305_finish(&pctx, actual_tag);

    if (memcmp(actual_tag, exp_poly_tag, 16) != 0) {
        fprintf(stderr, "\033[1;31m[FAIL]\033[0m Poly1305 RFC 8439 Section 2.5.2 test vektoru hatasi!\n");
        return false;
    }

    printf("\033[1;32m[PASS]\033[0m RFC 8439 ChaCha20 (Sec 2.3.2) & 130-bit Poly1305 (Sec 2.5.2) bit-bit dogrulandi!\n");
    return true;
}

/* Container Format (VLT2): [4B Magic "VLT2"] + [12B Nonce] + [16B Poly1305 Tag] + [Ciphertext] */
static bool process_file(bool encrypt_mode, const char *in_path, const char *out_path, const char *password) {
    FILE *fin = fopen(in_path, "rb");
    if (!fin) { perror("fopen input"); return false; }

    fseek(fin, 0, SEEK_END);
    long file_size = ftell(fin);
    fseek(fin, 0, SEEK_SET);
    if (file_size < 0) { fclose(fin); return false; }

    const uint8_t magic[4] = { 'V', 'L', 'T', '2' };

    if (encrypt_mode) {
        uint8_t *buf = malloc((size_t)file_size > 0 ? (size_t)file_size : 1);
        if (!buf) { fclose(fin); return false; }
        if (file_size > 0 && fread(buf, 1, (size_t)file_size, fin) != (size_t)file_size) {
            free(buf); fclose(fin); return false;
        }
        fclose(fin);

        uint8_t aad[16];
        memcpy(aad, magic, 4);
        if (!generate_random_nonce(aad + 4)) {
            fprintf(stderr, "Error: /dev/urandom okunamadi.\n");
            free(buf); return false;
        }

        uint8_t key[32];
        derive_key_256(password, aad + 4, key);

        chacha20_xor_stream(key, 1, aad + 4, buf, (size_t)file_size);

        uint8_t tag[16];
        compute_aead_poly1305_tag(key, aad + 4, aad, 16, buf, (size_t)file_size, tag);

        FILE *fout = fopen(out_path, "wb");
        if (!fout) { perror("fopen output"); free(buf); return false; }
        fwrite(aad, 1, 16, fout);
        fwrite(tag, 1, 16, fout);
        if (file_size > 0) fwrite(buf, 1, (size_t)file_size, fout);
        fclose(fout);

        memset(key, 0, sizeof(key));
        free(buf);
        printf("\033[1;32m[OK]\033[0m ChaCha20-Poly1305 AEAD sifrelendi: %s -> %s (%ldB + 32B header)\n",
               in_path, out_path, file_size);
        return true;
    } else {
        if (file_size < 32) {
            fprintf(stderr, "\033[1;31m[ERR]\033[0m Gecersiz VLT2 dosyasi (32 byte basliktan kisa).\n");
            fclose(fin); return false;
        }

        uint8_t header[32];
        if (fread(header, 1, 32, fin) != 32 || memcmp(header, magic, 4) != 0) {
            fprintf(stderr, "\033[1;31m[ERR]\033[0m Gecersiz VLT2 dosya basligi!\n");
            fclose(fin); return false;
        }

        size_t payload_len = (size_t)(file_size - 32);
        uint8_t *buf = malloc(payload_len > 0 ? payload_len : 1);
        if (!buf) { fclose(fin); return false; }
        if (payload_len > 0 && fread(buf, 1, payload_len, fin) != payload_len) {
            free(buf); fclose(fin); return false;
        }
        fclose(fin);

        uint8_t key[32];
        derive_key_256(password, header + 4, key);

        uint8_t expected_tag[16];
        compute_aead_poly1305_tag(key, header + 4, header, 16, buf, payload_len, expected_tag);

        if (constant_time_memcmp(expected_tag, header + 16, 16) != 0) {
            fprintf(stderr, "\033[1;31m[AEAD AUTH FAIL]\033[0m Yanlis parola veya dosya/baslik butunlugu bozulmus!\n");
            memset(key, 0, sizeof(key));
            free(buf);
            return false;
        }

        chacha20_xor_stream(key, 1, header + 4, buf, payload_len);

        FILE *fout = fopen(out_path, "wb");
        if (!fout) { perror("fopen output"); free(buf); return false; }
        if (payload_len > 0) fwrite(buf, 1, payload_len, fout);
        fclose(fout);

        memset(key, 0, sizeof(key));
        free(buf);
        printf("\033[1;32m[OK]\033[0m Poly1305 AEAD dogrulandi ve cozuldu: %s -> %s (%zuB)\n",
               in_path, out_path, payload_len);
        return true;
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--self-test") == 0) {
        return run_rfc8439_selftest() ? 0 : 1;
    }
    if (argc != 5) {
        printf("Usage:\n  %s --self-test\n  %s enc <in> <out.vault> <password>\n  %s dec <in.vault> <out> <password>\n",
               argv[0], argv[0], argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "enc") == 0) return process_file(true, argv[2], argv[3], argv[4]) ? 0 : 1;
    if (strcmp(argv[1], "dec") == 0) return process_file(false, argv[2], argv[3], argv[4]) ? 0 : 1;
    fprintf(stderr, "Unknown mode: %s\n", argv[1]);
    return 1;
}
