// Send microphone packets through the real LiSendMicrophoneOpusDataEx() over
// loopback and decrypt them the way the host does (AES-128-CBC with standard
// PKCS7 padding, which strips exactly one padding block). The decrypted
// payload must be exactly the Opus bytes that were sent, and the caller's
// buffer must not be written to.
#include "../src/MicrophoneStream.c"

#include <openssl/evp.h>

char* RemoteAddrString;
struct sockaddr_storage RemoteAddr;
struct sockaddr_storage LocalAddr;
SOCKADDR_LEN AddrLen;
STREAM_CONFIGURATION StreamConfig;
CONNECTION_LISTENER_CALLBACKS ListenerCallbacks;
uint16_t MicPortNumber;
uint32_t EncryptionFeaturesEnabled;

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static int hostDecrypt(const unsigned char* key, uint32_t keyId, uint16_t sequence,
                       const unsigned char* cipher, int cipherLength, unsigned char* plain) {
    unsigned char iv[16] = {0};
    uint32_t ivSeq = BE32(keyId + sequence);
    int updateLength = 0, finalLength = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int ok;

    memcpy(iv, &ivSeq, sizeof(ivSeq));
    ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv) == 1 &&
         EVP_CIPHER_CTX_set_padding(ctx, 1) == 1 &&
         EVP_DecryptUpdate(ctx, plain, &updateLength, cipher, cipherLength) == 1 &&
         EVP_DecryptFinal_ex(ctx, plain + updateLength, &finalLength) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? updateLength + finalLength : -1;
}

int main(void) {
    static const int lengths[] = {1, 15, 16, 17, 31, 32, 33, 60, 255, 256, 1371, 1375};
    struct sockaddr_in* remote = (struct sockaddr_in*)&RemoteAddr;
    struct sockaddr_in* local = (struct sockaddr_in*)&LocalAddr;
    struct sockaddr_in receiverAddr;
    socklen_t receiverLength = sizeof(receiverAddr);
    uint32_t keyId;
    SOCKET receiver;
    size_t i;

    for (i = 0; i < sizeof(StreamConfig.remoteInputAesKey); i++) {
        StreamConfig.remoteInputAesKey[i] = (char)(0x11 * i + 3);
        StreamConfig.remoteInputAesIv[i] = (char)(0x07 * i + 1);
    }
    memcpy(&keyId, StreamConfig.remoteInputAesIv, sizeof(keyId));
    keyId = BE32(keyId);

    receiver = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(receiver != INVALID_SOCKET);
    memset(&receiverAddr, 0, sizeof(receiverAddr));
    receiverAddr.sin_family = AF_INET;
    receiverAddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(receiver, (struct sockaddr*)&receiverAddr, sizeof(receiverAddr)) == 0);
    CHECK(getsockname(receiver, (struct sockaddr*)&receiverAddr, &receiverLength) == 0);
    {
        struct timeval timeout = {2, 0};
        CHECK(setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    }

    remote->sin_family = AF_INET;
    remote->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    local->sin_family = AF_INET;
    local->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    AddrLen = sizeof(struct sockaddr_in);
    MicPortNumber = ntohs(receiverAddr.sin_port);
    EncryptionFeaturesEnabled = SS_ENC_MICROPHONE;

    CHECK(initializeMicrophoneStream() == 0);

    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        int n = lengths[i];
        unsigned char opus[MAX_MIC_PACKET_SIZE + 16];
        unsigned char received[MAX_MIC_PACKET_SIZE + 64];
        unsigned char plain[MAX_MIC_PACKET_SIZE + 64];
        MICROPHONE_PACKET_HEADER header;
        int cipherLength, plainLength, sent, j;
        ssize_t got;

        memset(opus, 0xA5, sizeof(opus));
        for (j = 0; j < n; j++) {
            opus[j] = (unsigned char)(j * 31 + n);
        }

        sent = LiSendMicrophoneOpusDataEx(opus, n, 960);
        CHECK(sent == (int)sizeof(header) + ROUND_TO_PKCS7_PADDED_LEN(n));

        // The bytes after the Opus data belong to the caller and must stay untouched.
        for (j = n; j < (int)sizeof(opus); j++) {
            CHECK(opus[j] == 0xA5);
        }

        got = recv(receiver, (char*)received, sizeof(received), 0);
        CHECK(got > (ssize_t)sizeof(header));
        if (got <= (ssize_t)sizeof(header)) {
            continue;
        }
        memcpy(&header, received, sizeof(header));
        cipherLength = (int)got - (int)sizeof(header);

        // Exactly one standard PKCS7 padding block.
        CHECK(cipherLength == ROUND_TO_PKCS7_PADDED_LEN(n));
        CHECK(cipherLength % 16 == 0);

        plainLength = hostDecrypt((unsigned char*)StreamConfig.remoteInputAesKey, keyId,
                                  LE16(header.sequenceNumber),
                                  received + sizeof(header), cipherLength, plain);
        CHECK(plainLength == n);
        CHECK(plainLength == n && memcmp(plain, opus, n) == 0);

        printf("send returned %d; opus %4d bytes -> ciphertext %4d bytes -> decrypted %4d bytes\n", sent, n, cipherLength, plainLength);
    }

    {
        // The largest payload whose padded ciphertext still fits in one packet is
        // 1375 bytes; a larger one is refused rather than sent truncated.
        unsigned char opus[1376] = {0};
        CHECK(LiSendMicrophoneOpusDataEx(opus, sizeof(opus), 960) == -1);
    }

    destroyMicrophoneStream();
    closeSocket(receiver);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("microphone encryption: all checks passed\n");
    return 0;
}
