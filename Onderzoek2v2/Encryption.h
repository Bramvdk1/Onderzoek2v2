#pragma once
// Encryption.h  (versie voor Windows EN Linux)
// Deze klasse bevat drie manieren om tekst te versleutelen (encrypt) en weer te ontsleutelen (decrypt):
//   1. AES-256-CBC
//   2. ChaCha20
//   3. RSA-2048 met OAEP
//
// Alles gebeurt nu met OpenSSL (versie 3.x). Er worden geen Windows-bibliotheken meer gebruikt,
// dus dezelfde code compileert op Windows en op Linux.

#include <cstdint>      // vaste getalgroottes, bv. uint8_t (altijd 1 byte)
#include <cstring>      // memcpy (bytes kopiëren)
#include <memory>       // unique_ptr (ruimt geheugen automatisch op)
#include <stdexcept>    // runtime_error (foutmeldingen via exceptions)
#include <string>
#include <vector>

#include <openssl/err.h>    // foutmeldingen van OpenSSL
#include <openssl/evp.h>    // algemene OpenSSL-functies voor versleutelen (EVP = "envelope")
#include <openssl/rand.h>   // veilige random-generator (voor de ChaCha20-nonce)
#include <openssl/rsa.h>    // alleen voor RSA_PKCS1_OAEP_PADDING en de EVP_PKEY_CTX_set_rsa_* macro's

class Encryption {
public:
    // Constructor: vult de sleutels met vaste TESTWAARDEN.
    // AES- en ChaCha20-sleutel zijn 32 bytes: 1, 2, 3, ... 32.
    // De AES-IV is 16 bytes: 10, 20, 30, ... 160.
    // Let op: in een echt systeem gebruik je nooit zulke voorspelbare sleutels.
    Encryption() {
        for (int i = 0; i < 32; ++i) aesKey_[i] = chachaKey_[i] = static_cast<uint8_t>(i + 1);
        for (int i = 0; i < 16; ++i) aesIv_[i] = static_cast<uint8_t>((i + 1) * 10);
    }

    // ------------------------------------------------------------------
    //  AES-256-CBC
    //  AES is een blokcijfer: het versleutelt blokken van 16 bytes.
    //  Als de tekst niet precies in blokken past, wordt "padding" toegevoegd.
    //  Daardoor is de uitvoer altijd een veelvoud van 16 bytes.
    // ------------------------------------------------------------------
    std::string aesEncrypt(const std::string& plain) const {
        CipherCtxPtr ctx = makeCipherCtx();

        // Cijfer, sleutel en IV instellen. Padding staat bij OpenSSL standaard aan.
        if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, aesKey_, aesIv_) != 1)
            throw std::runtime_error("AES: encrypt_init mislukt" + opensslError());

        // De uitvoer kan maximaal 1 blok (16 bytes) groter zijn dan de invoer (door de padding)
        std::vector<unsigned char> out(plain.size() + 16);
        int len1 = 0, len2 = 0;

        // "Update" versleutelt de data, "Final" versleutelt het laatste blok inclusief padding
        if (EVP_EncryptUpdate(ctx.get(), out.data(), &len1,
            reinterpret_cast<const unsigned char*>(plain.data()), static_cast<int>(plain.size())) != 1)
            throw std::runtime_error("AES: encrypt mislukt" + opensslError());
        if (EVP_EncryptFinal_ex(ctx.get(), out.data() + len1, &len2) != 1)
            throw std::runtime_error("AES: encrypt (final) mislukt" + opensslError());

        return std::string(reinterpret_cast<char*>(out.data()), static_cast<size_t>(len1 + len2));
    }

    // Ontsleutelen werkt precies andersom. Final controleert ook of de padding klopt;
    // bij een beschadigd bericht of verkeerde sleutel volgt een exception.
    std::string aesDecrypt(const std::string& cipher) const {
        CipherCtxPtr ctx = makeCipherCtx();

        if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, aesKey_, aesIv_) != 1)
            throw std::runtime_error("AES: decrypt_init mislukt" + opensslError());

        std::vector<unsigned char> out(cipher.size() + 16);
        int len1 = 0, len2 = 0;

        if (EVP_DecryptUpdate(ctx.get(), out.data(), &len1,
            reinterpret_cast<const unsigned char*>(cipher.data()), static_cast<int>(cipher.size())) != 1)
            throw std::runtime_error("AES: decrypt mislukt" + opensslError());
        if (EVP_DecryptFinal_ex(ctx.get(), out.data() + len1, &len2) != 1)
            throw std::runtime_error("AES: decrypt (final) mislukt (verkeerde sleutel of beschadigd bericht)" + opensslError());

        std::string result(reinterpret_cast<char*>(out.data()), static_cast<size_t>(len1 + len2));
        OPENSSL_cleanse(out.data(), out.size());   // tijdelijke buffer veilig leegmaken
        return result;
    }

    // ------------------------------------------------------------------
    //  ChaCha20   -   formaat: [12-byte nonce][ciphertext]
    //  ChaCha20 is een stroomcijfer: het maakt een lange reeks "willekeurige" bytes
    //  (de keystream) en doet die XOR met de tekst. Er is dus geen padding nodig:
    //  de uitvoer is even lang als de invoer, plus 12 bytes nonce.
    //  De nonce ("number used once") is bij elk bericht anders en wordt vooraan meegestuurd,
    //  zodat de ontvanger kan ontsleutelen.
    //  De teller begint bij 1 (zoals in de standaard RFC 8439). OpenSSL verwacht een IV van
    //  16 bytes: eerst de teller (4 bytes), daarna de nonce (12 bytes).
    // ------------------------------------------------------------------
    std::string chacha20Encrypt(const std::string& plain) const {
        // Maak een willekeurige nonce van 12 bytes
        uint8_t nonce[12];
        if (RAND_bytes(nonce, sizeof(nonce)) != 1) return std::string();   // 1 = gelukt

        std::string cipher = chacha20Xor(nonce, plain);

        // Zet het pakket in elkaar: eerst de nonce, daarna de versleutelde bytes
        std::string out;
        out.reserve(12 + cipher.size());
        out.append(reinterpret_cast<char*>(nonce), 12);
        out.append(cipher);
        return out;
    }

    std::string chacha20Decrypt(const std::string& cipher) const {
        // Een geldig pakket is minimaal 12 bytes (de nonce)
        if (cipher.size() < 12) return std::string();
        const uint8_t* nonce = reinterpret_cast<const uint8_t*>(cipher.data());   // eerste 12 bytes = nonce
        // De rest = versleutelde tekst. XOR met dezelfde keystream geeft de originele tekst terug.
        return chacha20Xor(nonce, cipher.substr(12));
    }

    // ------------------------------------------------------------------
    //  RSA-2048 met OAEP-padding (SHA-256), via OpenSSL 3.x EVP-API
    //  RSA werkt met een sleutelpaar: een publieke sleutel (om te versleutelen)
    //  en een private sleutel (om te ontsleutelen).
    //  Versleutelt met de publieke sleutel, ontsleutelt met de private sleutel.
    //  Maximale invoer: 256 - 2*32 - 2 = 190 bytes. Uitvoer is altijd 256 bytes.
    // ------------------------------------------------------------------

    // Maakt een nieuw sleutelpaar (duurt ca. 0,1 - 1 s). Wordt automatisch aangeroepen bij het
    // eerste gebruik van rsaEncrypt/rsaDecrypt, maar je kunt het ook vooraf doen.
    void rsaGenerateKey(unsigned int bits = 2048) {
        EVP_PKEY* raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(bits));
        if (!raw) throw std::runtime_error("RSA: sleutelgeneratie mislukt" + opensslError());
        rsaKey_.reset(raw);   // de unique_ptr neemt de sleutel over en ruimt hem later zelf op
    }

    // Hoeveel bytes mag een bericht maximaal zijn om met RSA-OAEP te versleutelen?
    size_t rsaMaxPlainSize() {
        ensureRsaKey();
        return static_cast<size_t>(EVP_PKEY_get_size(rsaKey_.get())) - 2 * 32 - 2;
    }

    std::string rsaEncrypt(const std::string& plain) {
        // RSA kan maar korte berichten aan, dus eerst de lengte controleren
        if (plain.size() > rsaMaxPlainSize())
            throw std::runtime_error("RSA: bericht te lang (max " + std::to_string(rsaMaxPlainSize()) + " bytes)");

        RsaCtxPtr ctx = makeRsaCtx();   // "context" = werkomgeving voor één bewerking
        if (EVP_PKEY_encrypt_init(ctx.get()) <= 0) throw std::runtime_error("RSA: encrypt_init mislukt" + opensslError());
        setOaep(ctx.get());

        const unsigned char* in = reinterpret_cast<const unsigned char*>(plain.data());

        // 1e aanroep: grootte van de uitvoer opvragen, 2e aanroep: echt versleutelen
        size_t outLen = 0;
        if (EVP_PKEY_encrypt(ctx.get(), nullptr, &outLen, in, plain.size()) <= 0)
            throw std::runtime_error("RSA: encrypt (grootte) mislukt" + opensslError());

        std::vector<unsigned char> out(outLen);
        if (EVP_PKEY_encrypt(ctx.get(), out.data(), &outLen, in, plain.size()) <= 0)
            throw std::runtime_error("RSA: encrypt mislukt" + opensslError());

        return std::string(reinterpret_cast<char*>(out.data()), outLen);
    }

    // Gooit een exception als het bericht beschadigd is of de padding niet klopt.
    std::string rsaDecrypt(const std::string& cipher) {
        RsaCtxPtr ctx = makeRsaCtx();
        if (EVP_PKEY_decrypt_init(ctx.get()) <= 0) throw std::runtime_error("RSA: decrypt_init mislukt" + opensslError());
        setOaep(ctx.get());

        const unsigned char* in = reinterpret_cast<const unsigned char*>(cipher.data());

        // Zelfde twee stappen als bij versleutelen: eerst grootte, dan echt ontsleutelen
        size_t outLen = 0;
        if (EVP_PKEY_decrypt(ctx.get(), nullptr, &outLen, in, cipher.size()) <= 0)
            throw std::runtime_error("RSA: decrypt (grootte) mislukt" + opensslError());

        std::vector<unsigned char> out(outLen);
        if (EVP_PKEY_decrypt(ctx.get(), out.data(), &outLen, in, cipher.size()) <= 0)
            throw std::runtime_error("RSA: decrypt mislukt (verkeerde sleutel of beschadigd bericht)" + opensslError());

        std::string result(reinterpret_cast<char*>(out.data()), outLen);
        OPENSSL_cleanse(out.data(), out.size());   // tijdelijke buffer veilig leegmaken
        return result;
    }

private:
    // De sleutels en de IV die de constructor heeft ingevuld
    uint8_t aesKey_[32];
    uint8_t aesIv_[16];
    uint8_t chachaKey_[32];

    // --- Hulpmiddelen ---
    // unique_ptr's met OpenSSL-deleters: alles wordt automatisch opgeruimd, ook bij een exception
    struct CipherCtxDeleter { void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); } };
    struct RsaKeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
    struct RsaCtxDeleter { void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); } };
    using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;
    using RsaKeyPtr = std::unique_ptr<EVP_PKEY, RsaKeyDeleter>;
    using RsaCtxPtr = std::unique_ptr<EVP_PKEY_CTX, RsaCtxDeleter>;

    RsaKeyPtr rsaKey_;   // bevat zowel publieke als private sleutel; leeg tot eerste gebruik

    // Laatste OpenSSL-foutmelding als tekst (": ..." of leeg)
    static std::string opensslError() {
        unsigned long err = ERR_get_error();
        if (!err) return std::string();
        char buf[256] = { 0 };
        ERR_error_string_n(err, buf, sizeof(buf));
        return std::string(": ") + buf;
    }

    // Maakt een nieuwe werkomgeving voor AES of ChaCha20
    static CipherCtxPtr makeCipherCtx() {
        CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
        if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new mislukt" + opensslError());
        return ctx;
    }

    // Versleutelt OF ontsleutelt met ChaCha20 (XOR is zijn eigen omgekeerde).
    // Gebruikt de ChaCha20-sleutel, de meegegeven nonce (12 bytes) en teller 1.
    std::string chacha20Xor(const uint8_t nonce[12], const std::string& in) const {
        // OpenSSL-IV voor ChaCha20: [teller 4 bytes, little-endian][nonce 12 bytes]
        uint8_t iv[16] = { 1, 0, 0, 0 };   // teller = 1
        memcpy(iv + 4, nonce, 12);

        CipherCtxPtr ctx = makeCipherCtx();
        if (EVP_EncryptInit_ex(ctx.get(), EVP_chacha20(), nullptr, chachaKey_, iv) != 1)
            throw std::runtime_error("ChaCha20: init mislukt" + opensslError());

        // Stroomcijfer: de uitvoer is net zo lang als de invoer
        std::vector<unsigned char> out(in.size() + 16);   // +16 voor de zekerheid
        int len1 = 0, len2 = 0;
        if (EVP_EncryptUpdate(ctx.get(), out.data(), &len1,
            reinterpret_cast<const unsigned char*>(in.data()), static_cast<int>(in.size())) != 1)
            throw std::runtime_error("ChaCha20: update mislukt" + opensslError());
        if (EVP_EncryptFinal_ex(ctx.get(), out.data() + len1, &len2) != 1)
            throw std::runtime_error("ChaCha20: final mislukt" + opensslError());

        std::string result(reinterpret_cast<char*>(out.data()), static_cast<size_t>(len1 + len2));
        OPENSSL_cleanse(out.data(), out.size());   // tijdelijke buffer veilig leegmaken
        return result;
    }

    // --- RSA interne hulpmiddelen ---

    // Maakt het sleutelpaar alleen aan als het er nog niet is
    void ensureRsaKey() {
        if (!rsaKey_) rsaGenerateKey();
    }

    // Maakt een nieuwe werkomgeving (context) voor één RSA-bewerking
    RsaCtxPtr makeRsaCtx() {
        ensureRsaKey();
        RsaCtxPtr ctx(EVP_PKEY_CTX_new(rsaKey_.get(), nullptr));
        if (!ctx) throw std::runtime_error("RSA: EVP_PKEY_CTX_new mislukt" + opensslError());
        return ctx;
    }

    // OAEP met SHA-256 (zowel voor de hash als voor MGF1)
    // OAEP is de padding-methode die RSA veilig maakt voor tekst.
    static void setOaep(EVP_PKEY_CTX* ctx) {
        if (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0)
            throw std::runtime_error("RSA: OAEP-instellingen mislukt" + opensslError());
    }
};
