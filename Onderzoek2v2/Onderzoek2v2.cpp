// Onderzoek2v2.cpp
// Meet per methode: gemiddelde encrypt- en decrypt/verify-tijd + grootte origineel vs. versleuteld/gehasht bericht.
//
// Hoe werkt het programma in het kort?
//   1. Je geeft een zin en een aantal tests (bv. 10000).
//   2. Per methode (AES, ChaCha20, RSA, HMAC, CMAC, Poly1305) wordt de zin steeds opnieuw
//      versleuteld en weer ontsleuteld (bij een MAC: code maken en controleren).
//   3. Voor elke methode wordt de tijd gemeten en in een tabel getoond.
//
// Projectbestanden: Onderzoek2v2.cpp, Encryption.h, Integrity.h
//
// Dit programma werkt op Windows en Linux. Het enige wat je nodig hebt is OpenSSL 3.x
// (met de ontwikkelbestanden/headers) en een C++17-compiler.
//
// Compileren op Linux:
//   sudo apt install build-essential libssl-dev
//   g++ -std=c++17 -O2 Onderzoek2v2.cpp -o onderzoek -lssl -lcrypto
//
// Compileren op Windows (Visual Studio + vcpkg):
//   vcpkg install openssl:x64-windows
//   daarna in Visual Studio: vcpkg-integratie aan (vcpkg integrate install) en bouwen in Release.
//
// Of op beide systemen met CMake: zie CMakeLists.txt.
//
// Gebruik:  ./onderzoek "Mijn testzin" 10000      (Linux)
//           Onderzoek2v2.exe "Mijn testzin" 10000 (Windows)
//           (zonder argumenten vraagt het programma erom)

#include <algorithm>
#include <chrono>       // tijd meten
#include <cstdlib>      // atoi (tekst omzetten naar een getal)
#include <functional>   // std::function (een functie in een variabele bewaren)
#include <iomanip>      // opmaak van de uitvoer (kolombreedtes, decimalen)
#include <iostream>
#include <string>
#include <vector>

#include "Encryption.h"
#include "Integrity.h"

// =====================================================================
//  Benchmark
// =====================================================================

// Eén te testen methode: een naam plus twee functies.
struct Method {
    std::string name;
    // encrypt: zin -> bytes die over het netwerk gaan (versleuteld, of bericht + mac)
    std::function<std::string(const std::string&)> encrypt;
    // decrypt: ontvangen bytes -> originele zin (bij MAC: controleert de mac, gooit bij mismatch)
    std::function<std::string(const std::string&)> decrypt;
};

// steady_clock is een klok die nooit terugspringt, handig voor tijdmetingen.
using Clock = std::chrono::steady_clock;

// Resultaat van een meting: gemiddelde, kleinste en grootste tijd (in microseconden).
struct Stats { double avg, mn, mx; };

// Voert 'op' (de te meten bewerking) 'runs' keer uit en meet elke keer hoe lang het duurt.
static Stats measure(int runs, const std::function<void()>& op) {
    op();   // warm-up: eerste keer is vaak trager (cache, initialisatie), die tellen we niet mee
    double total = 0, mn = 1e300, mx = 0;
    for (int i = 0; i < runs; ++i) {
        auto t0 = Clock::now();   // starttijd
        op();
        auto t1 = Clock::now();   // eindtijd
        double ns = (double)std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count();
        total += ns;
        mn = (std::min)(mn, ns);
        mx = (std::max)(mx, ns);
    }
    return { total / runs / 1000.0, mn / 1000.0, mx / 1000.0 };   // in microseconden (ns / 1000)
}

// Print de kop van de tabel en een korte uitleg erboven.
static void printHeader(const std::string& text, int runs) {
    std::cout << "\nZin: \"" << text << "\"\n"
        << "Aantal tests per methode: " << runs << "\n"
        << "Tijden in microseconden (us). Bij MACs is 'Decrypt' = mac verifieren.\n\n";

    std::cout << std::left << std::setw(20) << "Methode"
        << std::right << std::setw(8) << "Orig."       // grootte van de originele zin
        << std::setw(8) << "Result."                   // grootte na versleutelen / mac toevoegen
        << std::setw(8) << "Overh."                    // overhead = verschil tussen die twee
        << std::setw(12) << "Enc gem."
        << std::setw(12) << "Dec gem."
        << std::setw(12) << "Enc min" << std::setw(10) << "Enc max"
        << std::setw(12) << "Dec min" << std::setw(10) << "Dec max"
        << "   Klopt\n";
    std::cout << std::string(124, '-') << "\n";
}

// Test één methode en print één regel in de tabel.
static void runBenchmark(const Method& m, const std::string& text, int runs) {
    try {
        // Eerst een controle: komt na versleutelen en ontsleutelen dezelfde zin terug?
        std::string packet = m.encrypt(text);
        std::string back = m.decrypt(packet);
        bool ok = (back == text);

        // Daarna de tijdmeting van encrypt en decrypt
        std::string sink;   // voorkomt dat de compiler het resultaat wegoptimaliseert
        Stats enc = measure(runs, [&] { sink = m.encrypt(text); });
        Stats dec = measure(runs, [&] { sink = m.decrypt(packet); });

        // Overhead = hoeveel bytes het pakket groter is dan de originele zin
        long long overhead = (long long)packet.size() - (long long)text.size();
        std::cout << std::left << std::setw(20) << m.name
            << std::right << std::setw(6) << text.size() << " B"
            << std::setw(6) << packet.size() << " B"
            << std::setw(6) << std::showpos << overhead << std::noshowpos << " B"   // showpos = plusteken tonen
            << std::fixed << std::setprecision(3)                                    // 3 cijfers achter de komma
            << std::setw(12) << enc.avg
            << std::setw(12) << dec.avg
            << std::setw(12) << enc.mn << std::setw(10) << enc.mx
            << std::setw(12) << dec.mn << std::setw(10) << dec.mx
            << "   " << (ok ? "OK" : "FOUT") << "\n";
    }
    catch (const std::exception& e) {
        // Gaat er iets mis (bv. RSA-bericht te lang), dan tonen we de fout en gaan door met de volgende methode
        std::cout << std::left << std::setw(20) << m.name << " FOUT: " << e.what() << "\n";
    }
}

// Controleert een pakket "bericht + hex-mac": splitst, berekent de mac opnieuw, vergelijkt.
// macLen = lengte van de mac in tekens (HMAC: 64, CMAC en Poly1305: 32).
static std::string verifyMac(const std::string& packet, size_t macLen,
    const std::function<std::string(const std::string&)>& compute) {
    if (packet.size() < macLen) throw std::runtime_error("pakket te klein");
    std::string msg = packet.substr(0, packet.size() - macLen);   // voorste deel = het bericht
    std::string mac = packet.substr(packet.size() - macLen);      // achterste deel = de mac
    if (compute(msg) != mac) throw std::runtime_error("MAC komt niet overeen");
    return msg;
}

// =====================================================================
//  main
// =====================================================================
int main(int argc, char* argv[]) {
    std::string text;
    int runs = 0;

    // Invoer: via de opdrachtregel (argumenten) of anders door het programma te vragen
    if (argc >= 3) {
        text = argv[1];
        runs = std::atoi(argv[2]);
    }
    else {
        std::cout << "Zin om te testen: ";
        std::getline(std::cin, text);
        std::cout << "Aantal tests: ";
        std::cin >> runs;
    }
    if (runs <= 0) { std::cerr << "Aantal tests moet > 0 zijn.\n"; return 1; }

    Encryption crypto;
    std::vector<Method> methods;   // lijst met alle methoden die we gaan testen

    // --- Encryptie ---
    // Elke methode wordt toegevoegd met een naam, een encrypt-functie en een decrypt-functie.
    // [&] betekent: de functie mag de variabele 'crypto' gebruiken.
    methods.push_back({ "AES-256-CBC",
        [&](const std::string& s) { return crypto.aesEncrypt(s); },
        [&](const std::string& c) { return crypto.aesDecrypt(c); } });
    methods.push_back({ "ChaCha20",
        [&](const std::string& s) { return crypto.chacha20Encrypt(s); },
        [&](const std::string& c) { return crypto.chacha20Decrypt(c); } });

    // --- RSA-2048 OAEP (zit in Encryption.h). Sleutelpaar wordt eenmalig vooraf gemaakt, dus niet meegemeten. ---
    crypto.rsaGenerateKey(2048);
    methods.push_back({ "RSA-2048 OAEP",
        [&](const std::string& s) { return crypto.rsaEncrypt(s); },
        [&](const std::string& c) { return crypto.rsaDecrypt(c); } });

    // --- Integriteit: packet = bericht + mac (hex-tekst); "decrypt" = mac opnieuw berekenen en vergelijken ---
    // Sleutel: 64 hex-tekens, zoals in config.json (hier een vaste testsleutel).
    Integrity integrity("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    // Korte namen voor de drie MAC-berekeningen
    auto hmac = [&](const std::string& s) { return integrity.computeHMAC_SHA256(s); };
    auto cmac = [&](const std::string& s) { return integrity.computeCMAC(s); };
    auto poly = [&](const std::string& s) { return integrity.computePoly1305(s); };

    // "encrypt" = bericht + mac erachter plakken; "decrypt" = mac controleren en bericht teruggeven.
    // [=] betekent: kopieer de gebruikte variabelen (hmac, cmac, poly) in de functie.
    methods.push_back({ "HMAC-SHA256 (hex)",
        [=](const std::string& s) { return s + hmac(s); },
        [=](const std::string& p) { return verifyMac(p, 64, hmac); } });
    methods.push_back({ "CMAC AES-256 (hex)",
        [=](const std::string& s) { return s + cmac(s); },
        [=](const std::string& p) { return verifyMac(p, 32, cmac); } });
    methods.push_back({ "Poly1305 (hex)",
        [=](const std::string& s) { return s + poly(s); },
        [=](const std::string& p) { return verifyMac(p, 32, poly); } });

    // Print de tabel: eerst de kop, daarna één regel per methode
    printHeader(text, runs);
    for (const auto& m : methods) runBenchmark(m, text, runs);

    return 0;
}