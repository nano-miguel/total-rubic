// src/ui/unit.ui/unit_encryptor_ui.h
#ifndef UI_UNIT_ENCRYPTOR_UI_H
#define UI_UNIT_ENCRYPTOR_UI_H

#include <string>
#include <vector>
#include <atomic>
#include <memory>
#include <functional>
#include "../../cipher/unit_encryptor.h"
#include "../../keygest/key_manager.h"
#include "../util/progress_bar.h"
#include "unit_events.h"

class UnitEncryptorUI {
private:
    UnitEncryptor& core_;
    KeyManager* keyManager_;
    std::string currentKeyName;
    inline static UnitEncryptorUI* instance = nullptr;

    static void signalHandler(int signal);
    static void setupSignalHandlers();
    
    std::string getInput(const std::string& prompt);
    void waitForEnter();
    void menu_line(const std::string& marker, const std::string& label);
    void onCoreLog(LogLevel level, LogEvent event, const std::string& data);
    void onCoreProgress(uint64_t current, uint64_t total, double speed);

    std::string selectKeyFromManager();
    Botan::secure_vector<uint8_t> getMasterKey();

    void showConfigMenu();
    void renderConfigDetails(UnitSettings& settings, CustCfg& custom, const SystemCfg& fixed);
    
    void renderProcessConfirmation(const StorUnit& unit, bool encrypt, const std::string& keyword);
    void printStats(const UnitEncryptor::Stats& stats);
    
    // Helpers para bajar complejidad de processUnit
    bool checkPreconditions(StorUnit& unit, bool encrypt); // <-- QUITADO EL CONST AQUÍ
    void handleSuccess(StorUnit& unit, bool encrypt, bool delegating);
    bool processUnit(StorUnit& unit, bool encrypt);
    
    static const char* getDevTypeColor(DevType type);

    void showFormatMenu(StorUnit& unit);
    void renderUnitMenu(const StorUnit& u);
    
    // Helpers para handleUnitMenuChoice (bajar complejidad)
    void unitMenu(StorUnit& u);
    void handleUnitMenuChoice(const std::string& c, StorUnit& u);
    void actionEncryptDecrypt(StorUnit& u);
    void actionMount(StorUnit& u);
    void actionUnmount(StorUnit& u);
    void actionFormat(StorUnit& u);
    void actionRestoreBackup(StorUnit& u);

    // Helpers para renderMainMenu (bajar complejidad)
    void renderMainMenu(const std::vector<StorUnit>& units);
    void printUnitList(const std::vector<StorUnit>& units);
    void printSingleUnit(const StorUnit& u, size_t i);
    void handleMainMenuChoice(const std::string& c, std::vector<StorUnit>& units);

public:
    UnitEncryptorUI(UnitEncryptor& core, KeyManager* km);
    ~UnitEncryptorUI();
    void showMenu();
};

#endif // UI_UNIT_ENCRYPTOR_UI_H
