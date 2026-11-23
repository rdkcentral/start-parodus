/*
* If not stated otherwise in this file or this component's LICENSE file the
* following copyright and licenses apply:
*
* Copyright 2024 RDK Management
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

#include <gtest/gtest.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <map>
#include <string>

extern "C" {
#include "rfcapi.h"
#include "rdk_logger.h"
#include "secure_wrapper.h"
#include "rdkv_imp.h"
}

namespace
{
std::map<std::string, std::string> g_rfcValues;
std::string g_launchedCommand;
int g_systemResult = 0;
/* Mirrors HWMAC_FILE in rdkv_imp.c, which is not visible to this file. */
const char *const macAddressFile = "/tmp/.macAddress";
const char *const webpaDefaultConfigFile = "/etc/webpa_cfg.json";
const char *const webpaOverrideConfigFile = "/opt/webpa_cfg.json";
const char *const partnerIdFile = "/opt/www/authService/partnerId3.dat";
const char *const previousRebootInfoFile = "/opt/secure/reboot/previousreboot.info";
const char *const versionInfoFile = "/version.txt";
/* Saved in SetUp and restored in TearDown so tests leave the host unchanged. */
const char *const systemFiles[] = {macAddressFile, webpaDefaultConfigFile, webpaOverrideConfigFile,
                                    partnerIdFile, previousRebootInfoFile, versionInfoFile};
}

/* Test doubles for external calls made by rdkv_imp.c. */
extern "C" {

int getRFCParameter(char *pRequestorName, char *pRFCParamName, RFC_ParamData_t *paramData)
{
    (void)pRequestorName;
    std::map<std::string, std::string>::const_iterator it = g_rfcValues.find(pRFCParamName);
    if (it != g_rfcValues.end())
    {
        snprintf(paramData->value, sizeof(paramData->value), "%s", it->second.c_str());
    }
    return 0;
}

int system(const char *command)
{
    g_launchedCommand = command != NULL ? command : "";
    return g_systemResult;
}

int v_secure_system(const char *format, ...)
{
    (void)format;
    return 0;
}

int rdk_logger_ext_init(rdk_logger_ext_config_t *config)
{
    (void)config;
    return -1;
}

int rdk_logger_init(const char *cfgFile)
{
    (void)cfgFile;
    return -1;
}

void rdk_logger_deinit(void)
{
}

}

class StartParodusTestRdkv : public ::testing::Test
{
protected:
    void SetUp() override
    {
        g_rfcValues.clear();
        g_launchedCommand.clear();
        g_systemResult = 0;
        unsetenv("MANUFACTURE");
        unsetenv("MODEL_NUM");
        std::string error;
        ASSERT_TRUE(saveAndClearSystemFiles(&error)) << error;

        char *webpaUrl = NULL;
        char *tokenServerUrl = NULL;
        char *dnsTextUrl = NULL;
        ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
        free(webpaUrl);
    }

    void TearDown() override
    {
        std::string error;
        EXPECT_TRUE(restoreSystemFiles(&error)) << error;
    }

    static bool writeFile(const char *path, const std::string &content)
    {
        FILE *fp = fopen(path, "w");
        if (fp == NULL)
        {
            return false;
        }
        size_t written = fwrite(content.data(), 1, content.size(), fp);
        fclose(fp);
        return written == content.size();
    }

    static bool readFile(const char *path, std::string *content)
    {
        char buffer[512];
        size_t count;
        FILE *fp = fopen(path, "rb");
        if (fp == NULL)
        {
            return false;
        }
        content->clear();
        while ((count = fread(buffer, 1, sizeof(buffer), fp)) > 0)
        {
            content->append(buffer, count);
        }
        fclose(fp);
        return true;
    }

    struct SavedFile
    {
        bool existed;
        std::string backupPath;
    };

    bool saveAndClearSystemFiles(std::string *error)
    {
        for (size_t i = 0; i < sizeof(systemFiles) / sizeof(systemFiles[0]); ++i)
        {
            struct stat status;
            if (lstat(systemFiles[i], &status) != 0)
            {
                if (errno == ENOENT)
                {
                    savedFiles_[systemFiles[i]] = SavedFile{false, ""};
                    continue;
                }
                *error = std::string("Cannot inspect ") + systemFiles[i] + ": " + strerror(errno);
                return false;
            }

            std::string backupPath = std::string(systemFiles[i]) + ".start_parodus_test_rdkv.XXXXXX";
            int backupFd = mkstemp(&backupPath[0]);
            if (backupFd < 0)
            {
                *error = std::string("Cannot create backup for ") + systemFiles[i] + ": " + strerror(errno);
                return false;
            }
            if (close(backupFd) != 0)
            {
                int savedErrno = errno;
                if (unlink(backupPath.c_str()) != 0)
                {
                    *error = std::string("Cannot close backup for ") + systemFiles[i] + ": " +
                             strerror(savedErrno) + "; cannot remove temporary backup " + backupPath +
                             ": " + strerror(errno);
                }
                else
                {
                    *error = std::string("Cannot close backup for ") + systemFiles[i] + ": " +
                             strerror(savedErrno);
                }
                return false;
            }
            if (rename(systemFiles[i], backupPath.c_str()) != 0)
            {
                int savedErrno = errno;
                if (unlink(backupPath.c_str()) != 0)
                {
                    *error = std::string("Cannot move ") + systemFiles[i] + " to backup: " +
                             strerror(savedErrno) + "; cannot remove temporary backup " + backupPath +
                             ": " + strerror(errno);
                }
                else
                {
                    *error = std::string("Cannot move ") + systemFiles[i] + " to backup: " +
                             strerror(savedErrno);
                }
                return false;
            }
            savedFiles_[systemFiles[i]] = SavedFile{true, backupPath};
        }
        return true;
    }

    bool restoreSystemFiles(std::string *error)
    {
        bool restored = true;
        std::map<std::string, SavedFile>::const_iterator it;
        for (it = savedFiles_.begin(); it != savedFiles_.end(); ++it)
        {
            if (remove(it->first.c_str()) != 0 && errno != ENOENT)
            {
                if (error->empty())
                {
                    *error = std::string("Cannot remove test fixture ") + it->first + ": " + strerror(errno);
                }
                restored = false;
                continue;
            }

            if (it->second.existed && rename(it->second.backupPath.c_str(), it->first.c_str()) != 0)
            {
                if (error->empty())
                {
                    *error = std::string("Cannot restore ") + it->first + " from " +
                             it->second.backupPath + ": " + strerror(errno);
                }
                restored = false;
            }
        }
        savedFiles_.clear();
        return restored;
    }

    std::map<std::string, SavedFile> savedFiles_;

    static ParodusCommandConfig makeConfig()
    {
        ParodusCommandConfig config;
        memset(&config, 0, sizeof(config));
        config.deviceMac = "001122334455";
        config.webpaPingTime = 30;
        config.webpaInterface = "erouter0";
        config.webpaUrl = "https://example.com:8080";
        config.partnerId = "*,comcast";
        config.acquireJwt = 1;
        config.dnsTextUrl = "dns.example.com";
        config.manufacturer = "Acme Corp";
        config.firmwareVersion = "1.0.0";
        config.modelName = "MODEL";
        config.serialNumber = "SN123";
        config.bootTime = 1700000000u;
        config.lastRebootReason = "warm";
        config.clientCertPath = "/tmp/cert.p12";
        config.tokenServerUrl = "https://token.example.com";
        return config;
    }
};

TEST_F(StartParodusTestRdkv, BuildParodusCommand_RejectsInvalidArguments)
{
    char command[1024];
    ParodusCommandConfig config = makeConfig();

    EXPECT_EQ(-1, buildParodusCommand(NULL, sizeof(command), &config));
    EXPECT_EQ(-1, buildParodusCommand(command, 0, &config));
    EXPECT_EQ(-1, buildParodusCommand(command, sizeof(command), NULL));
}

TEST_F(StartParodusTestRdkv, BuildParodusCommand_FormatsConfiguredValues)
{
    char command[1024];
    ParodusCommandConfig config = makeConfig();

    ASSERT_EQ(0, buildParodusCommand(command, sizeof(command), &config));

    std::string result(command);
    EXPECT_EQ(0u, result.find("backgroundrun /usr/bin/parodus "));
    EXPECT_NE(std::string::npos, result.find("--hw-mac=001122334455 "));
    EXPECT_NE(std::string::npos, result.find("--webpa-ping-time=30 "));
    EXPECT_NE(std::string::npos, result.find("--partner-id=*,comcast "));
    EXPECT_NE(std::string::npos, result.find("--acquire-jwt=1 "));
    EXPECT_NE(std::string::npos, result.find("--hw-manufacturer=Acme Corp "));
    EXPECT_NE(std::string::npos, result.find("--boot-time=1700000000 "));
    EXPECT_NE(std::string::npos, result.find("--hw-last-reboot-reason=\"warm\" "));
}

TEST_F(StartParodusTestRdkv, BuildParodusCommand_EmptyFieldsAreLeftBlank)
{
    char command[1024];
    ParodusCommandConfig config;
    memset(&config, 0, sizeof(config));

    ASSERT_EQ(0, buildParodusCommand(command, sizeof(command), &config));
    EXPECT_NE(std::string::npos, std::string(command).find("--hw-mac= --webpa-ping-time=0 "));
}

TEST_F(StartParodusTestRdkv, BuildParodusCommand_FailsWhenBufferTooSmall)
{
    char command[64];
    ParodusCommandConfig config = makeConfig();

    EXPECT_EQ(-1, buildParodusCommand(command, sizeof(command), &config));
}

TEST_F(StartParodusTestRdkv, StartParodusProcess_RejectsNullCommand)
{
    EXPECT_EQ(-1, startParodusProcess(NULL));
    EXPECT_TRUE(g_launchedCommand.empty());
}

TEST_F(StartParodusTestRdkv, StartParodusProcess_PassesCommandToSystem)
{
    const char *command = "backgroundrun /usr/bin/parodus --hw-mac=001122334455";
    g_systemResult = 7;

    EXPECT_EQ(7, startParodusProcess(command));
    EXPECT_EQ(std::string(command), g_launchedCommand);
}

TEST_F(StartParodusTestRdkv, GetBootTime_ReadsRfcValue)
{
    unsigned int bootTime = 0;
    int waitTime = -1;
    g_rfcValues["Device.DeviceInfo.X_RDKCENTRAL-COM_BootTime"] = "1700000000";

    getBootTime(&bootTime, &waitTime);

    EXPECT_EQ(1700000000u, bootTime);
    EXPECT_EQ(0, waitTime);
}

TEST_F(StartParodusTestRdkv, GetBootTime_MissingRfcValueIsZero)
{
    unsigned int bootTime = 99;

    getBootTime(&bootTime, NULL);

    EXPECT_EQ(0u, bootTime);
}

TEST_F(StartParodusTestRdkv, GetSerialNumber_ReadsRfcValue)
{
    char serialNumber[BUFFER_LEN_64] = {'\0'};
    g_rfcValues["Device.DeviceInfo.SerialNumber"] = "SN123";

    getSerialNumber(serialNumber, sizeof(serialNumber));

    EXPECT_STREQ("SN123", serialNumber);
}

TEST_F(StartParodusTestRdkv, GetManufacturer_PreservesSpacesFromEnvironment)
{
    char manufacturer[BUFFER_LEN_64] = {'\0'};
    setenv("MANUFACTURE", "Acme Corp", 1);

    getManufacturer(manufacturer, sizeof(manufacturer));

    EXPECT_STREQ("Acme Corp", manufacturer);
}

TEST_F(StartParodusTestRdkv, GetModelName_UnsetEnvironmentGivesEmptyString)
{
    char model[BUFFER_LEN_64] = "stale";

    getModelName(model, sizeof(model));

    EXPECT_STREQ("", model);
}

TEST_F(StartParodusTestRdkv, GetWebpaInterface_RejectsNullBuffer)
{
    EXPECT_EQ(-1, getWebpaInterface(NULL, 0));
}

TEST_F(StartParodusTestRdkv, GetWebpaInterface_EmptyWhenNotConfigured)
{
    char iface[BUFFER_LEN_64] = "stale";

    EXPECT_EQ(0, getWebpaInterface(iface, sizeof(iface)));
    EXPECT_STREQ("", iface);
}

TEST_F(StartParodusTestRdkv, LogInit_ReturnsStdoutAndCloseIsIdempotent)
{
    EXPECT_EQ(stdout, log_init());
    log_close();
    log_close();
}

TEST_F(StartParodusTestRdkv, RdkvLog_WritesInfoToStdoutAndErrorToStderr)
{
    testing::internal::CaptureStdout();
    LogInfo("value=%d\n", 5);
    EXPECT_EQ("value=5\n", testing::internal::GetCapturedStdout());

    testing::internal::CaptureStderr();
    LogError("failed=%s\n", "x");
    EXPECT_EQ("failed=x\n", testing::internal::GetCapturedStderr());
}

TEST_F(StartParodusTestRdkv, PublishParodusCommand_AndGetUrlDoNotTouchOutputs)
{
    char parodusUrl[BUFFER_LEN_64] = "keep";
    char seshatUrl[BUFFER_LEN_64] = "keep";
    char buildType[BUFFER_LEN_64] = "keep";

    EXPECT_EQ(0, publishParodusCommand("backgroundrun /usr/bin/parodus"));
    get_url(parodusUrl, seshatUrl, buildType);
    EXPECT_STREQ("keep", parodusUrl);
    EXPECT_STREQ("keep", seshatUrl);
    EXPECT_STREQ("keep", buildType);
}

TEST_F(StartParodusTestRdkv, GetDeviceMac_StripsColonsFromFile)
{
    char mac[32] = {'\0'};
    writeFile(macAddressFile, "00:11:22:33:44:55\n");

    EXPECT_EQ(0, getDeviceMac(mac, sizeof(mac)));
    EXPECT_STREQ("001122334455", mac);
}

TEST_F(StartParodusTestRdkv, GetDeviceMac_TruncatesToOutputLength)
{
    char mac[5] = {'\0'};
    writeFile(macAddressFile, "00:11:22:33:44:55\n");

    EXPECT_EQ(0, getDeviceMac(mac, sizeof(mac)));
    EXPECT_STREQ("0011", mac);
}

TEST_F(StartParodusTestRdkv, GetDeviceMac_MissingFileGivesEmptyMac)
{
    char mac[32] = "stale";

    EXPECT_EQ(0, getDeviceMac(mac, sizeof(mac)));
    EXPECT_STREQ("", mac);
}

TEST_F(StartParodusTestRdkv, GetDeviceMac_RejectsInvalidArguments)
{
    char mac[32] = {'\0'};

    EXPECT_EQ(-1, getDeviceMac(NULL, sizeof(mac)));
    EXPECT_EQ(-1, getDeviceMac(mac, 0));
}

TEST_F(StartParodusTestRdkv, GetPartnerId_UsesRfcWhenPartnerIdFileMissing)
{
    char partnerId[BUFFER_LEN_64] = {'\0'};
    g_rfcValues["Device.DeviceInfo.X_RDKCENTRAL-COM_Syndication.PartnerId"] = "testpartner";

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("*,testpartner", partnerId);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_StripsNewlinesFromRfcValue)
{
    char partnerId[BUFFER_LEN_64] = {'\0'};
    g_rfcValues["Device.DeviceInfo.X_RDKCENTRAL-COM_Syndication.PartnerId"] = "testpartner\n";

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("*,testpartner", partnerId);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_UnknownRfcValueGivesEmpty)
{
    char partnerId[BUFFER_LEN_64] = "stale";
    g_rfcValues["Device.DeviceInfo.X_RDKCENTRAL-COM_Syndication.PartnerId"] = "unknown";

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("", partnerId);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_RejectsInvalidArguments)
{
    char partnerId[BUFFER_LEN_64] = {'\0'};

    EXPECT_EQ(-1, getPartnerId(NULL, sizeof(partnerId)));
    EXPECT_EQ(-1, getPartnerId(partnerId, 0));
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_RejectsNullOutputs)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;

    EXPECT_EQ(-1, getWebpaConfig("", "", NULL, &tokenServerUrl, &dnsTextUrl));
    EXPECT_EQ(-1, getWebpaConfig("", "", &webpaUrl, NULL, &dnsTextUrl));
    EXPECT_EQ(-1, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, NULL));
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_ReturnsRfcUrlsWhenNoCfgFile)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    g_rfcValues["Device.X_RDK_WebPA_Server.URL"] = "https://rfc.example.com";
    g_rfcValues["Device.X_RDK_WebPA_DNSText.URL"] = "dns.rfc.example.com";
    g_rfcValues["Device.X_RDK_WebPA_TokenServer.URL"] = "https://token.rfc.example.com";

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("https://rfc.example.com", webpaUrl);
    EXPECT_STREQ("dns.rfc.example.com", dnsTextUrl);
    EXPECT_STREQ("https://token.rfc.example.com", tokenServerUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_EmptyRfcUrlGivesEmptyWebpaUrl)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("", webpaUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetSerialNumber_MissingRfcValueGivesEmpty)
{
    char serial[BUFFER_LEN_64] = "stale";

    getSerialNumber(serial, sizeof(serial));
    EXPECT_STREQ("", serial);
}

TEST_F(StartParodusTestRdkv, GetSslReferenceName_ReturnsZeroWithoutChangingBuffer)
{
    char reference[BUFFER_LEN_64] = "keep";

    EXPECT_EQ(0, getSslReferenceName(0, reference, sizeof(reference)));
    EXPECT_STREQ("keep", reference);
}

TEST_F(StartParodusTestRdkv, GetSslEngine_ClearsOutputAndRejectsInvalidArguments)
{
    char engine[BUFFER_LEN_64] = "stale";

    EXPECT_EQ(0, getSslEngine("/tmp/cert.p12", engine, sizeof(engine)));
    EXPECT_STREQ("", engine);
    EXPECT_EQ(-1, getSslEngine("/tmp/cert.p12", NULL, sizeof(engine)));
    EXPECT_EQ(-1, getSslEngine("/tmp/cert.p12", engine, 0));
}

TEST_F(StartParodusTestRdkv, GetSslCertType_ClearsOutputAndRejectsInvalidArguments)
{
    char certType[BUFFER_LEN_64] = "stale";

    EXPECT_EQ(0, getSslCertType(certType, sizeof(certType)));
    EXPECT_STREQ("", certType);
    EXPECT_EQ(-1, getSslCertType(NULL, sizeof(certType)));
    EXPECT_EQ(-1, getSslCertType(certType, 0));
}

TEST_F(StartParodusTestRdkv, GetClientCertPath_WithoutCertSelectorGivesEmptyPath)
{
    char path[BUFFER_LEN_256] = "stale";

    EXPECT_EQ(0, getClientCertPath(0, path, sizeof(path)));
    EXPECT_STREQ("", path);
    EXPECT_EQ(-1, getClientCertPath(0, NULL, sizeof(path)));
    EXPECT_EQ(-1, getClientCertPath(0, path, 0));
}

TEST_F(StartParodusTestRdkv, GetFirmwareName_NullOrZeroLengthIsNoOp)
{
    char fwName[BUFFER_LEN_64] = "keep";

    getFirmwareName(NULL, sizeof(fwName));
    getFirmwareName(fwName, 0);
    EXPECT_STREQ("keep", fwName);
}

TEST_F(StartParodusTestRdkv, GetRebootReason_NullOrZeroLengthIsNoOp)
{
    char reason[BUFFER_LEN_64] = "keep";

    getRebootReason(NULL, sizeof(reason));
    getRebootReason(reason, 0);
    EXPECT_STREQ("keep", reason);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_PartnerIdFileTakesPrecedenceOverRfc)
{
    char partnerId[BUFFER_LEN_64] = {'\0'};
    ASSERT_TRUE(writeFile(partnerIdFile, "testpartner")) << "needs write access to " << partnerIdFile;
    g_rfcValues["Device.DeviceInfo.X_RDKCENTRAL-COM_Syndication.PartnerId"] = "other";

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("*,testpartner", partnerId);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_OversizedFileIsIgnored)
{
    char partnerId[BUFFER_LEN_64] = "stale";
    ASSERT_TRUE(writeFile(partnerIdFile, std::string(200, 'a')))
        << "needs write access to " << partnerIdFile;

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("", partnerId);
}

TEST_F(StartParodusTestRdkv, GetPartnerId_UnknownFileGivesEmpty)
{
    char partnerId[BUFFER_LEN_64] = "stale";
    ASSERT_TRUE(writeFile(partnerIdFile, "unknown")) << "needs write access to " << partnerIdFile;

    EXPECT_EQ(0, getPartnerId(partnerId, sizeof(partnerId)));
    EXPECT_STREQ("", partnerId);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_UsesCfgServerIpAndInterfaceWhenRfcUrlEmpty)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    char iface[BUFFER_LEN_64] = {'\0'};
    ASSERT_TRUE(writeFile(webpaDefaultConfigFile,
                          "{\"ServerIP\":\"wss://cfg.example.com\",\"acquire-jwt\":1,"
                          "\"ServerPort\":8080,\"MaxPingWaitTimeInSec\":30,"
                          "\"DeviceNetworkInterface\":\"erouter0\"}"))
        << "needs write access to " << webpaDefaultConfigFile;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("wss://cfg.example.com", webpaUrl);
    EXPECT_EQ(0, getWebpaInterface(iface, sizeof(iface)));
    EXPECT_STREQ("erouter0", iface);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_RfcUrlTakesPrecedenceOverCfgServerIp)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    g_rfcValues["Device.X_RDK_WebPA_Server.URL"] = "https://rfc.example.com";
    ASSERT_TRUE(writeFile(webpaDefaultConfigFile, "{\"ServerIP\":\"wss://cfg.example.com\"}"))
        << "needs write access to " << webpaDefaultConfigFile;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("https://rfc.example.com", webpaUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_OverrideFileTakesPrecedenceOverEtc)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    ASSERT_TRUE(writeFile(webpaDefaultConfigFile, "{\"ServerIP\":\"wss://etc.example.com\"}"))
        << "needs write access to " << webpaDefaultConfigFile;
    ASSERT_TRUE(writeFile(webpaOverrideConfigFile, "{\"ServerIP\":\"wss://override.example.com\"}"))
        << "needs write access to " << webpaOverrideConfigFile;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("wss://override.example.com", webpaUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_EmptyOverrideFileSkipsEtcFallback)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    ASSERT_TRUE(writeFile(webpaDefaultConfigFile, "{\"ServerIP\":\"wss://etc.example.com\"}"))
        << "needs write access to " << webpaDefaultConfigFile;
    ASSERT_TRUE(writeFile(webpaOverrideConfigFile, "")) << "needs write access to " << webpaOverrideConfigFile;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("", webpaUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetWebpaConfig_InvalidCfgJsonKeepsRfcUrl)
{
    char *webpaUrl = NULL;
    char *tokenServerUrl = NULL;
    char *dnsTextUrl = NULL;
    g_rfcValues["Device.X_RDK_WebPA_Server.URL"] = "https://rfc.example.com";
    ASSERT_TRUE(writeFile(webpaDefaultConfigFile, "not json")) << "needs write access to " << webpaDefaultConfigFile;

    ASSERT_EQ(0, getWebpaConfig("", "", &webpaUrl, &tokenServerUrl, &dnsTextUrl));
    EXPECT_STREQ("https://rfc.example.com", webpaUrl);
    free(webpaUrl);
}

TEST_F(StartParodusTestRdkv, GetRebootReason_ReadsReasonFromFile)
{
    char reason[BUFFER_LEN_64] = {'\0'};
    ASSERT_TRUE(writeFile(previousRebootInfoFile, "{\"reason\":\"warm\"}"))
        << "needs write access to " << previousRebootInfoFile;

    getRebootReason(reason, sizeof(reason));
    EXPECT_STREQ("warm", reason);
}

TEST_F(StartParodusTestRdkv, GetRebootReason_RemovesShellMetacharactersFromFile)
{
    char reason[BUFFER_LEN_64] = {'\0'};
    ASSERT_TRUE(writeFile(previousRebootInfoFile, "{\"reason\":\"a$b\\\"c\"}"))
        << "needs write access to " << previousRebootInfoFile;

    getRebootReason(reason, sizeof(reason));
    EXPECT_STREQ("abc", reason);
}

TEST_F(StartParodusTestRdkv, GetRebootReason_EmptyInvalidOrMissingReasonGivesEmpty)
{
    char reason[BUFFER_LEN_64] = "stale";

    ASSERT_TRUE(writeFile(previousRebootInfoFile, "")) << "needs write access to " << previousRebootInfoFile;
    getRebootReason(reason, sizeof(reason));
    EXPECT_STREQ("", reason);

    ASSERT_TRUE(writeFile(previousRebootInfoFile, "not json"));
    getRebootReason(reason, sizeof(reason));
    EXPECT_STREQ("", reason);

    ASSERT_TRUE(writeFile(previousRebootInfoFile, "{}"));
    getRebootReason(reason, sizeof(reason));
    EXPECT_STREQ("", reason);
}

TEST_F(StartParodusTestRdkv, GetFirmwareName_ReadsValueAfterColon)
{
    char fwName[BUFFER_LEN_64] = {'\0'};
    ASSERT_TRUE(writeFile(versionInfoFile, "imagename:RDKV_1.0.0\n"))
        << "needs write access to " << versionInfoFile;

    getFirmwareName(fwName, sizeof(fwName));
    EXPECT_STREQ("RDKV_1.0.0", fwName);
}

TEST_F(StartParodusTestRdkv, GetFirmwareName_LineWithoutColonGivesEmpty)
{
    char fwName[BUFFER_LEN_64] = "stale";
    ASSERT_TRUE(writeFile(versionInfoFile, "noseparator\n")) << "needs write access to " << versionInfoFile;

    getFirmwareName(fwName, sizeof(fwName));
    EXPECT_STREQ("", fwName);
}

